use crate::crypto::{
    decrypt_store_blob, derive_store_key, encrypt_store_blob, key_fingerprint, normalize_token_tag,
    parse_public, random_salt, sha256_hex,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex, RwLock};
use zeroize::Zeroizing;

const STORE_DB_NAME: &str = "store.db";
const MAX_AUDIT_EVENTS: usize = 500;
const MAX_ISSUED_RECORDS: usize = 2000;

mod grants;
mod sqlite;
mod types;
mod usage;

use sqlite::*;
pub use sqlite::{resolve_data_dir, resolve_db_key};
pub use types::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoreData {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    token_tag: String,
    #[serde(default)]
    public_keys: Vec<SavedPublicKey>,
    #[serde(default)]
    templates: Vec<ServiceTemplate>,
    #[serde(default)]
    routes: Vec<RelayRoute>,
    #[serde(default)]
    issued_tokens: Vec<IssuedTokenRecord>,
    #[serde(default)]
    grants: Vec<TokenGrantRecord>,
    #[serde(default)]
    revoked_hashes: HashSet<String>,
    #[serde(default)]
    audit_log: VecDeque<AuditEvent>,
}

fn default_schema_version() -> u32 {
    2
}

impl Default for StoreData {
    fn default() -> Self {
        Self {
            schema_version: 2,
            token_tag: String::new(),
            public_keys: Vec::new(),
            templates: Vec::new(),
            routes: Vec::new(),
            issued_tokens: Vec::new(),
            grants: Vec::new(),
            revoked_hashes: HashSet::new(),
            audit_log: VecDeque::new(),
        }
    }
}

#[derive(Clone)]
pub struct Store {
    data: Arc<RwLock<StoreData>>,
    live_routes: Arc<RwLock<HashMap<String, RelayRoute>>>,
    live_revoked: Arc<RwLock<HashSet<String>>>,
    file_path: Option<PathBuf>,
    db: Arc<std::sync::Mutex<Connection>>,
    cipher_key: Option<Arc<Zeroizing<[u8; 32]>>>,
    session_secrets: Arc<RwLock<HashMap<String, Zeroizing<String>>>>,
    write_lock: Arc<Mutex<()>>,
    next_event_id: Arc<AtomicU64>,
}

impl Store {
    pub fn ephemeral() -> Self {
        let conn = Connection::open_in_memory().expect("in-memory sqlite");
        init_schema(&conn).expect("sqlite schema");
        Self::from_parts(StoreData::default(), None, conn, None)
    }

    pub fn open(data_dir: Option<PathBuf>) -> Result<Self, String> {
        Self::open_with_key(data_dir, None)
    }

    pub fn open_with_key(data_dir: Option<PathBuf>, db_key: Option<&str>) -> Result<Self, String> {
        let Some(dir) = data_dir else {
            return Ok(Self::ephemeral());
        };
        std::fs::create_dir_all(&dir).map_err(|e| format!("failed to create data dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        let db_path = dir.join(STORE_DB_NAME);
        let conn = Connection::open(&db_path)
            .map_err(|e| format!("failed to open {}: {e}", db_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600));
        }
        init_schema(&conn)?;

        let salt = get_or_create_salt(&conn)?;
        let cipher_key = db_key.map(|pass| Arc::new(derive_store_key(pass, &salt)));
        let encrypted_flag: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'encrypted_flag'",
                [],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .map(|b| String::from_utf8_lossy(&b).into_owned());

        let existing_blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'state_blob'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;

        let data = match existing_blob {
            Some(blob) => {
                let was_encrypted = encrypted_flag.as_deref() == Some("1");
                let plaintext = if was_encrypted {
                    let Some(ref key) = cipher_key else {
                        return Err("encrypted store requires a key (set SEAL_SHADOW_KEY or pass --key-env)".to_string());
                    };
                    decrypt_store_blob(key, &blob)
                        .map_err(|_| "failed to decrypt store (invalid key)".to_string())?
                } else {
                    Zeroizing::new(blob)
                };
                let mut parsed: StoreData = serde_json::from_slice(&plaintext)
                    .map_err(|e| format!("failed to parse store state: {e}"))?;
                // Built-in templates live in the web page; drop copies that
                // older versions saved here.
                parsed.templates.retain(|t| !t.builtin);
                parsed
            }
            None => {
                let initial = StoreData::default();
                write_sqlite_state(&conn, cipher_key.as_deref().map(|z| &**z), &initial)?;
                initial
            }
        };

        let store = Self::from_parts(data, Some(db_path), conn, cipher_key);
        let _ = store.reconcile_daily_stats(false);
        Ok(store)
    }

    fn from_parts(
        data: StoreData,
        file_path: Option<PathBuf>,
        db: Connection,
        cipher_key: Option<Arc<Zeroizing<[u8; 32]>>>,
    ) -> Self {
        let max_id = data
            .audit_log
            .iter()
            .map(|event| event.id)
            .max()
            .unwrap_or(0);
        let live_routes: HashMap<String, RelayRoute> = data
            .routes
            .iter()
            .filter(|route| route.enabled)
            .map(|route| (route.alias.clone(), route.clone()))
            .collect();
        let mut live_revoked = data.revoked_hashes.clone();
        for record in &data.issued_tokens {
            if record.revoked_at.is_some() {
                live_revoked.insert(record.token_id.clone());
            }
        }
        Self {
            data: Arc::new(RwLock::new(data)),
            live_routes: Arc::new(RwLock::new(live_routes)),
            live_revoked: Arc::new(RwLock::new(live_revoked)),
            file_path,
            db: Arc::new(std::sync::Mutex::new(db)),
            cipher_key,
            session_secrets: Arc::new(RwLock::new(HashMap::new())),
            write_lock: Arc::new(Mutex::new(())),
            next_event_id: Arc::new(AtomicU64::new(max_id + 1)),
        }
    }

    pub fn live_routes(&self) -> Arc<RwLock<HashMap<String, RelayRoute>>> {
        Arc::clone(&self.live_routes)
    }

    pub fn live_revoked(&self) -> Arc<RwLock<HashSet<String>>> {
        Arc::clone(&self.live_revoked)
    }

    pub fn data_path(&self) -> Option<String> {
        self.file_path.as_ref().map(|p| p.display().to_string())
    }

    pub fn persistence_enabled(&self) -> bool {
        self.file_path.is_some()
    }

    pub fn encrypted_persistence(&self) -> bool {
        self.cipher_key.is_some()
    }

    pub async fn token_tag(&self) -> String {
        self.data.read().await.token_tag.clone()
    }

    pub async fn set_token_tag(&self, tag: Option<&str>) -> Result<String, String> {
        let normalized = normalize_token_tag(tag)?;
        {
            let mut guard = self.data.write().await;
            guard.token_tag = normalized.clone();
        }
        self.record_audit_and_persist(AuditEventInput {
            kind: "setup.prefix".to_string(),
            summary: if normalized.is_empty() {
                "Set token prefix to default shd_v1_".to_string()
            } else {
                format!("Set token prefix to shd_{normalized}_")
            },
            ..Default::default()
        })
        .await?;
        Ok(normalized)
    }

    pub fn save_keypair_config(&self, config: &SavedKeypairConfig) -> Result<bool, String> {
        let Some(ref key) = self.cipher_key else {
            return Ok(false);
        };
        let json = serde_json::to_vec(config).map_err(|e| e.to_string())?;
        let blob =
            encrypt_store_blob(key.as_ref(), &json).map_err(|_| "failed to encrypt keypair")?;
        let conn = self.db.lock().map_err(|_| "sqlite lock poisoned")?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('wrapped_keypair', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![blob],
        )
        .map_err(|e| e.to_string())?;
        Ok(true)
    }

    pub fn load_saved_keypair(&self) -> Result<Option<SavedKeypairConfig>, String> {
        let Some(ref key) = self.cipher_key else {
            return Ok(None);
        };
        let conn = self.db.lock().map_err(|_| "sqlite lock poisoned")?;
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'wrapped_keypair'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some(blob) = blob else {
            return Ok(None);
        };
        let plaintext = decrypt_store_blob(key.as_ref(), &blob)
            .map_err(|_| "failed to decrypt saved keypair".to_string())?;
        let cfg: SavedKeypairConfig =
            serde_json::from_slice(&plaintext).map_err(|e| e.to_string())?;
        Ok(Some(cfg))
    }

    pub fn has_saved_keypair(&self) -> bool {
        let Ok(conn) = self.db.lock() else {
            return false;
        };
        conn.query_row(
            "SELECT 1 FROM meta WHERE key = 'wrapped_keypair'",
            [],
            |_| Ok(()),
        )
        .optional()
        .ok()
        .flatten()
        .is_some()
    }

    pub async fn snapshot(&self) -> StoreSnapshot {
        let usage = self.usage_summary().await;
        let per_grant = self.per_grant_counts().await;
        let today = utc_day(now_secs());
        let guard = self.data.read().await;
        let mut audit_log: Vec<AuditEvent> = guard.audit_log.iter().cloned().collect();
        audit_log.reverse();
        let mut issued_tokens = guard.issued_tokens.clone();
        issued_tokens.reverse();
        let mut grants = guard.grants.clone();
        grants.reverse();
        for grant in &mut grants {
            let (total, today_count) = per_grant.get(&grant.grant_id).copied().unwrap_or((0, 0));
            grant.requests = total;
            grant.today_requests = today_count;
            let _ = &today;
        }
        StoreSnapshot {
            persistence_enabled: self.file_path.is_some(),
            encrypted_persistence: self.cipher_key.is_some(),
            data_path: self.data_path(),
            token_tag: guard.token_tag.clone(),
            has_saved_keypair: self.has_saved_keypair(),
            public_keys: guard.public_keys.clone(),
            templates: guard.templates.clone(),
            routes: guard.routes.clone(),
            issued_tokens,
            grants,
            revoked_count: guard.revoked_hashes.len(),
            audit_log,
            today_requests: usage.today_requests,
            total_requests: usage.total_requests,
            today_errors: usage.today_errors,
            daily_stats: usage.daily_stats,
        }
    }

    async fn per_grant_counts(&self) -> HashMap<String, (u64, u64)> {
        let today = utc_day(now_secs());
        let Ok(conn) = self.db.lock() else {
            return HashMap::new();
        };
        let mut map: HashMap<String, (u64, u64)> = HashMap::new();
        let sql = "
            SELECT grant_id, day, SUM(cnt) FROM (
                SELECT grant_id, day, requests AS cnt FROM daily_token_stats
                UNION ALL
                SELECT grant_id, day, CASE WHEN is_error = 0 THEN 1 ELSE 0 END AS cnt FROM request_events_raw
            )
            GROUP BY grant_id, day
        ";
        if let Ok(mut stmt) = conn.prepare(sql)
            && let Ok(rows) = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
        {
            for row in rows.flatten() {
                let (grant_id, day, count) = row;
                let c = count.max(0) as u64;
                let entry = map.entry(grant_id).or_insert((0, 0));
                entry.0 += c;
                if day == today {
                    entry.1 += c;
                }
            }
        }
        map
    }

    pub async fn save_public_key(
        &self,
        name: &str,
        public_key: &str,
    ) -> Result<SavedPublicKey, String> {
        let name = name.trim();
        if name.is_empty() {
            return Err("key name cannot be empty".to_string());
        }
        let trimmed_key = public_key.trim();
        parse_public(trimmed_key).map_err(|_| "invalid public key".to_string())?;
        let fingerprint = key_fingerprint(trimmed_key).map_err(|_| "invalid public key")?;
        let id = format!("key_{}", &fingerprint[..12]);
        let item = SavedPublicKey {
            id: id.clone(),
            name: name.to_string(),
            public_key: trimmed_key.to_string(),
            fingerprint,
            created_at: now_secs(),
        };
        {
            let mut guard = self.data.write().await;
            if let Some(existing) = guard
                .public_keys
                .iter_mut()
                .find(|entry| entry.public_key == trimmed_key || entry.id == id)
            {
                existing.name = item.name.clone();
            } else {
                guard.public_keys.push(item.clone());
            }
        }
        self.record_audit_and_persist(AuditEventInput {
            kind: "key.saved".to_string(),
            summary: format!("Saved public key '{}' ({})", item.name, item.fingerprint),
            ..Default::default()
        })
        .await?;
        Ok(item)
    }

    pub async fn delete_public_key(&self, id: &str) -> Result<bool, String> {
        let removed_name = {
            let mut guard = self.data.write().await;
            let before = guard.public_keys.len();
            let removed = guard
                .public_keys
                .iter()
                .find(|k| k.id == id)
                .map(|k| k.name.clone());
            guard.public_keys.retain(|k| k.id != id);
            if guard.public_keys.len() == before {
                return Ok(false);
            }
            removed
        };
        self.record_audit_and_persist(AuditEventInput {
            kind: "key.deleted".to_string(),
            summary: format!(
                "Removed public key '{}'",
                removed_name.unwrap_or_else(|| id.to_string())
            ),
            ..Default::default()
        })
        .await?;
        Ok(true)
    }

    pub async fn save_template(
        &self,
        mut template: ServiceTemplate,
    ) -> Result<ServiceTemplate, String> {
        template.name = template.name.trim().to_string();
        if template.name.is_empty() {
            return Err("template name cannot be empty".to_string());
        }
        template.upstream_url = normalize_upstream_url(&template.upstream_url)?;
        if !template.route_alias.trim().is_empty() {
            template.route_alias = normalize_alias(&template.route_alias)?;
        } else {
            template.route_alias = String::new();
        }
        if template.headers.is_empty() {
            let fallback = if template.auth_header.trim().is_empty() {
                "Authorization".to_string()
            } else {
                template.auth_header.trim().to_string()
            };
            template.headers = vec![TemplateHeader {
                name: fallback,
                placeholder: String::new(),
            }];
        } else {
            template.headers = template
                .headers
                .into_iter()
                .map(|h| TemplateHeader {
                    name: h.name.trim().to_string(),
                    placeholder: h.placeholder.trim().to_string(),
                })
                .filter(|h| !h.name.is_empty())
                .collect();
            if template.headers.is_empty() {
                return Err("template requires at least one header".to_string());
            }
        }
        template.auth_header = template.headers[0].name.clone();
        template.auth_prefix = String::new();
        template.builtin = false;
        if template.id.trim().is_empty() {
            let slug: String = template
                .name
                .to_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .collect();
            let hash = sha256_hex(format!("{}:{}", template.name, now_secs()).as_bytes());
            template.id = format!("tpl_{}_{}", slug.trim_matches('-'), &hash[..6]);
        }
        {
            let mut guard = self.data.write().await;
            if let Some(existing) = guard.templates.iter_mut().find(|t| t.id == template.id) {
                *existing = template.clone();
            } else {
                guard.templates.push(template.clone());
            }
        }
        self.record_audit_and_persist(AuditEventInput {
            kind: "template.saved".to_string(),
            summary: format!("Saved service template '{}'", template.name),
            ..Default::default()
        })
        .await?;
        Ok(template)
    }

    pub async fn delete_template(&self, id: &str) -> Result<bool, String> {
        let removed_name = {
            let mut guard = self.data.write().await;
            let before = guard.templates.len();
            let removed = guard
                .templates
                .iter()
                .find(|t| t.id == id)
                .map(|t| t.name.clone());
            guard.templates.retain(|t| t.id != id);
            if guard.templates.len() == before {
                return Ok(false);
            }
            removed
        };
        self.record_audit_and_persist(AuditEventInput {
            kind: "template.deleted".to_string(),
            summary: format!(
                "Deleted service template '{}'",
                removed_name.unwrap_or_else(|| id.to_string())
            ),
            ..Default::default()
        })
        .await?;
        Ok(true)
    }

    pub async fn save_route(
        &self,
        alias: &str,
        upstream_base: Option<String>,
        description: String,
        enabled: bool,
    ) -> Result<RelayRoute, String> {
        let alias = normalize_alias(alias)?;
        let normalized_upstream = match upstream_base {
            Some(url) if !url.trim().is_empty() => Some(normalize_upstream_url(url.trim())?),
            _ => None,
        };
        let route = RelayRoute {
            alias: alias.clone(),
            upstream_base: normalized_upstream,
            description: description.trim().to_string(),
            enabled,
            created_at: now_secs(),
        };
        {
            let mut guard = self.data.write().await;
            if let Some(existing) = guard.routes.iter_mut().find(|r| r.alias == alias) {
                existing.upstream_base = route.upstream_base.clone();
                existing.description = route.description.clone();
                existing.enabled = route.enabled;
            } else {
                guard.routes.push(route.clone());
            }
            let mut live = self.live_routes.write().await;
            if route.enabled {
                live.insert(alias.clone(), route.clone());
            } else {
                live.remove(&alias);
            }
        }
        self.record_audit_and_persist(AuditEventInput {
            kind: "route.saved".to_string(),
            summary: format!(
                "Saved route /s/{} ({})",
                alias,
                if enabled { "enabled" } else { "disabled" }
            ),
            route: Some(format!("/s/{alias}")),
            ..Default::default()
        })
        .await?;
        Ok(route)
    }

    pub async fn delete_route(&self, alias: &str) -> Result<bool, String> {
        let alias = normalize_alias(alias)?;
        {
            let mut guard = self.data.write().await;
            let before = guard.routes.len();
            guard.routes.retain(|r| r.alias != alias);
            if guard.routes.len() == before {
                return Ok(false);
            }
            self.live_routes.write().await.remove(&alias);
        }
        self.record_audit_and_persist(AuditEventInput {
            kind: "route.deleted".to_string(),
            summary: format!("Deleted route /s/{alias}"),
            route: Some(format!("/s/{alias}")),
            ..Default::default()
        })
        .await?;
        Ok(true)
    }

    pub async fn persist(&self) -> Result<(), String> {
        if self.file_path.is_none() {
            return Ok(());
        }
        let _lock = self.write_lock.lock().await;
        let snapshot = self.data.read().await.clone();
        let conn = self.db.lock().map_err(|_| "sqlite lock poisoned")?;
        write_sqlite_state(&conn, self.cipher_key.as_deref().map(|z| &**z), &snapshot)
    }
}

pub fn normalize_alias(alias: &str) -> Result<String, String> {
    let normalized = alias.trim().to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > 48 {
        return Err("route alias must be 1 to 48 characters".to_string());
    }
    if !normalized
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err("route alias may only use a-z, 0-9, '-' and '_'".to_string());
    }
    if matches!(normalized.as_str(), "health" | "_seal-shadow" | "api") {
        return Err("route alias is reserved".to_string());
    }
    Ok(normalized)
}

pub fn normalize_upstream_url(url: &str) -> Result<String, String> {
    let mut parsed =
        reqwest::Url::parse(url.trim()).map_err(|_| "invalid upstream URL".to_string())?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("upstream URL must use http or https".to_string());
    }
    if parsed.host_str().is_none() {
        return Err("upstream URL requires a host".to_string());
    }
    parsed.set_query(None);
    parsed.set_fragment(None);
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

pub fn host_from_url(url: &str) -> Option<String> {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn utc_day(unix_secs: u64) -> String {
    // Howard Hinnant's civil-from-days algorithm in UTC.
    let z = (unix_secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests;

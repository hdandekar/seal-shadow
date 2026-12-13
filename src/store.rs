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

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayRoute {
    pub alias: String,
    pub upstream_base: Option<String>,
    pub description: String,
    pub enabled: bool,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedPublicKey {
    pub id: String,
    pub name: String,
    pub public_key: String,
    pub fingerprint: String,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TemplateHeader {
    pub name: String,
    #[serde(default)]
    pub placeholder: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceTemplate {
    pub id: String,
    pub name: String,
    pub upstream_url: String,
    #[serde(default)]
    pub route_alias: String,
    #[serde(default)]
    pub auth_header: String,
    #[serde(default)]
    pub auth_prefix: String,
    #[serde(default)]
    pub basic_user: Option<String>,
    #[serde(default)]
    pub default_ttl_secs: Option<u64>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub builtin: bool,
    #[serde(default)]
    pub headers: Vec<TemplateHeader>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssuedTokenRecord {
    pub token_id: String,
    pub short_id: String,
    pub label: String,
    pub issued_to: String,
    pub service_name: String,
    pub upstream_url: String,
    pub route_alias: Option<String>,
    pub public_key_fingerprint: String,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    pub revoked_at: Option<u64>,
    pub revoke_reason: Option<String>,
    #[serde(default)]
    pub grant_id: Option<String>,
    #[serde(default)]
    pub header_name: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenGrantHeader {
    pub name: String,
    pub token_id: String,
    pub short_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenGrantRecord {
    pub grant_id: String,
    pub short_id: String,
    pub label: String,
    pub issued_to: Vec<String>,
    pub service_name: String,
    pub upstream_url: String,
    pub public_key_fingerprint: String,
    pub headers: Vec<TokenGrantHeader>,
    pub created_at: u64,
    pub revoked_at: Option<u64>,
    #[serde(default)]
    pub requests: u64,
    #[serde(default)]
    pub today_requests: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DailyUsageStat {
    pub day: String,
    pub grant_id: String,
    pub token_id: String,
    pub label: String,
    pub upstream_url: String,
    pub issued_to: Vec<String>,
    pub requests: u64,
    pub errors: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedKeypairConfig {
    pub private_key: String,
    pub local_base: String,
    pub token_tag: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEvent {
    pub id: u64,
    pub timestamp: u64,
    pub kind: String,
    pub summary: String,
    pub route: Option<String>,
    pub upstream_host: Option<String>,
    pub status: Option<u16>,
    pub error_code: Option<String>,
    pub latency_ms: Option<u64>,
    pub token_short_id: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct AuditEventInput {
    pub kind: String,
    pub summary: String,
    pub route: Option<String>,
    pub upstream_host: Option<String>,
    pub status: Option<u16>,
    pub error_code: Option<String>,
    pub latency_ms: Option<u64>,
    pub token_short_id: Option<String>,
}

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
            templates: builtin_templates(),
            routes: Vec::new(),
            issued_tokens: Vec::new(),
            grants: Vec::new(),
            revoked_hashes: HashSet::new(),
            audit_log: VecDeque::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct UsageSummary {
    pub today: String,
    pub today_requests: u64,
    pub total_requests: u64,
    pub today_errors: u64,
    pub daily_stats: Vec<DailyUsageStat>,
}

#[derive(Clone, Debug, Serialize)]
pub struct StoreSnapshot {
    pub persistence_enabled: bool,
    pub encrypted_persistence: bool,
    pub data_path: Option<String>,
    pub token_tag: String,
    pub has_saved_keypair: bool,
    pub public_keys: Vec<SavedPublicKey>,
    pub templates: Vec<ServiceTemplate>,
    pub routes: Vec<RelayRoute>,
    pub issued_tokens: Vec<IssuedTokenRecord>,
    pub grants: Vec<TokenGrantRecord>,
    pub revoked_count: usize,
    pub audit_log: Vec<AuditEvent>,
    pub today_requests: u64,
    pub total_requests: u64,
    pub today_errors: u64,
    pub daily_stats: Vec<DailyUsageStat>,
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

pub fn resolve_data_dir(explicit: Option<PathBuf>, ephemeral: bool) -> Option<PathBuf> {
    if ephemeral {
        return None;
    }
    if let Some(path) = explicit {
        return Some(path);
    }
    if let Ok(env_dir) = std::env::var("SEAL_SHADOW_DATA_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("seal-shadow"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join(".local/share/seal-shadow"));
        }
    }
    None
}

pub fn resolve_db_key(key_env: Option<&str>) -> Result<Option<Zeroizing<String>>, String> {
    if let Some(var_name) = key_env {
        let trimmed_name = var_name.trim();
        if trimmed_name.is_empty() {
            return Err("--key-env cannot be empty".to_string());
        }
        let val = std::env::var(trimmed_name)
            .map_err(|_| format!("environment variable {trimmed_name} must be set"))?;
        if val.trim().is_empty() {
            return Err(format!(
                "environment variable {trimmed_name} must not be empty"
            ));
        }
        return Ok(Some(Zeroizing::new(val)));
    }
    for default_var in ["SEAL_SHADOW_KEY", "SEAL_SHADOW_DB_KEY"] {
        if let Ok(val) = std::env::var(default_var)
            && !val.trim().is_empty()
        {
            return Ok(Some(Zeroizing::new(val)));
        }
    }
    Ok(None)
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
                if parsed.templates.is_empty() {
                    parsed.templates = builtin_templates();
                }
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

    pub async fn store_header_secrets(&self, pairs: Vec<(String, String)>) -> Result<(), String> {
        {
            let mut cache = self.session_secrets.write().await;
            for (token_id, secret) in &pairs {
                cache.insert(token_id.clone(), Zeroizing::new(secret.clone()));
            }
        }
        if let Some(ref key) = self.cipher_key {
            let conn = self.db.lock().map_err(|_| "sqlite lock poisoned")?;
            for (token_id, secret) in pairs {
                let blob = encrypt_store_blob(key.as_ref(), secret.as_bytes())
                    .map_err(|_| "failed to encrypt secret")?;
                conn.execute(
                    "INSERT INTO encrypted_secrets (token_id, secret_blob) VALUES (?1, ?2)
                     ON CONFLICT(token_id) DO UPDATE SET secret_blob = excluded.secret_blob",
                    params![token_id, blob],
                )
                .map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    pub async fn get_header_secret(&self, token_id: &str) -> Option<Zeroizing<String>> {
        if let Some(val) = self.session_secrets.read().await.get(token_id).cloned() {
            return Some(val);
        }
        let key = self.cipher_key.as_ref()?;
        let blob: Option<Vec<u8>> = {
            let conn = self.db.lock().ok()?;
            conn.query_row(
                "SELECT secret_blob FROM encrypted_secrets WHERE token_id = ?1",
                params![token_id],
                |row| row.get(0),
            )
            .optional()
            .ok()?
        };
        let blob = blob?;
        let plain = decrypt_store_blob(key.as_ref(), &blob).ok()?;
        let s = std::str::from_utf8(&plain).ok()?.to_string();
        Some(Zeroizing::new(s))
    }

    pub async fn store_grant_tokens(
        &self,
        grant_id: &str,
        tokens: &[(String, String)],
    ) -> Result<(), String> {
        let key = format!("grant_tokens:{grant_id}");
        let json = serde_json::to_string(tokens).map_err(|e| e.to_string())?;
        self.store_header_secrets(vec![(key, json)]).await
    }

    pub async fn get_grant_tokens(&self, grant_id: &str) -> Option<Vec<(String, String)>> {
        let key = format!("grant_tokens:{grant_id}");
        let raw = self.get_header_secret(&key).await?;
        serde_json::from_str(&raw).ok()
    }

    pub async fn remove_cached_keys(&self, keys: &[String]) {
        {
            let mut cache = self.session_secrets.write().await;
            for k in keys {
                cache.remove(k);
            }
        }
        if self.cipher_key.is_some()
            && let Ok(conn) = self.db.lock()
        {
            for k in keys {
                let _ = conn.execute(
                    "DELETE FROM encrypted_secrets WHERE token_id = ?1",
                    params![k],
                );
            }
        }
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

    pub async fn record_issued_token(&self, record: IssuedTokenRecord) -> Result<(), String> {
        let summary = format!(
            "Issued token {} ({}) for {}",
            record.short_id,
            if record.label.is_empty() {
                record.service_name.as_str()
            } else {
                record.label.as_str()
            },
            if record.issued_to.is_empty() {
                "unspecified recipient"
            } else {
                record.issued_to.as_str()
            }
        );
        let route = record.route_alias.as_ref().map(|a| format!("/s/{a}"));
        let upstream_host = host_from_url(&record.upstream_url);
        let short_id = record.short_id.clone();
        {
            let mut guard = self.data.write().await;
            guard.issued_tokens.push(record);
            if guard.issued_tokens.len() > MAX_ISSUED_RECORDS {
                let excess = guard.issued_tokens.len() - MAX_ISSUED_RECORDS;
                guard.issued_tokens.drain(0..excess);
            }
        }
        self.record_audit_and_persist(AuditEventInput {
            kind: "token.issued".to_string(),
            summary,
            route,
            upstream_host,
            token_short_id: Some(short_id),
            ..Default::default()
        })
        .await
    }

    pub async fn record_grant(
        &self,
        grant: TokenGrantRecord,
        secrets: Vec<(String, String)>,
    ) -> Result<(), String> {
        self.store_header_secrets(secrets).await?;
        let issued_to_str = grant.issued_to.join(", ");
        let short_id = grant.short_id.clone();
        let upstream_host = host_from_url(&grant.upstream_url);
        let summary = format!(
            "Issued grant {} ({}, {} header(s)) for {}",
            grant.short_id,
            if grant.label.is_empty() {
                grant.service_name.as_str()
            } else {
                grant.label.as_str()
            },
            grant.headers.len(),
            if issued_to_str.is_empty() {
                "unspecified recipient"
            } else {
                issued_to_str.as_str()
            }
        );
        {
            let mut guard = self.data.write().await;
            for h in &grant.headers {
                guard.issued_tokens.push(IssuedTokenRecord {
                    token_id: h.token_id.clone(),
                    short_id: h.short_id.clone(),
                    label: grant.label.clone(),
                    issued_to: issued_to_str.clone(),
                    service_name: grant.service_name.clone(),
                    upstream_url: grant.upstream_url.clone(),
                    route_alias: None,
                    public_key_fingerprint: grant.public_key_fingerprint.clone(),
                    created_at: grant.created_at,
                    expires_at: None,
                    revoked_at: None,
                    revoke_reason: None,
                    grant_id: Some(grant.grant_id.clone()),
                    header_name: Some(h.name.clone()),
                });
            }
            if guard.issued_tokens.len() > MAX_ISSUED_RECORDS {
                let excess = guard.issued_tokens.len() - MAX_ISSUED_RECORDS;
                guard.issued_tokens.drain(0..excess);
            }
            guard.grants.push(grant);
            if guard.grants.len() > MAX_ISSUED_RECORDS {
                let excess = guard.grants.len() - MAX_ISSUED_RECORDS;
                guard.grants.drain(0..excess);
            }
        }
        self.record_audit_and_persist(AuditEventInput {
            kind: "token.issued".to_string(),
            summary,
            upstream_host,
            token_short_id: Some(short_id),
            ..Default::default()
        })
        .await
    }

    pub async fn replace_grant(
        &self,
        grant_id: &str,
        updated: TokenGrantRecord,
        secrets: Vec<(String, String)>,
    ) -> Result<Option<TokenGrantRecord>, String> {
        self.store_header_secrets(secrets).await?;
        let now = now_secs();
        let issued_to_str = updated.issued_to.join(", ");
        let short_id = updated.short_id.clone();
        let upstream_host = host_from_url(&updated.upstream_url);

        let old_token_ids: Vec<String> = {
            let mut guard = self.data.write().await;
            let mut old_ids = Vec::new();
            let mut matched = false;
            for grant in &mut guard.grants {
                if grant.grant_id == grant_id || grant.short_id == grant_id {
                    old_ids = grant.headers.iter().map(|h| h.token_id.clone()).collect();
                    *grant = updated.clone();
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Ok(None);
            }
            for rec in &mut guard.issued_tokens {
                if old_ids.contains(&rec.token_id) {
                    rec.revoked_at = Some(now);
                    rec.revoke_reason = Some("rotated".to_string());
                }
            }
            for h in &updated.headers {
                guard.issued_tokens.push(IssuedTokenRecord {
                    token_id: h.token_id.clone(),
                    short_id: h.short_id.clone(),
                    label: updated.label.clone(),
                    issued_to: issued_to_str.clone(),
                    service_name: updated.service_name.clone(),
                    upstream_url: updated.upstream_url.clone(),
                    route_alias: None,
                    public_key_fingerprint: updated.public_key_fingerprint.clone(),
                    created_at: now,
                    expires_at: None,
                    revoked_at: None,
                    revoke_reason: None,
                    grant_id: Some(updated.grant_id.clone()),
                    header_name: Some(h.name.clone()),
                });
            }
            if guard.issued_tokens.len() > MAX_ISSUED_RECORDS {
                let excess = guard.issued_tokens.len() - MAX_ISSUED_RECORDS;
                guard.issued_tokens.drain(0..excess);
            }
            let mut live = self.live_revoked.write().await;
            for tid in &old_ids {
                guard.revoked_hashes.insert(tid.clone());
                live.insert(tid.clone());
            }
            old_ids
        };

        // Remove cached secrets for old revoked tokens
        {
            let mut cache = self.session_secrets.write().await;
            for tid in &old_token_ids {
                cache.remove(tid);
            }
        }
        if self.cipher_key.is_some()
            && let Ok(conn) = self.db.lock()
        {
            for tid in &old_token_ids {
                let _ = conn.execute(
                    "DELETE FROM encrypted_secrets WHERE token_id = ?1",
                    params![tid],
                );
            }
        }

        self.record_audit_and_persist(AuditEventInput {
            kind: "token.rotated".to_string(),
            summary: format!(
                "Rotated grant {} ({} header(s)); revoked {} previous token(s)",
                short_id,
                updated.headers.len(),
                old_token_ids.len()
            ),
            upstream_host,
            token_short_id: Some(short_id),
            ..Default::default()
        })
        .await?;

        Ok(Some(updated))
    }

    pub async fn get_grant(&self, grant_id: &str) -> Option<TokenGrantRecord> {
        let guard = self.data.read().await;
        guard
            .grants
            .iter()
            .find(|g| g.grant_id == grant_id || g.short_id == grant_id)
            .cloned()
    }

    pub async fn update_grant_metadata(
        &self,
        grant_id: &str,
        label: &str,
        issued_to: Vec<String>,
    ) -> Result<Option<TokenGrantRecord>, String> {
        let clean_label = label.trim().to_string();
        let clean_users: Vec<String> = issued_to
            .into_iter()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .collect();
        let issued_to_str = clean_users.join(", ");
        let updated = {
            let mut guard = self.data.write().await;
            let mut found = None;
            let mut full_gid = String::new();
            for grant in &mut guard.grants {
                if grant.grant_id == grant_id || grant.short_id == grant_id {
                    grant.label = clean_label.clone();
                    grant.issued_to = clean_users.clone();
                    full_gid = grant.grant_id.clone();
                    found = Some(grant.clone());
                    break;
                }
            }
            if found.is_some() {
                for rec in &mut guard.issued_tokens {
                    if rec.grant_id.as_deref() == Some(&full_gid) {
                        rec.label = clean_label.clone();
                        rec.issued_to = issued_to_str.clone();
                    }
                }
            }
            found
        };
        if let Some(ref grant) = updated {
            self.record_audit_and_persist(AuditEventInput {
                kind: "token.updated".to_string(),
                summary: format!("Updated metadata for grant {}", grant.short_id),
                token_short_id: Some(grant.short_id.clone()),
                ..Default::default()
            })
            .await?;
        }
        Ok(updated)
    }

    pub async fn revoke_grant(
        &self,
        grant_id: &str,
        reason: Option<String>,
    ) -> Result<Option<TokenGrantRecord>, String> {
        let reason = reason
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty());
        let now = now_secs();
        let updated = {
            let mut guard = self.data.write().await;
            let mut found = None;
            let mut token_ids = Vec::new();
            let mut full_gid = String::new();
            for grant in &mut guard.grants {
                if grant.grant_id == grant_id || grant.short_id == grant_id {
                    grant.revoked_at = Some(now);
                    full_gid = grant.grant_id.clone();
                    for h in &grant.headers {
                        token_ids.push(h.token_id.clone());
                    }
                    found = Some(grant.clone());
                    break;
                }
            }
            if found.is_none() {
                return Ok(None);
            }
            for rec in &mut guard.issued_tokens {
                if rec.grant_id.as_deref() == Some(&full_gid) || token_ids.contains(&rec.token_id) {
                    rec.revoked_at = Some(now);
                    rec.revoke_reason = reason.clone();
                }
            }
            let mut live = self.live_revoked.write().await;
            for tid in token_ids {
                guard.revoked_hashes.insert(tid.clone());
                live.insert(tid);
            }
            found
        };
        if let Some(ref grant) = updated {
            let remove_keys = vec![format!("grant_tokens:{}", grant.grant_id)];
            self.remove_cached_keys(&remove_keys).await;
            self.record_audit_and_persist(AuditEventInput {
                kind: "token.revoked".to_string(),
                summary: format!("Revoked grant {}", grant.short_id),
                token_short_id: Some(grant.short_id.clone()),
                ..Default::default()
            })
            .await?;
        }
        Ok(updated)
    }

    pub async fn revoke_token(
        &self,
        token_id: &str,
        reason: Option<String>,
    ) -> Result<Option<IssuedTokenRecord>, String> {
        let reason = reason
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty());
        let updated = {
            let mut guard = self.data.write().await;
            let now = now_secs();
            let mut found = None;
            let mut full_hash = token_id.to_string();
            for rec in &mut guard.issued_tokens {
                if rec.token_id == token_id || rec.short_id == token_id {
                    rec.revoked_at = Some(now);
                    rec.revoke_reason = reason.clone();
                    full_hash = rec.token_id.clone();
                    found = Some(rec.clone());
                    break;
                }
            }
            if found.is_none() && token_id.len() != 64 {
                return Ok(None);
            }
            guard.revoked_hashes.insert(full_hash.clone());
            self.live_revoked.write().await.insert(full_hash);
            found
        };
        let short = updated
            .as_ref()
            .map(|r| r.short_id.clone())
            .unwrap_or_else(|| token_id.chars().take(12).collect());
        self.record_audit_and_persist(AuditEventInput {
            kind: "token.revoked".to_string(),
            summary: format!("Revoked token {short}"),
            token_short_id: Some(short),
            ..Default::default()
        })
        .await?;
        Ok(updated)
    }

    pub async fn unrevoke_token(
        &self,
        token_id: &str,
    ) -> Result<Option<IssuedTokenRecord>, String> {
        let updated = {
            let mut guard = self.data.write().await;
            let mut found = None;
            let mut full_hash = token_id.to_string();
            for rec in &mut guard.issued_tokens {
                if rec.token_id == token_id || rec.short_id == token_id {
                    rec.revoked_at = None;
                    rec.revoke_reason = None;
                    full_hash = rec.token_id.clone();
                    found = Some(rec.clone());
                    break;
                }
            }
            if found.is_none() && !guard.revoked_hashes.contains(token_id) {
                return Ok(None);
            }
            guard.revoked_hashes.remove(&full_hash);
            self.live_revoked.write().await.remove(&full_hash);
            found
        };
        let short = updated
            .as_ref()
            .map(|r| r.short_id.clone())
            .unwrap_or_else(|| token_id.chars().take(12).collect());
        self.record_audit_and_persist(AuditEventInput {
            kind: "token.unrevoked".to_string(),
            summary: format!("Restored token {short}"),
            token_short_id: Some(short),
            ..Default::default()
        })
        .await?;
        Ok(updated)
    }

    pub async fn delete_token_record(&self, token_id: &str) -> Result<bool, String> {
        let removed_hash = {
            let mut guard = self.data.write().await;
            let matched = guard
                .issued_tokens
                .iter()
                .find(|r| r.token_id == token_id || r.short_id == token_id)
                .map(|r| r.token_id.clone());
            let Some(hash) = matched else {
                return Ok(false);
            };
            guard.issued_tokens.retain(|r| r.token_id != hash);
            guard.revoked_hashes.remove(&hash);
            self.live_revoked.write().await.remove(&hash);
            hash
        };
        self.record_audit_and_persist(AuditEventInput {
            kind: "token.record_deleted".to_string(),
            summary: format!(
                "Removed ledger entry {}",
                removed_hash.chars().take(12).collect::<String>()
            ),
            token_short_id: Some(removed_hash.chars().take(12).collect()),
            ..Default::default()
        })
        .await?;
        Ok(true)
    }

    pub async fn record_relay_hit(
        &self,
        token_ids: &[String],
        status: u16,
        is_error: bool,
    ) -> Result<(), String> {
        if token_ids.is_empty() {
            return Ok(());
        }
        let now = now_secs();
        let day = utc_day(now);
        let guard = self.data.read().await;
        // Deduplicate by grant_id if multiple tokens belong to one multi-header grant
        // so one multi-header request counts as 1 request against that grant.
        let mut seen_grants: HashSet<String> = HashSet::new();
        let mut entries: Vec<(String, String)> = Vec::new();
        for tid in token_ids {
            let grant_id = guard
                .issued_tokens
                .iter()
                .find(|r| &r.token_id == tid)
                .and_then(|r| r.grant_id.clone())
                .unwrap_or_else(|| tid.clone());
            if seen_grants.insert(grant_id.clone()) {
                entries.push((grant_id, tid.clone()));
            }
        }
        drop(guard);

        let conn = self.db.lock().map_err(|_| "sqlite lock poisoned")?;
        for (grant_id, token_id) in entries {
            conn.execute(
                "INSERT INTO request_events_raw (day, grant_id, token_id, status, is_error, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    day,
                    grant_id,
                    token_id,
                    i64::from(status),
                    if is_error { 1i64 } else { 0i64 },
                    now as i64
                ],
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub fn reconcile_daily_stats(&self, include_today: bool) -> Result<usize, String> {
        let today = utc_day(now_secs());
        let metadata: HashMap<String, (String, String, String)> = {
            if let Ok(guard) = self.data.try_read() {
                let mut m = HashMap::new();
                for g in &guard.grants {
                    let users_json =
                        serde_json::to_string(&g.issued_to).unwrap_or_else(|_| "[]".into());
                    m.insert(
                        g.grant_id.clone(),
                        (g.label.clone(), g.upstream_url.clone(), users_json),
                    );
                }
                for r in &guard.issued_tokens {
                    let gid = r.grant_id.clone().unwrap_or_else(|| r.token_id.clone());
                    m.entry(gid).or_insert_with(|| {
                        let users: Vec<String> = r
                            .issued_to
                            .split(',')
                            .map(|u| u.trim().to_string())
                            .filter(|u| !u.is_empty())
                            .collect();
                        let users_json =
                            serde_json::to_string(&users).unwrap_or_else(|_| "[]".into());
                        (r.label.clone(), r.upstream_url.clone(), users_json)
                    });
                }
                m
            } else {
                HashMap::new()
            }
        };

        let mut conn = self.db.lock().map_err(|_| "sqlite lock poisoned")?;
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let rows: Vec<(String, String, String, i64, i64)> = {
            let sql = if include_today {
                "SELECT day, grant_id, MIN(token_id),
                        SUM(CASE WHEN is_error = 0 THEN 1 ELSE 0 END),
                        SUM(CASE WHEN is_error != 0 THEN 1 ELSE 0 END)
                 FROM request_events_raw
                 GROUP BY day, grant_id"
            } else {
                "SELECT day, grant_id, MIN(token_id),
                        SUM(CASE WHEN is_error = 0 THEN 1 ELSE 0 END),
                        SUM(CASE WHEN is_error != 0 THEN 1 ELSE 0 END)
                 FROM request_events_raw
                 WHERE day < ?1
                 GROUP BY day, grant_id"
            };
            let mut stmt = tx.prepare(sql).map_err(|e| e.to_string())?;
            let mapper = |row: &rusqlite::Row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            };
            if include_today {
                stmt.query_map([], mapper)
            } else {
                stmt.query_map(params![today], mapper)
            }
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
        };

        let count = rows.len();
        for (day, grant_id, token_id, reqs, errs) in rows {
            let (label, url, users_json) = metadata
                .get(&grant_id)
                .cloned()
                .unwrap_or_else(|| (String::new(), String::new(), "[]".to_string()));
            tx.execute(
                "INSERT INTO daily_token_stats (day, grant_id, token_id, label, upstream_url, issued_to_json, requests, errors)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(day, grant_id) DO UPDATE SET
                   requests = daily_token_stats.requests + excluded.requests,
                   errors = daily_token_stats.errors + excluded.errors,
                   label = CASE WHEN excluded.label != '' THEN excluded.label ELSE daily_token_stats.label END,
                   upstream_url = CASE WHEN excluded.upstream_url != '' THEN excluded.upstream_url ELSE daily_token_stats.upstream_url END,
                   issued_to_json = CASE WHEN excluded.issued_to_json != '[]' THEN excluded.issued_to_json ELSE daily_token_stats.issued_to_json END",
                params![day, grant_id, token_id, label, url, users_json, reqs, errs],
            )
            .map_err(|e| e.to_string())?;
        }
        if include_today {
            tx.execute("DELETE FROM request_events_raw", [])
                .map_err(|e| e.to_string())?;
        } else {
            tx.execute(
                "DELETE FROM request_events_raw WHERE day < ?1",
                params![today],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(count)
    }

    pub async fn usage_summary(&self) -> UsageSummary {
        let today = utc_day(now_secs());
        let guard = self.data.read().await;
        let mut meta_by_grant: HashMap<String, (String, String, Vec<String>)> = HashMap::new();
        for g in &guard.grants {
            meta_by_grant.insert(
                g.grant_id.clone(),
                (g.label.clone(), g.upstream_url.clone(), g.issued_to.clone()),
            );
        }
        for r in &guard.issued_tokens {
            let gid = r.grant_id.clone().unwrap_or_else(|| r.token_id.clone());
            meta_by_grant.entry(gid).or_insert_with(|| {
                let users: Vec<String> = r
                    .issued_to
                    .split(',')
                    .map(|u| u.trim().to_string())
                    .filter(|u| !u.is_empty())
                    .collect();
                (r.label.clone(), r.upstream_url.clone(), users)
            });
        }
        drop(guard);

        let Ok(conn) = self.db.lock() else {
            return UsageSummary {
                today,
                today_requests: 0,
                total_requests: 0,
                today_errors: 0,
                daily_stats: Vec::new(),
            };
        };

        let sql = "
            SELECT day, grant_id, MIN(token_id), MAX(label), MAX(upstream_url), MAX(issued_to_json),
                   SUM(requests) AS reqs, SUM(errors) AS errs
            FROM (
                SELECT day, grant_id, token_id, label, upstream_url, issued_to_json, requests, errors
                FROM daily_token_stats
                UNION ALL
                SELECT day, grant_id, token_id, '' AS label, '' AS upstream_url, '[]' AS issued_to_json,
                       CASE WHEN is_error = 0 THEN 1 ELSE 0 END AS requests,
                       CASE WHEN is_error != 0 THEN 1 ELSE 0 END AS errors
                FROM request_events_raw
            )
            GROUP BY day, grant_id
            ORDER BY day DESC, reqs DESC
            LIMIT 500
        ";

        let mut daily_stats = Vec::new();
        if let Ok(mut stmt) = conn.prepare(sql)
            && let Ok(rows) = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                ))
            })
        {
            for row in rows.flatten() {
                let (day, grant_id, token_id, db_label, db_url, users_json, reqs, errs) = row;
                let (label, upstream_url, issued_to) = if let Some(m) = meta_by_grant.get(&grant_id)
                {
                    m.clone()
                } else {
                    let parsed_users: Vec<String> =
                        serde_json::from_str(&users_json).unwrap_or_default();
                    (db_label, db_url, parsed_users)
                };
                daily_stats.push(DailyUsageStat {
                    day,
                    grant_id,
                    token_id,
                    label,
                    upstream_url,
                    issued_to,
                    requests: reqs.max(0) as u64,
                    errors: errs.max(0) as u64,
                });
            }
        }

        let today_requests = daily_stats
            .iter()
            .filter(|s| s.day == today)
            .map(|s| s.requests)
            .sum();
        let total_requests = daily_stats.iter().map(|s| s.requests).sum();
        let today_errors = daily_stats
            .iter()
            .filter(|s| s.day == today)
            .map(|s| s.errors)
            .sum();

        UsageSummary {
            today,
            today_requests,
            total_requests,
            today_errors,
            daily_stats,
        }
    }

    pub async fn clear_audit(&self) -> Result<(), String> {
        {
            let mut guard = self.data.write().await;
            guard.audit_log.clear();
        }
        self.persist().await
    }

    pub async fn record_audit_and_persist(&self, input: AuditEventInput) -> Result<(), String> {
        self.push_audit(input).await;
        self.persist().await
    }

    pub async fn push_audit(&self, input: AuditEventInput) {
        let event = AuditEvent {
            id: self.next_event_id.fetch_add(1, Ordering::SeqCst),
            timestamp: now_secs(),
            kind: input.kind,
            summary: input.summary,
            route: input.route,
            upstream_host: input.upstream_host,
            status: input.status,
            error_code: input.error_code,
            latency_ms: input.latency_ms,
            token_short_id: input.token_short_id,
        };
        let mut guard = self.data.write().await;
        guard.audit_log.push_back(event);
        while guard.audit_log.len() > MAX_AUDIT_EVENTS {
            guard.audit_log.pop_front();
        }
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

fn init_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS encrypted_secrets (
            token_id TEXT PRIMARY KEY,
            secret_blob BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS request_events_raw (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            day TEXT NOT NULL,
            grant_id TEXT NOT NULL,
            token_id TEXT NOT NULL,
            status INTEGER NOT NULL,
            is_error INTEGER NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_raw_day_grant ON request_events_raw(day, grant_id);
        CREATE TABLE IF NOT EXISTS daily_token_stats (
            day TEXT NOT NULL,
            grant_id TEXT NOT NULL,
            token_id TEXT NOT NULL,
            label TEXT NOT NULL,
            upstream_url TEXT NOT NULL,
            issued_to_json TEXT NOT NULL,
            requests INTEGER NOT NULL DEFAULT 0,
            errors INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (day, grant_id)
        );
        ",
    )
    .map_err(|e| format!("failed to initialize sqlite schema: {e}"))
}

fn get_or_create_salt(conn: &Connection) -> Result<[u8; 32], String> {
    let existing: Option<Vec<u8>> = conn
        .query_row("SELECT value FROM meta WHERE key = 'salt'", [], |row| {
            row.get(0)
        })
        .optional()
        .map_err(|e| e.to_string())?;
    if let Some(bytes) = existing
        && bytes.len() == 32
    {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        return Ok(arr);
    }
    let salt = random_salt();
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('salt', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![salt.to_vec()],
    )
    .map_err(|e| e.to_string())?;
    Ok(salt)
}

fn write_sqlite_state(
    conn: &Connection,
    cipher_key: Option<&[u8; 32]>,
    data: &StoreData,
) -> Result<(), String> {
    let json = Zeroizing::new(serde_json::to_vec(data).map_err(|e| e.to_string())?);
    let (blob, encrypted_flag): (Vec<u8>, &[u8]) = match cipher_key {
        Some(key) => (
            encrypt_store_blob(key, &json).map_err(|_| "failed to encrypt store")?,
            b"1",
        ),
        None => (json.to_vec(), b"0"),
    };
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('encrypted_flag', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![encrypted_flag],
    )
    .map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('state_blob', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![blob],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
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

fn builtin_templates() -> Vec<ServiceTemplate> {
    vec![
        ServiceTemplate {
            id: "builtin-github-enterprise".to_string(),
            name: "GitHub Enterprise".to_string(),
            upstream_url: "https://api.github.com".to_string(),
            route_alias: "github".to_string(),
            auth_header: "Authorization".to_string(),
            auth_prefix: String::new(),
            basic_user: None,
            default_ttl_secs: None,
            notes: "GitHub token + optional Enterprise Account ID".to_string(),
            builtin: true,
            headers: vec![
                TemplateHeader {
                    name: "Authorization".to_string(),
                    placeholder: "ghp_... (or full header value)".to_string(),
                },
                TemplateHeader {
                    name: "X-Enterprise-Account-Id".to_string(),
                    placeholder: "Enterprise Account ID".to_string(),
                },
            ],
        },
        ServiceTemplate {
            id: "builtin-openai".to_string(),
            name: "OpenAI".to_string(),
            upstream_url: "https://api.openai.com/v1".to_string(),
            route_alias: "openai".to_string(),
            auth_header: "Authorization".to_string(),
            auth_prefix: String::new(),
            basic_user: None,
            default_ttl_secs: None,
            notes: "OpenAI-compatible LLM endpoint".to_string(),
            builtin: true,
            headers: vec![TemplateHeader {
                name: "Authorization".to_string(),
                placeholder: "sk-...".to_string(),
            }],
        },
        ServiceTemplate {
            id: "builtin-anthropic".to_string(),
            name: "Anthropic".to_string(),
            upstream_url: "https://api.anthropic.com".to_string(),
            route_alias: "anthropic".to_string(),
            auth_header: "x-api-key".to_string(),
            auth_prefix: String::new(),
            basic_user: None,
            default_ttl_secs: None,
            notes: "Anthropic Claude Messages API".to_string(),
            builtin: true,
            headers: vec![TemplateHeader {
                name: "x-api-key".to_string(),
                placeholder: "sk-ant-...".to_string(),
            }],
        },
        ServiceTemplate {
            id: "builtin-gitlab".to_string(),
            name: "GitLab".to_string(),
            upstream_url: "https://gitlab.com/api/v4".to_string(),
            route_alias: "gitlab".to_string(),
            auth_header: "PRIVATE-TOKEN".to_string(),
            auth_prefix: String::new(),
            basic_user: None,
            default_ttl_secs: None,
            notes: "GitLab REST v4 PAT / project token".to_string(),
            builtin: true,
            headers: vec![TemplateHeader {
                name: "PRIVATE-TOKEN".to_string(),
                placeholder: "glpat-...".to_string(),
            }],
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_keypair;

    #[tokio::test]
    async fn persists_keys_routes_tokens_and_revocations() {
        let dir = std::env::temp_dir().join(format!("seal-shadow-store-test-{}", now_secs()));
        let _ = std::fs::remove_dir_all(&dir);

        let store = Store::open(Some(dir.clone())).unwrap();
        let (pub_key, _) = generate_keypair();
        let saved_key = store.save_public_key("Central", &pub_key).await.unwrap();
        let route = store
            .save_route(
                "gitlab",
                Some("https://gitlab.com/api/v4".to_string()),
                "GitLab".to_string(),
                true,
            )
            .await
            .unwrap();
        assert_eq!(route.alias, "gitlab");

        let token_id = sha256_hex(b"shd_v1_dummy");
        store
            .record_issued_token(IssuedTokenRecord {
                token_id: token_id.clone(),
                short_id: token_id[..12].to_string(),
                label: "dev-token".to_string(),
                issued_to: "alice@example.com".to_string(),
                service_name: "GitLab API v4".to_string(),
                upstream_url: "https://gitlab.com/api/v4".to_string(),
                route_alias: Some("gitlab".to_string()),
                public_key_fingerprint: saved_key.fingerprint.clone(),
                created_at: now_secs(),
                expires_at: None,
                revoked_at: None,
                revoke_reason: None,
                grant_id: None,
                header_name: None,
            })
            .await
            .unwrap();
        store
            .revoke_token(&token_id, Some("rotated".to_string()))
            .await
            .unwrap();
        assert!(store.live_revoked().read().await.contains(&token_id));

        let reopened = Store::open(Some(dir.clone())).unwrap();
        let snap = reopened.snapshot().await;
        assert_eq!(snap.public_keys.len(), 1);
        assert_eq!(snap.routes.len(), 1);
        assert_eq!(snap.issued_tokens.len(), 1);
        assert!(reopened.live_revoked().read().await.contains(&token_id));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn encrypted_sqlite_round_trip_and_wrong_key_rejected() {
        let dir = std::env::temp_dir().join(format!("seal-shadow-enc-test-{}", now_secs()));
        let _ = std::fs::remove_dir_all(&dir);

        let store = Store::open_with_key(Some(dir.clone()), Some("my-secret-passphrase")).unwrap();
        store.set_token_tag(Some("apl")).await.unwrap();
        let (pub_key, priv_key) = generate_keypair();
        store.save_public_key("Org Key", &pub_key).await.unwrap();
        store
            .save_keypair_config(&SavedKeypairConfig {
                private_key: priv_key.to_string(),
                local_base: "http://127.0.0.1:9001".to_string(),
                token_tag: "apl".to_string(),
            })
            .unwrap();

        assert!(Store::open_with_key(Some(dir.clone()), Some("wrong-key")).is_err());
        assert!(Store::open_with_key(Some(dir.clone()), None).is_err());

        let reopened =
            Store::open_with_key(Some(dir.clone()), Some("my-secret-passphrase")).unwrap();
        let snap = reopened.snapshot().await;
        assert_eq!(snap.token_tag, "apl");
        assert!(snap.encrypted_persistence);
        assert!(snap.has_saved_keypair);
        let cfg = reopened.load_saved_keypair().unwrap().unwrap();
        assert_eq!(cfg.local_base, "http://127.0.0.1:9001");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn daily_request_tracking_and_reconciliation() {
        let store = Store::ephemeral();
        let token_id = sha256_hex(b"shd_apl_test");
        store
            .record_grant(
                TokenGrantRecord {
                    grant_id: "grant_1".to_string(),
                    short_id: "grant_1".to_string(),
                    label: "github-dev".to_string(),
                    issued_to: vec!["alice@co.com".to_string(), "bob@co.com".to_string()],
                    service_name: "GitHub".to_string(),
                    upstream_url: "https://api.github.com".to_string(),
                    public_key_fingerprint: "abcd1234".to_string(),
                    headers: vec![TokenGrantHeader {
                        name: "Authorization".to_string(),
                        token_id: token_id.clone(),
                        short_id: token_id[..12].to_string(),
                    }],
                    created_at: now_secs(),
                    revoked_at: None,
                    requests: 0,
                    today_requests: 0,
                },
                vec![(token_id.clone(), "ghp_secret".to_string())],
            )
            .await
            .unwrap();

        store
            .record_relay_hit(std::slice::from_ref(&token_id), 200, false)
            .await
            .unwrap();
        store
            .record_relay_hit(std::slice::from_ref(&token_id), 200, false)
            .await
            .unwrap();
        store
            .record_relay_hit(std::slice::from_ref(&token_id), 401, true)
            .await
            .unwrap();

        let summary_before = store.usage_summary().await;
        assert_eq!(summary_before.today_requests, 2);
        assert_eq!(summary_before.today_errors, 1);

        let reconciled = store.reconcile_daily_stats(true).unwrap();
        assert_eq!(reconciled, 1);

        let summary_after = store.usage_summary().await;
        assert_eq!(summary_after.today_requests, 2);
        assert_eq!(summary_after.today_errors, 1);
        assert_eq!(summary_after.total_requests, 2);
    }

    #[test]
    fn validates_route_aliases() {
        assert_eq!(normalize_alias("GitLab_1").unwrap(), "gitlab_1");
        assert!(normalize_alias("health").is_err());
        assert!(normalize_alias("bad/slash").is_err());
        assert!(normalize_alias("").is_err());
    }
}

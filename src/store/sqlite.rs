//! Where the store lives on disk, and reading and writing it in SQLite.

use super::*;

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
    // Windows does not normally set HOME.
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let trimmed = local.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("seal-shadow"));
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

pub(super) fn init_schema(conn: &Connection) -> Result<(), String> {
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

pub(super) fn get_or_create_salt(conn: &Connection) -> Result<[u8; 32], String> {
    let existing: Option<Vec<u8>> = conn
        .query_row("SELECT value FROM meta WHERE key = 'salt'", [], |row| {
            row.get(0)
        })
        .optional()
        .map_err(|e| e.to_string())?;
    if let Some(salt) = existing.and_then(|bytes| <[u8; 32]>::try_from(bytes).ok()) {
        return Ok(salt);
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

pub(super) fn write_sqlite_state(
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

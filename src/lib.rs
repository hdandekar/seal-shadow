pub mod crypto;
pub mod db;
pub mod relay;
pub mod store;
pub mod ui;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedEnvelope {
    pub v: u32,
    pub url: String,
    pub secret: Zeroizing<String>,
    pub basic_user: Option<String>,
    pub exp: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    /// Lower-case name of the only request header this token may appear in.
    /// Absent on tokens sealed before header binding existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Upper-case HTTP methods the token may be used with. Empty allows any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Upstream path patterns, relative to `url`, the token may reach. A
    /// pattern matches its path and everything below it; `*` matches one
    /// path segment. Empty allows any path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
}

impl SealedEnvelope {
    pub fn secret(&self) -> Zeroizing<String> {
        Zeroizing::new(self.secret.to_string())
    }
}

pub async fn resolve_for_seal(host: &str, port: u16) -> Result<Vec<std::net::IpAddr>, String> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse() {
        return Ok(vec![ip]);
    }
    let resolved = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| "failed to resolve upstream host".to_string())?;
    Ok(resolved.map(|address| address.ip()).collect())
}

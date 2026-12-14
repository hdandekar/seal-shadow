//! The records the store keeps and the shapes it returns.

use super::*;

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basic_user: Option<String>,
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

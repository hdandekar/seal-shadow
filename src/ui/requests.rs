//! The JSON bodies the web page sends to the admin API.

use super::*;

#[derive(Deserialize)]
pub(super) struct SealRequest {
    pub(super) public_key: String,
    pub(super) url: String,
    pub(super) secret: Zeroizing<String>,
    pub(super) basic_user: Option<String>,
    pub(super) ttl: Option<u64>,
    #[serde(default)]
    pub(super) label: Option<String>,
    #[serde(default)]
    pub(super) issued_to: Option<String>,
    #[serde(default)]
    pub(super) service_name: Option<String>,
    #[serde(default)]
    pub(super) route_alias: Option<String>,
    #[serde(default)]
    pub(super) record_issuance: Option<bool>,
    /// Bind the token to this request header; it is rejected anywhere else.
    #[serde(default)]
    pub(super) header: Option<String>,
    /// Limit the token to these HTTP methods (empty: any).
    #[serde(default)]
    pub(super) methods: Vec<String>,
    /// Limit the token to these upstream path patterns (empty: any).
    #[serde(default)]
    pub(super) paths: Vec<String>,
}

#[derive(Deserialize)]
pub(super) struct StartRelayRequest {
    pub(super) local_base: String,
    pub(super) private_key: Zeroizing<String>,
    #[serde(default)]
    pub(super) connect_timeout: Option<u64>,
    #[serde(default)]
    pub(super) idle_timeout: Option<u64>,
}

#[derive(Deserialize)]
pub(super) struct LockRelayRequest {
    pub(super) force: bool,
}

#[derive(Deserialize)]
pub(super) struct SaveKeyRequest {
    pub(super) name: String,
    pub(super) public_key: String,
}

#[derive(Deserialize)]
pub(super) struct SaveTemplateRequest {
    #[serde(default)]
    pub(super) id: String,
    pub(super) name: String,
    pub(super) upstream_url: String,
    #[serde(default)]
    pub(super) route_alias: String,
    #[serde(default)]
    pub(super) auth_header: String,
    #[serde(default)]
    pub(super) auth_prefix: String,
    #[serde(default)]
    pub(super) basic_user: Option<String>,
    #[serde(default)]
    pub(super) default_ttl_secs: Option<u64>,
    #[serde(default)]
    pub(super) notes: String,
    #[serde(default)]
    pub(super) headers: Vec<TemplateHeader>,
}

#[derive(Deserialize)]
pub(super) struct SetPrefixRequest {
    #[serde(default)]
    pub(super) tag: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct LoadKeyRequest {
    pub(super) key: String,
    #[serde(default)]
    pub(super) name: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct GrantHeaderInput {
    pub(super) name: String,
    pub(super) secret: Zeroizing<String>,
}

#[derive(Deserialize)]
pub(super) struct CreateGrantRequest {
    pub(super) public_key: String,
    pub(super) url: String,
    #[serde(default)]
    pub(super) label: Option<String>,
    #[serde(default)]
    pub(super) issued_to: Vec<String>,
    pub(super) headers: Vec<GrantHeaderInput>,
    /// For Basic-auth services: the username (often an email)
    /// the token may be sent with. The token is refused with any other.
    #[serde(default)]
    pub(super) basic_user: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct UpdateGrantMetaRequest {
    #[serde(default)]
    pub(super) label: String,
    #[serde(default)]
    pub(super) issued_to: Vec<String>,
}

#[derive(Deserialize)]
pub(super) struct RotateHeaderInput {
    pub(super) name: String,
    #[serde(default)]
    pub(super) secret: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
pub(super) struct RotateGrantRequest {
    pub(super) public_key: String,
    pub(super) url: String,
    #[serde(default)]
    pub(super) label: String,
    #[serde(default)]
    pub(super) issued_to: Vec<String>,
    #[serde(default = "default_true")]
    pub(super) revoke_old: bool,
    pub(super) headers: Vec<RotateHeaderInput>,
}

#[derive(Deserialize)]
pub(super) struct TestInspectRequest {
    pub(super) method: String,
    pub(super) path: String,
    #[serde(default)]
    pub(super) header_lines: Vec<String>,
    #[serde(default)]
    pub(super) reveal: bool,
}

#[derive(Deserialize)]
pub(super) struct SaveRouteRequest {
    pub(super) alias: String,
    #[serde(default)]
    pub(super) upstream_base: Option<String>,
    #[serde(default)]
    pub(super) description: String,
    #[serde(default = "default_true")]
    pub(super) enabled: bool,
}

#[derive(Deserialize)]
pub(super) struct RevokeTokenRequest {
    #[serde(default)]
    pub(super) reason: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct TestRequest {
    pub(super) method: String,
    pub(super) path: String,
    #[serde(default)]
    pub(super) token: Option<String>,
    #[serde(default)]
    pub(super) placement: Option<String>,
    #[serde(default)]
    pub(super) header_name: Option<String>,
    #[serde(default)]
    pub(super) header_prefix: Option<String>,
    #[serde(default)]
    pub(super) basic_user: Option<String>,
    #[serde(default)]
    pub(super) query_param: Option<String>,
    #[serde(default)]
    pub(super) body: Option<String>,
    #[serde(default)]
    pub(super) content_type: Option<String>,
}

pub(super) fn default_true() -> bool {
    true
}

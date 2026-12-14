#[cfg(not(feature = "test-ssrf-bypass"))]
use crate::relay::is_blocked_ip;
use crate::{
    SealedEnvelope,
    crypto::{
        CryptoError, generate_keypair, key_fingerprint, parse_private, parse_public,
        prefix_from_tag, public_from_private, short_token_id, token_hash,
    },
    relay::{Lifecycle, RelayState, find_tokens_with_prefix, ingress_error, relay},
    resolve_for_seal,
    store::{
        AuditEventInput, IssuedTokenRecord, SavedKeypairConfig, ServiceTemplate, Store,
        TemplateHeader, TokenGrantHeader, TokenGrantRecord,
    },
};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::Ordering,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpListener, sync::RwLock};
use zeroize::Zeroizing;

pub struct UiConfig {
    pub listen: SocketAddr,
    pub relay_listen: SocketAddr,
    pub admin_token: String,
    pub allow_remote_ui: bool,
    pub ephemeral_admin_token: bool,
}

#[derive(Clone)]
struct UiState {
    relay: std::sync::Arc<RwLock<Option<RelayState>>>,
    relay_listen: SocketAddr,
    store: Store,
    test_client: reqwest::Client,
}

#[derive(Deserialize)]
struct SealRequest {
    public_key: String,
    url: String,
    secret: Zeroizing<String>,
    basic_user: Option<String>,
    ttl: Option<u64>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    issued_to: Option<String>,
    #[serde(default)]
    service_name: Option<String>,
    #[serde(default)]
    route_alias: Option<String>,
    #[serde(default)]
    record_issuance: Option<bool>,
    /// Bind the token to this request header; it is rejected anywhere else.
    #[serde(default)]
    header: Option<String>,
    /// Limit the token to these HTTP methods (empty: any).
    #[serde(default)]
    methods: Vec<String>,
    /// Limit the token to these upstream path patterns (empty: any).
    #[serde(default)]
    paths: Vec<String>,
}

#[derive(Deserialize)]
struct StartRelayRequest {
    local_base: String,
    private_key: Zeroizing<String>,
    #[serde(default)]
    connect_timeout: Option<u64>,
    #[serde(default)]
    idle_timeout: Option<u64>,
}

#[derive(Deserialize)]
struct LockRelayRequest {
    force: bool,
}

#[derive(Deserialize)]
struct SaveKeyRequest {
    name: String,
    public_key: String,
}

#[derive(Deserialize)]
struct SaveTemplateRequest {
    #[serde(default)]
    id: String,
    name: String,
    upstream_url: String,
    #[serde(default)]
    route_alias: String,
    #[serde(default)]
    auth_header: String,
    #[serde(default)]
    auth_prefix: String,
    #[serde(default)]
    basic_user: Option<String>,
    #[serde(default)]
    default_ttl_secs: Option<u64>,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    headers: Vec<TemplateHeader>,
}

#[derive(Deserialize)]
struct SetPrefixRequest {
    #[serde(default)]
    tag: Option<String>,
}

#[derive(Deserialize)]
struct LoadKeyRequest {
    key: String,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct GrantHeaderInput {
    name: String,
    secret: Zeroizing<String>,
}

#[derive(Deserialize)]
struct CreateGrantRequest {
    public_key: String,
    url: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    issued_to: Vec<String>,
    headers: Vec<GrantHeaderInput>,
}

#[derive(Deserialize)]
struct UpdateGrantMetaRequest {
    #[serde(default)]
    label: String,
    #[serde(default)]
    issued_to: Vec<String>,
}

#[derive(Deserialize)]
struct RotateHeaderInput {
    name: String,
    #[serde(default)]
    secret: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
struct RotateGrantRequest {
    public_key: String,
    url: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    issued_to: Vec<String>,
    #[serde(default = "default_true")]
    revoke_old: bool,
    headers: Vec<RotateHeaderInput>,
}

#[derive(Deserialize)]
struct TestInspectRequest {
    method: String,
    path: String,
    #[serde(default)]
    header_lines: Vec<String>,
    #[serde(default)]
    reveal: bool,
}

#[derive(Deserialize)]
struct SaveRouteRequest {
    alias: String,
    #[serde(default)]
    upstream_base: Option<String>,
    #[serde(default)]
    description: String,
    #[serde(default = "default_true")]
    enabled: bool,
}

#[derive(Deserialize)]
struct RevokeTokenRequest {
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
struct TestRequest {
    method: String,
    path: String,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    placement: Option<String>,
    #[serde(default)]
    header_name: Option<String>,
    #[serde(default)]
    header_prefix: Option<String>,
    #[serde(default)]
    basic_user: Option<String>,
    #[serde(default)]
    query_param: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    content_type: Option<String>,
}

fn default_true() -> bool {
    true
}

pub async fn serve(
    listen: SocketAddr,
    relay_listen: SocketAddr,
    admin_token: String,
) -> Result<(), String> {
    serve_with_store(
        UiConfig {
            listen,
            relay_listen,
            admin_token,
            allow_remote_ui: false,
            ephemeral_admin_token: false,
        },
        Store::ephemeral(),
    )
    .await
}

fn build_ui_state(relay_listen: SocketAddr, store: Store) -> Result<UiState, String> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let test_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;
    Ok(UiState {
        relay: std::sync::Arc::new(RwLock::new(None)),
        relay_listen,
        store,
        test_client,
    })
}

fn build_relay_router(state: UiState) -> Router {
    Router::new()
        .route("/_seal-shadow/health", get(relay_health))
        .fallback(relay_request)
        .with_state(state)
}

fn local_base_for_port(saved_local_base: &str, port: u16) -> String {
    if let Ok(mut parsed) = reqwest::Url::parse(saved_local_base)
        && parsed.set_port(Some(port)).is_ok()
    {
        return parsed.to_string();
    }
    format!("http://127.0.0.1:{port}")
}

async fn restore_saved_keypair(state: &UiState) -> Result<bool, String> {
    let Ok(Some(saved)) = state.store.load_saved_keypair() else {
        return Ok(false);
    };
    let tag = state.store.token_tag().await;
    let active_tag = if tag.is_empty() {
        saved.token_tag.clone()
    } else {
        tag
    };
    if active_tag != state.store.token_tag().await && !active_tag.is_empty() {
        let _ = state.store.set_token_tag(Some(&active_tag)).await;
    }
    let adjusted_base = local_base_for_port(&saved.local_base, state.relay_listen.port());
    unlock_relay_internal(
        state,
        &adjusted_base,
        &saved.private_key,
        Duration::from_secs(10),
        Duration::from_secs(60),
        false,
    )
    .await
    .map_err(|(_, body)| {
        body.0
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("failed to unlock saved keypair")
            .to_string()
    })?;
    Ok(true)
}

fn spawn_relay_signals(relay: std::sync::Arc<RwLock<Option<RelayState>>>) {
    #[cfg(unix)]
    {
        let graceful_relay = relay.clone();
        tokio::spawn(async move {
            let mut sig =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())
                    .expect("SIGUSR1 handler");
            while sig.recv().await.is_some() {
                if let Some(state) = graceful_relay.read().await.as_ref() {
                    state.graceful_lock().await;
                }
            }
        });
        tokio::spawn(async move {
            let mut sig =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined2())
                    .expect("SIGUSR2 handler");
            while sig.recv().await.is_some() {
                if let Some(state) = relay.read().await.as_ref() {
                    state.forced_lock().await;
                }
            }
        });
    }
    #[cfg(not(unix))]
    let _ = relay;
}

pub async fn serve_proxy_only(relay_listen: SocketAddr, store: Store) -> Result<(), String> {
    let state = build_ui_state(relay_listen, store)?;
    let restored = restore_saved_keypair(&state).await?;
    if !restored {
        return Err(
            "no saved keypair found in store; run once without --proxy-only and with --key-env to set up a keypair"
                .to_string(),
        );
    }
    let relay_listener = TcpListener::bind(relay_listen)
        .await
        .map_err(|error| error.to_string())?;
    spawn_relay_signals(state.relay.clone());
    println!("seal-shadow proxy listening on http://{relay_listen} (proxy-only mode)");
    axum::serve(relay_listener, build_relay_router(state))
        .await
        .map_err(|error| error.to_string())
}

pub async fn serve_with_store(config: UiConfig, store: Store) -> Result<(), String> {
    if !config.allow_remote_ui && !is_loopback_listener(config.listen) {
        return Err(
            "the admin UI must bind to a loopback address (or pass --allow-remote-ui behind TLS/VPN)"
                .to_string(),
        );
    }
    if config.allow_remote_ui && !is_loopback_listener(config.listen) {
        eprintln!(
            "seal-shadow: WARNING: --allow-remote-ui is enabled on {}; place behind HTTPS/VPN so admin tokens and upstream keys are never sent over plain HTTP",
            config.listen
        );
    }

    let state = build_ui_state(config.relay_listen, store)?;
    let ui_listener = TcpListener::bind(config.listen)
        .await
        .map_err(|error| error.to_string())?;
    let relay_listener = TcpListener::bind(config.relay_listen)
        .await
        .map_err(|error| error.to_string())?;

    let _ = restore_saved_keypair(&state).await;
    spawn_relay_signals(state.relay.clone());

    let relay_app = build_relay_router(state.clone());
    tokio::spawn(async move {
        if let Err(error) = axum::serve(relay_listener, relay_app).await {
            eprintln!("seal-shadow relay listener: {error}");
        }
    });

    let ephemeral_admin_token_display = config
        .ephemeral_admin_token
        .then(|| config.admin_token.clone());
    let api = Router::new()
        .route("/session", get(session_info))
        .route("/overview", get(overview))
        .route("/setup/prefix", post(set_prefix))
        .route("/setup/load-key", post(load_key))
        .route("/keygen", post(keygen))
        .route("/keys", get(list_keys).post(save_key))
        .route("/keys/{id}", delete(delete_key))
        .route("/templates", get(list_templates).post(save_template))
        .route("/templates/{id}", delete(delete_template))
        .route("/routes", get(list_routes).post(save_route))
        .route("/routes/{alias}", delete(delete_route))
        .route("/seal", post(seal_key))
        .route("/grants", post(create_grant))
        .route("/grants/{id}", patch(update_grant_meta))
        .route("/grants/{id}/tokens", get(get_grant_tokens))
        .route("/grants/{id}/rotate", post(rotate_grant))
        .route("/grants/{id}/revoke", post(revoke_grant))
        .route("/tokens", get(list_tokens))
        .route("/tokens/{id}", delete(delete_token_record))
        .route("/tokens/{id}/revoke", post(revoke_token))
        .route("/tokens/{id}/unrevoke", post(unrevoke_token))
        .route("/relay/start", post(start_relay))
        .route("/relay/lock", post(lock_relay))
        .route("/relay/status", get(relay_status))
        .route("/usage", get(get_usage))
        .route("/usage/reconcile", post(reconcile_usage))
        .route("/audit", get(list_audit))
        .route("/audit/clear", post(clear_audit))
        .route("/test-request", post(run_test_request))
        .route("/test-inspect", post(run_test_inspect))
        .route_layer(middleware::from_fn_with_state(
            config.admin_token,
            authenticate,
        ));
    let app = Router::new()
        .route("/", get(index))
        .nest("/api", api)
        .with_state(state);

    println!("seal-shadow UI listening on http://{}", config.listen);
    println!(
        "seal-shadow proxy listening on http://{}",
        config.relay_listen
    );
    if let Some(temp_token) = ephemeral_admin_token_display {
        println!("seal-shadow temporary admin token: {temp_token}");
        if is_loopback_listener(config.listen) {
            println!(
                "seal-shadow quick open: http://{}/#token={temp_token}",
                config.listen
            );
        }
    }
    axum::serve(ui_listener, app)
        .await
        .map_err(|error| error.to_string())
}

async fn authenticate(
    State(expected): State<String>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    if !has_valid_bearer_token(request.headers(), &expected) {
        return (
            StatusCode::UNAUTHORIZED,
            [("WWW-Authenticate", "Bearer")],
            Json(json!({"error": "unauthorized"})),
        )
            .into_response();
    }
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert("Cache-Control", "no-store".parse().unwrap());
    response
}

fn has_valid_bearer_token(headers: &HeaderMap, expected: &str) -> bool {
    let Some(token) = headers
        .get("Authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return false;
    };

    let token = token.as_bytes();
    let expected = expected.as_bytes();
    if token.len() != expected.len() {
        return false;
    }
    token
        .iter()
        .zip(expected)
        .fold(0u8, |diff, (actual, expected)| diff | (actual ^ expected))
        == 0
}

async fn index() -> Response {
    let mut response = axum::response::Html(INDEX_HTML).into_response();
    response
        .headers_mut()
        .insert("Cache-Control", "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert("X-Frame-Options", "DENY".parse().unwrap());
    response
}

async fn relay_status_json(state: &UiState) -> Value {
    let route_count = state.store.live_routes().read().await.len();
    let revoked_count = state.store.live_revoked().read().await.len();
    match state.relay.read().await.as_ref() {
        Some(relay) => {
            let lifecycle = relay.lifecycle_name().await;
            json!({
                "status": lifecycle,
                "active_streams": relay.active_streams.load(Ordering::SeqCst),
                "local_base": relay.local_base_display,
                "public_key": relay.public_key,
                "fingerprint": relay.fingerprint,
                "relay_listen": state.relay_listen.to_string(),
                "route_count": route_count,
                "revoked_count": revoked_count,
            })
        }
        None => json!({
            "status": "stopped",
            "active_streams": 0,
            "local_base": Value::Null,
            "public_key": Value::Null,
            "fingerprint": Value::Null,
            "relay_listen": state.relay_listen.to_string(),
            "route_count": route_count,
            "revoked_count": revoked_count,
        }),
    }
}

async fn session_info(State(state): State<UiState>) -> Json<Value> {
    let tag = state.store.token_tag().await;
    Json(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "relay_listen": state.relay_listen.to_string(),
        "persistence_enabled": state.store.persistence_enabled(),
        "encrypted_persistence": state.store.encrypted_persistence(),
        "data_path": state.store.data_path(),
        "token_tag": tag,
        "token_prefix": prefix_from_tag(&tag),
        "relay": relay_status_json(&state).await,
    }))
}

async fn overview(State(state): State<UiState>) -> Json<Value> {
    let snapshot = state.store.snapshot().await;
    let relay = relay_status_json(&state).await;
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "relay_listen": state.relay_listen.to_string(),
        "token_prefix": prefix_from_tag(&snapshot.token_tag),
        "relay": relay,
        "store": snapshot,
    }))
}

async fn set_prefix(
    State(state): State<UiState>,
    Json(request): Json<SetPrefixRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let tag = state
        .store
        .set_token_tag(request.tag.as_deref())
        .await
        .map_err(|e| bad_request(&e))?;
    let prefix = prefix_from_tag(&tag);
    if let Ok(Some(mut saved)) = state.store.load_saved_keypair() {
        saved.token_tag = tag.clone();
        let _ = state.store.save_keypair_config(&saved);
    }
    if let Some(relay) = state.relay.read().await.as_ref() {
        relay.set_token_prefix(prefix.clone()).await;
    }
    Ok(Json(json!({ "tag": tag, "prefix": prefix })))
}

async fn load_key(
    State(state): State<UiState>,
    Json(request): Json<LoadKeyRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let raw = request.key.trim();
    let label = request
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Loaded Key");
    if raw.starts_with("shd_priv_") {
        let priv_bytes = parse_private(raw).map_err(|_| bad_request("invalid private key"))?;
        let pub_key = public_from_private(&priv_bytes);
        let saved = state
            .store
            .save_public_key(label, &pub_key)
            .await
            .map_err(|e| bad_request(&e))?;
        return Ok(Json(json!({
            "kind": "private",
            "public_key": pub_key,
            "fingerprint": saved.fingerprint,
            "key": saved,
        })));
    }
    let saved = state
        .store
        .save_public_key(label, raw)
        .await
        .map_err(|e| bad_request(&e))?;
    Ok(Json(json!({
        "kind": "public",
        "public_key": saved.public_key,
        "fingerprint": saved.fingerprint,
        "key": saved,
    })))
}

async fn keygen() -> Json<Value> {
    let (public_key, private_key) = generate_keypair();
    let fingerprint = key_fingerprint(&public_key).unwrap_or_default();
    Json(json!({
        "public_key": public_key,
        "private_key": private_key.as_str(),
        "fingerprint": fingerprint,
    }))
}

async fn list_keys(State(state): State<UiState>) -> Json<Value> {
    let snap = state.store.snapshot().await;
    Json(json!({ "keys": snap.public_keys }))
}

async fn save_key(
    State(state): State<UiState>,
    Json(request): Json<SaveKeyRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let item = state
        .store
        .save_public_key(&request.name, &request.public_key)
        .await
        .map_err(|e| bad_request(&e))?;
    Ok(Json(json!({ "key": item })))
}

async fn delete_key(
    State(state): State<UiState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let deleted = state
        .store
        .delete_public_key(&id)
        .await
        .map_err(|e| internal_error(&e))?;
    Ok(Json(json!({ "deleted": deleted })))
}

async fn list_templates(State(state): State<UiState>) -> Json<Value> {
    let snap = state.store.snapshot().await;
    Json(json!({ "templates": snap.templates }))
}

async fn save_template(
    State(state): State<UiState>,
    Json(request): Json<SaveTemplateRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let template = ServiceTemplate {
        id: request.id,
        name: request.name,
        upstream_url: request.upstream_url,
        route_alias: request.route_alias,
        auth_header: request.auth_header,
        auth_prefix: request.auth_prefix,
        basic_user: request.basic_user.filter(|s| !s.trim().is_empty()),
        default_ttl_secs: request.default_ttl_secs,
        notes: request.notes,
        builtin: false,
        headers: request.headers,
    };
    let saved = state
        .store
        .save_template(template)
        .await
        .map_err(|e| bad_request(&e))?;
    Ok(Json(json!({ "template": saved })))
}

async fn delete_template(
    State(state): State<UiState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let deleted = state
        .store
        .delete_template(&id)
        .await
        .map_err(|e| internal_error(&e))?;
    Ok(Json(json!({ "deleted": deleted })))
}

async fn list_routes(State(state): State<UiState>) -> Json<Value> {
    let snap = state.store.snapshot().await;
    Json(json!({ "routes": snap.routes }))
}

async fn save_route(
    State(state): State<UiState>,
    Json(request): Json<SaveRouteRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let route = state
        .store
        .save_route(
            &request.alias,
            request.upstream_base,
            request.description,
            request.enabled,
        )
        .await
        .map_err(|e| bad_request(&e))?;
    Ok(Json(json!({ "route": route })))
}

async fn delete_route(
    State(state): State<UiState>,
    Path(alias): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let deleted = state
        .store
        .delete_route(&alias)
        .await
        .map_err(|e| bad_request(&e))?;
    Ok(Json(json!({ "deleted": deleted })))
}

async fn validate_and_normalize_upstream(
    raw_url: &str,
) -> Result<(String, String), (StatusCode, Json<Value>)> {
    let parsed = reqwest::Url::parse(raw_url).map_err(|_| bad_request("invalid upstream URL"))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(bad_request("upstream URL must use http or https"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| bad_request("upstream URL requires a host"))?
        .to_string();
    let port = parsed.port_or_known_default().unwrap_or(80);
    let addresses = resolve_for_seal(&host, port)
        .await
        .map_err(|_| bad_request("failed to resolve upstream host"))?;
    #[cfg(not(feature = "test-ssrf-bypass"))]
    if addresses.iter().any(|ip| is_blocked_ip(*ip)) {
        return Err(bad_request("upstream destination is blocked"));
    }
    #[cfg(feature = "test-ssrf-bypass")]
    let _ = &addresses;

    let mut envelope_url = parsed;
    envelope_url.set_query(None);
    envelope_url.set_fragment(None);
    let normalized_url = envelope_url.as_str().trim_end_matches('/').to_string();
    Ok((normalized_url, host))
}

/// Normalises a header name a token is bound to; the relay compares it
/// against `HeaderName::as_str`, which is always lower case.
fn bound_header_name(name: &str) -> Result<String, (StatusCode, Json<Value>)> {
    axum::http::HeaderName::from_bytes(name.as_bytes())
        .map(|name| name.as_str().to_string())
        .map_err(|_| bad_request(&format!("invalid header name: {name}")))
}

fn scope_methods(methods: &[String]) -> Result<Vec<String>, (StatusCode, Json<Value>)> {
    let mut clean: Vec<String> = Vec::new();
    for method in methods.iter().map(|m| m.trim()).filter(|m| !m.is_empty()) {
        let upper = method.to_ascii_uppercase();
        if upper == "CONNECT" || axum::http::Method::from_bytes(upper.as_bytes()).is_err() {
            return Err(bad_request(&format!("invalid method: {method}")));
        }
        if !clean.contains(&upper) {
            clean.push(upper);
        }
    }
    Ok(clean)
}

fn scope_paths(paths: &[String]) -> Result<Vec<String>, (StatusCode, Json<Value>)> {
    let mut clean: Vec<String> = Vec::new();
    for path in paths.iter().map(|p| p.trim()).filter(|p| !p.is_empty()) {
        let valid = path.starts_with('/')
            && !path.contains(['?', '#', '%', '\\'])
            && path
                .split('/')
                .all(|segment| segment != "." && segment != "..");
        if !valid {
            return Err(bad_request(&format!(
                "invalid path pattern: {path} (start with '/', no '.', '..', '%', '?' or '#')"
            )));
        }
        let normalized = path.trim_end_matches('/');
        let normalized = if normalized.is_empty() {
            "/"
        } else {
            normalized
        };
        if !clean.iter().any(|p| p == normalized) {
            clean.push(normalized.to_string());
        }
    }
    Ok(clean)
}

/// Tokens are signed with the relay's private key, so they can only be made
/// for the relay that is running here, while it is unlocked.
async fn seal_for_running_relay(
    state: &UiState,
    public_key: &str,
    envelope: &SealedEnvelope,
    prefix: &str,
) -> Result<String, (StatusCode, Json<Value>)> {
    let relay = state.relay.read().await.clone().ok_or_else(|| {
        bad_request("start the relay first: tokens are signed with its private key")
    })?;
    if relay.public_key != public_key {
        return Err(bad_request(
            "tokens can only be created for the running relay's public key",
        ));
    }
    relay
        .private_key
        .seal_with_prefix(envelope, prefix)
        .await
        .map_err(|error| match error {
            CryptoError::Locked => bad_request("the relay is locked; restart it to create tokens"),
            _ => internal_error("failed to seal upstream key"),
        })
}

async fn seal_key(
    State(state): State<UiState>,
    Json(request): Json<SealRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let pub_trimmed = request.public_key.trim().to_string();
    parse_public(&pub_trimmed).map_err(|_| bad_request("invalid public key"))?;
    let pk_fp = key_fingerprint(&pub_trimmed).map_err(|_| bad_request("invalid public key"))?;
    if request.secret.is_empty() {
        return Err(bad_request("upstream key cannot be empty"));
    }

    let (normalized_url, host) = validate_and_normalize_upstream(&request.url).await?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let exp = request
        .ttl
        .map(|ttl| {
            now.checked_add(ttl)
                .ok_or_else(|| bad_request("token lifetime is too large"))
        })
        .transpose()?;
    let header = request
        .header
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(bound_header_name)
        .transpose()?;
    let methods = scope_methods(&request.methods)?;
    let paths = scope_paths(&request.paths)?;
    let envelope = SealedEnvelope {
        v: 1,
        url: normalized_url.clone(),
        secret: request.secret,
        basic_user: request.basic_user,
        exp,
        grant_id: None,
        header,
        methods,
        paths,
    };
    let active_prefix = prefix_from_tag(&state.store.token_tag().await);
    let token = seal_for_running_relay(&state, &pub_trimmed, &envelope, &active_prefix).await?;
    let tid = token_hash(&token);
    let short = short_token_id(&tid);

    if request.record_issuance.unwrap_or(true) {
        let route_alias = request
            .route_alias
            .map(|r| r.trim().to_ascii_lowercase())
            .filter(|r| !r.is_empty());
        let service_name = request
            .service_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(host);
        let record = IssuedTokenRecord {
            token_id: tid.clone(),
            short_id: short.clone(),
            label: request.label.unwrap_or_default().trim().to_string(),
            issued_to: request.issued_to.unwrap_or_default().trim().to_string(),
            service_name,
            upstream_url: normalized_url.clone(),
            route_alias,
            public_key_fingerprint: pk_fp.clone(),
            created_at: now,
            expires_at: exp,
            revoked_at: None,
            revoke_reason: None,
            grant_id: None,
            header_name: None,
        };
        let _ = state.store.record_issued_token(record).await;
    }

    Ok(Json(json!({
        "token": token,
        "token_id": tid,
        "short_id": short,
        "expires_at": exp,
        "public_key_fingerprint": pk_fp,
        "upstream_url": normalized_url,
    })))
}

async fn build_sealed_grant(
    state: &UiState,
    pub_key: &str,
    url: &str,
    label: &str,
    issued_to: Vec<String>,
    headers_in: Vec<(String, Zeroizing<String>)>,
    existing_identity: Option<(String, String, u64)>,
) -> Result<(TokenGrantRecord, Vec<Value>, Vec<(String, String)>), (StatusCode, Json<Value>)> {
    let pub_trimmed = pub_key.trim().to_string();
    parse_public(&pub_trimmed).map_err(|_| bad_request("invalid public key"))?;
    let pk_fp = key_fingerprint(&pub_trimmed).map_err(|_| bad_request("invalid public key"))?;
    if headers_in.is_empty() {
        return Err(bad_request(
            "at least one header with a secret value is required",
        ));
    }
    let (normalized_url, host) = validate_and_normalize_upstream(url).await?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (grant_id, grant_short, created_at) = match existing_identity {
        Some(id) => id,
        None => {
            let seed = format!("{normalized_url}:{now}:{}", headers_in.len());
            let gid = token_hash(&format!("{seed}:{}", crate::crypto::generate_admin_token()));
            let gshort = format!("grant_{}", &gid[..8]);
            (gid, gshort, now)
        }
    };
    let active_prefix = prefix_from_tag(&state.store.token_tag().await);

    let mut grant_headers = Vec::with_capacity(headers_in.len());
    let mut response_tokens = Vec::with_capacity(headers_in.len());
    let mut secret_pairs = Vec::with_capacity(headers_in.len());

    for (name, secret) in headers_in {
        let clean_name = name.trim().to_string();
        let clean_secret = Zeroizing::new(secret.trim().to_string());
        if clean_name.is_empty() || clean_secret.is_empty() {
            return Err(bad_request("header name and secret value cannot be empty"));
        }
        let envelope = SealedEnvelope {
            v: 1,
            url: normalized_url.clone(),
            secret: clean_secret.clone(),
            basic_user: None,
            exp: None,
            grant_id: Some(grant_id.clone()),
            header: Some(bound_header_name(&clean_name)?),
            methods: Vec::new(),
            paths: Vec::new(),
        };
        let token = seal_for_running_relay(state, &pub_trimmed, &envelope, &active_prefix).await?;
        let tid = token_hash(&token);
        let short = short_token_id(&tid);
        grant_headers.push(TokenGrantHeader {
            name: clean_name.clone(),
            token_id: tid.clone(),
            short_id: short.clone(),
        });
        secret_pairs.push((tid.clone(), clean_secret.to_string()));
        response_tokens.push(json!({
            "name": clean_name,
            "token_id": tid,
            "short_id": short,
            "token": token,
        }));
    }

    let clean_users: Vec<String> = issued_to
        .into_iter()
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .collect();
    let grant = TokenGrantRecord {
        grant_id,
        short_id: grant_short,
        label: label.trim().to_string(),
        issued_to: clean_users,
        service_name: host,
        upstream_url: normalized_url,
        public_key_fingerprint: pk_fp,
        headers: grant_headers,
        created_at,
        revoked_at: None,
        requests: 0,
        today_requests: 0,
    };
    Ok((grant, response_tokens, secret_pairs))
}

async fn seal_and_record_grant(
    state: &UiState,
    pub_key: &str,
    url: &str,
    label: &str,
    issued_to: Vec<String>,
    headers_in: Vec<(String, Zeroizing<String>)>,
) -> Result<(TokenGrantRecord, Vec<Value>), (StatusCode, Json<Value>)> {
    let (grant, response_tokens, secret_pairs) =
        build_sealed_grant(state, pub_key, url, label, issued_to, headers_in, None).await?;
    let token_pairs: Vec<(String, String)> = response_tokens
        .iter()
        .filter_map(|t| {
            Some((
                t.get("name")?.as_str()?.to_string(),
                t.get("token")?.as_str()?.to_string(),
            ))
        })
        .collect();
    state
        .store
        .record_grant(grant.clone(), secret_pairs)
        .await
        .map_err(|e| internal_error(&e))?;
    let _ = state
        .store
        .store_grant_tokens(&grant.grant_id, &token_pairs)
        .await;
    Ok((grant, response_tokens))
}

async fn create_grant(
    State(state): State<UiState>,
    Json(request): Json<CreateGrantRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let pairs: Vec<(String, Zeroizing<String>)> = request
        .headers
        .into_iter()
        .map(|h| (h.name, h.secret))
        .collect();
    let (grant, tokens) = seal_and_record_grant(
        &state,
        &request.public_key,
        &request.url,
        request.label.as_deref().unwrap_or(""),
        request.issued_to,
        pairs,
    )
    .await?;
    Ok(Json(json!({ "grant": grant, "tokens": tokens })))
}

async fn update_grant_meta(
    State(state): State<UiState>,
    Path(id): Path<String>,
    Json(request): Json<UpdateGrantMetaRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let updated = state
        .store
        .update_grant_metadata(&id, &request.label, request.issued_to)
        .await
        .map_err(|e| internal_error(&e))?;
    let Some(grant) = updated else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({"error": "grant not found"})),
        ));
    };
    Ok(Json(json!({ "grant": grant })))
}

async fn rotate_grant(
    State(state): State<UiState>,
    Path(id): Path<String>,
    Json(request): Json<RotateGrantRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let existing = state.store.get_grant(&id).await.ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "grant not found"})),
        )
    })?;
    let mut pairs = Vec::new();
    for h in request.headers {
        let name = h.name.trim().to_string();
        if name.is_empty() {
            continue;
        }
        let secret = match h.secret {
            Some(s) if !s.is_empty() => s,
            _ => {
                let prev_tid = existing
                    .headers
                    .iter()
                    .find(|eh| eh.name.eq_ignore_ascii_case(&name))
                    .map(|eh| eh.token_id.as_str())
                    .ok_or_else(|| {
                        bad_request(&format!("enter a secret value for header '{name}'"))
                    })?;
                state
                    .store
                    .get_header_secret(prev_tid)
                    .await
                    .ok_or_else(|| {
                        bad_request(&format!(
                            "previous secret for '{name}' is not cached; enter the real secret value to rotate"
                        ))
                    })?
            }
        };
        pairs.push((name, secret));
    }
    let (new_grant, tokens) = if request.revoke_old {
        let (updated_grant, response_tokens, secret_pairs) = build_sealed_grant(
            &state,
            &request.public_key,
            &request.url,
            &request.label,
            request.issued_to,
            pairs,
            Some((
                existing.grant_id.clone(),
                existing.short_id.clone(),
                existing.created_at,
            )),
        )
        .await?;
        let replaced = state
            .store
            .replace_grant(&existing.grant_id, updated_grant, secret_pairs)
            .await
            .map_err(|e| internal_error(&e))?
            .ok_or_else(|| {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({"error": "grant not found"})),
                )
            })?;
        let token_pairs: Vec<(String, String)> = response_tokens
            .iter()
            .filter_map(|t| {
                Some((
                    t.get("name")?.as_str()?.to_string(),
                    t.get("token")?.as_str()?.to_string(),
                ))
            })
            .collect();
        let _ = state
            .store
            .store_grant_tokens(&replaced.grant_id, &token_pairs)
            .await;
        (replaced, response_tokens)
    } else {
        seal_and_record_grant(
            &state,
            &request.public_key,
            &request.url,
            &request.label,
            request.issued_to,
            pairs,
        )
        .await?
    };
    Ok(Json(json!({ "grant": new_grant, "tokens": tokens })))
}

async fn get_grant_tokens(
    State(state): State<UiState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let grant = state.store.get_grant(&id).await.ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "grant not found"})),
        )
    })?;
    if grant.revoked_at.is_some() {
        return Err(bad_request(
            "token is revoked; rotate it to issue new tokens",
        ));
    }
    let cached = state.store.get_grant_tokens(&grant.grant_id).await;
    let tokens: Vec<Value> = cached
        .as_ref()
        .map(|pairs| {
            pairs
                .iter()
                .map(|(name, token)| json!({ "name": name, "token": token }))
                .collect()
        })
        .unwrap_or_default();
    Ok(Json(json!({
        "grant": grant,
        "available": cached.is_some(),
        "tokens": tokens,
    })))
}

async fn revoke_grant(
    State(state): State<UiState>,
    Path(id): Path<String>,
    body: Option<Json<RevokeTokenRequest>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let reason = body.and_then(|b| b.0.reason);
    let updated = state
        .store
        .revoke_grant(&id, reason)
        .await
        .map_err(|e| internal_error(&e))?;
    Ok(Json(json!({ "revoked": true, "grant": updated })))
}

async fn list_tokens(State(state): State<UiState>) -> Json<Value> {
    let snap = state.store.snapshot().await;
    Json(json!({ "tokens": snap.issued_tokens }))
}

async fn revoke_token(
    State(state): State<UiState>,
    Path(id): Path<String>,
    body: Option<Json<RevokeTokenRequest>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let reason = body.and_then(|b| b.0.reason);
    let updated = state
        .store
        .revoke_token(&id, reason)
        .await
        .map_err(|e| internal_error(&e))?;
    Ok(Json(json!({ "revoked": true, "token": updated })))
}

async fn unrevoke_token(
    State(state): State<UiState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let updated = state
        .store
        .unrevoke_token(&id)
        .await
        .map_err(|e| internal_error(&e))?;
    Ok(Json(json!({ "revoked": false, "token": updated })))
}

async fn delete_token_record(
    State(state): State<UiState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let deleted = state
        .store
        .delete_token_record(&id)
        .await
        .map_err(|e| internal_error(&e))?;
    Ok(Json(json!({ "deleted": deleted })))
}

async fn unlock_relay_internal(
    state: &UiState,
    local_base: &str,
    private_key_raw: &str,
    connect_timeout: Duration,
    idle_timeout: Duration,
    save_to_store: bool,
) -> Result<(String, String, String), (StatusCode, Json<Value>)> {
    let local_url =
        reqwest::Url::parse(local_base).map_err(|_| bad_request("invalid local base URI"))?;
    if local_url.scheme() != "http" {
        return Err(bad_request("local base URI must use http"));
    }
    if local_url.port_or_known_default() != Some(state.relay_listen.port()) {
        return Err(bad_request(
            "local base URI port must match the configured relay listener",
        ));
    }
    if local_url.query().is_some() || local_url.fragment().is_some() {
        return Err(bad_request(
            "local base URI must not include a query or fragment",
        ));
    }
    let local_uri: axum::http::Uri = local_base
        .parse()
        .map_err(|_| bad_request("invalid local base URI"))?;
    let private =
        parse_private(private_key_raw.trim()).map_err(|_| bad_request("invalid private key"))?;

    let mut relay = state.relay.write().await;
    if let Some(current) = relay.as_ref()
        && *current.lifecycle.read().await != Lifecycle::Locked
    {
        return Err((
            StatusCode::CONFLICT,
            Json(json!({"error": "relay is already running"})),
        ));
    }
    let tag = state.store.token_tag().await;
    let prefix = prefix_from_tag(&tag);
    let relay_state = RelayState::new(*private, &local_uri, connect_timeout, idle_timeout)
        .with_store(state.store.clone());
    relay_state.set_token_prefix(prefix).await;
    let public_key = relay_state.public_key.clone();
    let fingerprint = relay_state.fingerprint.clone();
    let local_base_display = relay_state.local_base_display.clone();
    *relay = Some(relay_state);
    drop(relay);

    if save_to_store {
        let _ = state.store.save_keypair_config(&SavedKeypairConfig {
            private_key: private_key_raw.trim().to_string(),
            local_base: local_base.to_string(),
            token_tag: tag,
        });
    }

    let _ = state
        .store
        .record_audit_and_persist(AuditEventInput {
            kind: "relay.started".to_string(),
            summary: format!("Relay unlocked ({fingerprint}) at {local_base_display}"),
            route: Some(local_uri.path().to_string()),
            ..Default::default()
        })
        .await;

    Ok((public_key, fingerprint, local_base_display))
}

async fn start_relay(
    State(state): State<UiState>,
    Json(request): Json<StartRelayRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let connect_timeout = Duration::from_secs(request.connect_timeout.unwrap_or(10).clamp(1, 120));
    let idle_timeout = Duration::from_secs(request.idle_timeout.unwrap_or(60).clamp(1, 3600));
    let (public_key, fingerprint, local_base_display) = unlock_relay_internal(
        &state,
        &request.local_base,
        request.private_key.as_str(),
        connect_timeout,
        idle_timeout,
        true,
    )
    .await?;

    Ok(Json(json!({
        "status": "unlocked",
        "public_key": public_key,
        "fingerprint": fingerprint,
        "local_base": local_base_display,
    })))
}

async fn lock_relay(
    State(state): State<UiState>,
    Json(request): Json<LockRelayRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let relay = state.relay.read().await.clone().ok_or_else(|| {
        (
            StatusCode::CONFLICT,
            Json(json!({"error": "relay is not running"})),
        )
    })?;
    if request.force {
        relay.forced_lock().await;
    } else {
        relay.graceful_lock().await;
    }
    let _ = state
        .store
        .record_audit_and_persist(AuditEventInput {
            kind: "relay.locked".to_string(),
            summary: if request.force {
                "Relay force-locked (active streams cancelled)".to_string()
            } else {
                "Relay gracefully locked".to_string()
            },
            ..Default::default()
        })
        .await;
    Ok(Json(json!({"status": "locked"})))
}

async fn relay_status(State(state): State<UiState>) -> Json<Value> {
    Json(relay_status_json(&state).await)
}

async fn list_audit(State(state): State<UiState>) -> Json<Value> {
    let snap = state.store.snapshot().await;
    Json(json!({ "events": snap.audit_log }))
}

async fn clear_audit(
    State(state): State<UiState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state
        .store
        .clear_audit()
        .await
        .map_err(|e| internal_error(&e))?;
    Ok(Json(json!({ "cleared": true })))
}

async fn get_usage(State(state): State<UiState>) -> Json<Value> {
    let summary = state.store.usage_summary().await;
    Json(json!(summary))
}

async fn reconcile_usage(
    State(state): State<UiState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let reconciled_groups = state
        .store
        .reconcile_daily_stats(true)
        .map_err(|e| internal_error(&e))?;
    let summary = state.store.usage_summary().await;
    Ok(Json(json!({
        "reconciled_groups": reconciled_groups,
        "usage": summary,
    })))
}

async fn run_test_inspect(
    State(state): State<UiState>,
    Json(request): Json<TestInspectRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    use crate::relay::Unsealer;

    let method_str = request.method.trim().to_ascii_uppercase();
    let method = reqwest::Method::from_bytes(method_str.as_bytes())
        .map_err(|_| bad_request("invalid HTTP method"))?;
    let path = normalize_test_path(&request.path)?;

    let mut headers = reqwest::header::HeaderMap::new();
    let mut parsed_lines: Vec<String> = Vec::new();
    for raw_line in &request.header_lines {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((name_part, val_part)) = trimmed.split_once(':') else {
            return Err(bad_request(&format!(
                "header line must be 'Name: Value': {trimmed}"
            )));
        };
        let header_name = name_part.trim();
        let header_val = val_part.trim();
        let name = reqwest::header::HeaderName::from_bytes(header_name.as_bytes())
            .map_err(|_| bad_request("invalid header name"))?;
        let val = reqwest::header::HeaderValue::from_str(header_val)
            .map_err(|_| bad_request("invalid header value"))?;
        headers.append(name, val);
        parsed_lines.push(format!("{header_name}: {header_val}"));
    }

    let target_url = relay_test_url(state.relay_listen, &path)?;
    let sent_in = format!("{method_str} {target_url}\n{}", parsed_lines.join("\n"));

    let active_prefix = prefix_from_tag(&state.store.token_tag().await);
    let relay_guard = state.relay.read().await;
    let sent_upstream = match relay_guard.as_ref() {
        None => "(Proxy is stopped — nothing sent upstream)".to_string(),
        Some(relay_state) => {
            if *relay_state.lifecycle.read().await != Lifecycle::Unlocked {
                "(Proxy is locked — nothing sent upstream)".to_string()
            } else {
                let joined = parsed_lines.join("\n");
                let tokens = find_tokens_with_prefix(&joined, &active_prefix);
                if tokens.is_empty() {
                    format!(
                        "(Blocked at proxy: missing token matching prefix {active_prefix}; nothing sent upstream)"
                    )
                } else {
                    let revoked = relay_state.revoked_tokens.read().await;
                    let any_revoked = tokens.iter().any(|t| revoked.contains(&token_hash(t)));
                    drop(revoked);
                    if any_revoked {
                        "(Blocked at proxy: token-revoked; nothing sent upstream)".to_string()
                    } else {
                        let mut replacements: Vec<(String, String)> = Vec::new();
                        let mut first_url: Option<String> = None;
                        let mut preview_err: Option<&str> = None;
                        for tok in &tokens {
                            match relay_state
                                .private_key
                                .unseal_with_prefix(tok, &active_prefix)
                            {
                                Ok(env) => {
                                    if let Some(ref existing) = first_url {
                                        if existing != &env.url {
                                            preview_err = Some("conflicting-destinations");
                                            break;
                                        }
                                    } else {
                                        first_url = Some(env.url.clone());
                                    }
                                    let secret = env.secret();
                                    let display = if request.reveal {
                                        secret.to_string()
                                    } else {
                                        let prefix_chars: String = secret.chars().take(4).collect();
                                        format!("{prefix_chars}••••••••")
                                    };
                                    replacements.push((tok.clone(), display));
                                }
                                Err(_) => {
                                    preview_err = Some("unseal-failed");
                                    break;
                                }
                            }
                        }
                        if let Some(code) = preview_err {
                            format!("(Blocked at proxy: {code}; nothing sent upstream)")
                        } else {
                            let upstream_base = first_url
                                .unwrap_or_default()
                                .trim_end_matches('/')
                                .to_string();
                            let out_lines: Vec<String> = parsed_lines
                                .iter()
                                .map(|line| {
                                    let mut out = line.clone();
                                    for (tok, rep) in &replacements {
                                        out = out.replace(tok, rep);
                                    }
                                    out
                                })
                                .collect();
                            format!(
                                "{method_str} {upstream_base}{path}\n{}",
                                out_lines.join("\n")
                            )
                        }
                    }
                }
            }
        }
    };
    drop(relay_guard);

    let started = Instant::now();
    let response = state
        .test_client
        .request(method, target_url)
        .headers(headers)
        .send()
        .await
        .map_err(|e| bad_request(&format!("relay request failed: {e}")))?;
    let latency_ms = started.elapsed().as_millis() as u64;
    let status = response.status().as_u16();
    let error_header = response
        .headers()
        .get("x-seal-shadow-error")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let resp_headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .take(20)
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("<binary>").to_string()))
        .collect();
    let bytes = response
        .bytes()
        .await
        .map_err(|e| bad_request(&format!("failed reading relay response: {e}")))?;
    let body_text = String::from_utf8_lossy(&bytes[..bytes.len().min(64 * 1024)]).into_owned();

    Ok(Json(json!({
        "status": status,
        "latency_ms": latency_ms,
        "error_header": error_header,
        "headers": resp_headers,
        "body": body_text,
        "sent_in": sent_in,
        "sent_upstream": sent_upstream,
    })))
}

fn relay_loopback_target(relay_listen: SocketAddr) -> SocketAddr {
    match relay_listen.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), relay_listen.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), relay_listen.port())
        }
        _ => relay_listen,
    }
}

async fn run_test_request(
    State(state): State<UiState>,
    Json(request): Json<TestRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let method_str = request.method.trim().to_ascii_uppercase();
    let method = reqwest::Method::from_bytes(method_str.as_bytes())
        .map_err(|_| bad_request("invalid HTTP method"))?;
    let mut path = normalize_test_path(&request.path)?;

    let token = request
        .token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty());
    let placement = request.placement.as_deref().unwrap_or("header");

    let mut headers = reqwest::header::HeaderMap::new();
    if let Some(tok) = token {
        match placement {
            "query" => {
                let param = request
                    .query_param
                    .as_deref()
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .unwrap_or("access_token");
                let sep = if path.contains('?') { '&' } else { '?' };
                path.push(sep);
                path.push_str(param);
                path.push('=');
                path.push_str(tok);
            }
            "basic" => {
                let user = request.basic_user.as_deref().unwrap_or("").trim();
                let encoded = STANDARD.encode(format!("{user}:{tok}").as_bytes());
                let val = reqwest::header::HeaderValue::from_str(&format!("Basic {encoded}"))
                    .map_err(|_| bad_request("invalid Basic Auth credentials"))?;
                headers.insert(reqwest::header::AUTHORIZATION, val);
            }
            _ => {
                let header_name = request
                    .header_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|h| !h.is_empty())
                    .unwrap_or("Authorization");
                let prefix = request.header_prefix.as_deref().unwrap_or("Bearer ");
                let name = reqwest::header::HeaderName::from_bytes(header_name.as_bytes())
                    .map_err(|_| bad_request("invalid header name"))?;
                let val = reqwest::header::HeaderValue::from_str(&format!("{prefix}{tok}"))
                    .map_err(|_| bad_request("invalid header value"))?;
                headers.insert(name, val);
            }
        }
    }

    let target_url = relay_test_url(state.relay_listen, &path)?;

    let mut builder = state
        .test_client
        .request(method, target_url)
        .headers(headers);
    if let Some(body) = request.body.filter(|b| !b.is_empty()) {
        if let Some(ct) = request
            .content_type
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
            && let Ok(ct_val) = reqwest::header::HeaderValue::from_str(ct)
        {
            builder = builder.header(reqwest::header::CONTENT_TYPE, ct_val);
        }
        builder = builder.body(body);
    }

    let started = Instant::now();
    let response = builder
        .send()
        .await
        .map_err(|e| bad_request(&format!("relay request failed: {e}")))?;
    let latency_ms = started.elapsed().as_millis() as u64;
    let status = response.status().as_u16();
    let error_header = response
        .headers()
        .get("x-seal-shadow-error")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let resp_headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .take(30)
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("<binary>").to_string()))
        .collect();
    let bytes = response
        .bytes()
        .await
        .map_err(|e| bad_request(&format!("failed reading relay response: {e}")))?;
    const MAX_PREVIEW_BYTES: usize = 64 * 1024;
    let truncated = bytes.len() > MAX_PREVIEW_BYTES;
    let slice = if truncated {
        &bytes[..MAX_PREVIEW_BYTES]
    } else {
        &bytes[..]
    };
    let body_text = String::from_utf8_lossy(slice).into_owned();

    Ok(Json(json!({
        "status": status,
        "latency_ms": latency_ms,
        "error_header": error_header,
        "headers": resp_headers,
        "body": body_text,
        "truncated": truncated,
    })))
}

/// The URL a test request is sent to: always the local relay, whatever the
/// path. The parsed host and port are checked so that no path can turn the
/// request into one for another server.
fn relay_test_url(
    relay_listen: SocketAddr,
    path: &str,
) -> Result<reqwest::Url, (StatusCode, Json<Value>)> {
    let target = relay_loopback_target(relay_listen);
    let url = reqwest::Url::parse(&format!("http://{target}{path}"))
        .map_err(|_| bad_request("invalid test request path"))?;
    let expected_host = match target.ip() {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    };
    if url.host_str() != Some(expected_host.as_str())
        || url.port_or_known_default() != Some(target.port())
    {
        return Err(bad_request(
            "test request path must start with '/' and target the local relay",
        ));
    }
    Ok(url)
}

fn normalize_test_path(raw: &str) -> Result<String, (StatusCode, Json<Value>)> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') || trimmed.starts_with("//") {
        return Err(bad_request(
            "test request path must start with '/' and target the local relay",
        ));
    }
    Ok(trimmed.to_string())
}

async fn relay_health(State(state): State<UiState>) -> Json<Value> {
    match state.relay.read().await.as_ref() {
        Some(relay) => {
            let lifecycle = *relay.lifecycle.read().await;
            Json(json!({
                "unlocked": lifecycle == Lifecycle::Unlocked,
                "draining": lifecycle == Lifecycle::Draining,
                "locked": lifecycle == Lifecycle::Locked,
                "active_streams": relay.active_streams.load(Ordering::SeqCst)
            }))
        }
        None => Json(json!({
            "unlocked": false,
            "draining": false,
            "locked": true,
            "active_streams": 0
        })),
    }
}

async fn relay_request(State(state): State<UiState>, request: axum::extract::Request) -> Response {
    let relay_state = state.relay.read().await.clone();
    match relay_state {
        Some(relay_state) => match relay(relay_state, request).await {
            Ok(response) | Err(response) => response,
        },
        None => ingress_error("locked", StatusCode::SERVICE_UNAVAILABLE),
    }
}

fn is_loopback_listener(address: SocketAddr) -> bool {
    address.ip().is_loopback()
}

fn bad_request(message: &str) -> (StatusCode, Json<Value>) {
    (StatusCode::BAD_REQUEST, Json(json!({"error": message})))
}

fn internal_error(message: &str) -> (StatusCode, Json<Value>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": message})),
    )
}

const INDEX_HTML: &str = include_str!("ui.html");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_token_check_requires_exact_header_value() {
        let mut headers = HeaderMap::new();
        assert!(!has_valid_bearer_token(&headers, "secret"));
        headers.insert("Authorization", "Bearer secret".parse().unwrap());
        assert!(has_valid_bearer_token(&headers, "secret"));
        headers.insert("Authorization", "Bearer secretx".parse().unwrap());
        assert!(!has_valid_bearer_token(&headers, "secret"));
    }

    #[test]
    fn admin_ui_refuses_non_loopback_bind_addresses() {
        assert!(is_loopback_listener("127.0.0.1:8082".parse().unwrap()));
        assert!(!is_loopback_listener("0.0.0.0:8082".parse().unwrap()));
    }

    #[test]
    fn test_path_rejects_non_relative_targets() {
        assert_eq!(
            normalize_test_path("/s/gitlab/projects").unwrap(),
            "/s/gitlab/projects"
        );
        assert!(normalize_test_path("https://evil.example/").is_err());
        assert!(normalize_test_path("//evil.example/").is_err());
        assert!(normalize_test_path("api/v4").is_err());
    }

    #[tokio::test]
    async fn multi_header_grant_create_rotate_and_revoke_with_custom_prefix() {
        let store = Store::ephemeral();
        store.set_token_tag(Some("apl")).await.unwrap();
        let (pub_key, priv_key) = generate_keypair();
        let priv_bytes = parse_private(&priv_key).unwrap();
        // Tokens are signed by the running relay.
        let relay_state = RelayState::new(
            *priv_bytes,
            &"http://127.0.0.1:8081".parse().unwrap(),
            Duration::from_secs(5),
            Duration::from_secs(10),
        );
        let state = UiState {
            relay: std::sync::Arc::new(RwLock::new(Some(relay_state))),
            relay_listen: "127.0.0.1:8081".parse().unwrap(),
            store: store.clone(),
            test_client: reqwest::Client::new(),
        };

        let Json(created) = create_grant(
            State(state.clone()),
            Json(CreateGrantRequest {
                public_key: pub_key.clone(),
                url: "https://8.8.8.8/api".to_string(),
                label: Some("github-dev".to_string()),
                issued_to: vec!["alice@co.com".to_string(), "bob@co.com".to_string()],
                headers: vec![
                    GrantHeaderInput {
                        name: "Authorization".to_string(),
                        secret: Zeroizing::new("Token ghp_secret_1".to_string()),
                    },
                    GrantHeaderInput {
                        name: "X-Enterprise-Account-Id".to_string(),
                        secret: Zeroizing::new("acct_99".to_string()),
                    },
                ],
            }),
        )
        .await
        .unwrap();

        let grant_id = created["grant"]["grant_id"].as_str().unwrap().to_string();
        let tokens = created["tokens"].as_array().unwrap();
        assert_eq!(tokens.len(), 2);
        let tok0 = tokens[0]["token"].as_str().unwrap();
        let tok1 = tokens[1]["token"].as_str().unwrap();
        assert!(tok0.starts_with("shd_apl_"));
        assert!(tok1.starts_with("shd_apl_"));

        let env0 = crate::crypto::unseal_with_prefix(tok0, &priv_bytes, "shd_apl_").unwrap();
        let env1 = crate::crypto::unseal_with_prefix(tok1, &priv_bytes, "shd_apl_").unwrap();
        assert_eq!(env0.secret().as_str(), "Token ghp_secret_1");
        assert_eq!(env1.secret().as_str(), "acct_99");
        assert_eq!(env0.grant_id.as_deref(), Some(grant_id.as_str()));
        assert_eq!(env1.grant_id.as_deref(), Some(grant_id.as_str()));

        // Rotate: keep Authorization secret cached, replace X-Enterprise-Account-Id secret
        let Json(rotated) = rotate_grant(
            State(state.clone()),
            Path(grant_id.clone()),
            Json(RotateGrantRequest {
                public_key: pub_key,
                url: "https://8.8.8.8/api".to_string(),
                label: "github-dev-v2".to_string(),
                issued_to: vec!["alice@co.com".to_string()],
                revoke_old: true,
                headers: vec![
                    RotateHeaderInput {
                        name: "Authorization".to_string(),
                        secret: None,
                    },
                    RotateHeaderInput {
                        name: "X-Enterprise-Account-Id".to_string(),
                        secret: Some(Zeroizing::new("acct_100".to_string())),
                    },
                ],
            }),
        )
        .await
        .unwrap();

        let rot_tokens = rotated["tokens"].as_array().unwrap();
        assert_eq!(rot_tokens.len(), 2);
        let r0 = rot_tokens[0]["token"].as_str().unwrap();
        let r1 = rot_tokens[1]["token"].as_str().unwrap();
        assert_ne!(r0, tok0);
        let renv0 = crate::crypto::unseal_with_prefix(r0, &priv_bytes, "shd_apl_").unwrap();
        let renv1 = crate::crypto::unseal_with_prefix(r1, &priv_bytes, "shd_apl_").unwrap();
        assert_eq!(renv0.secret().as_str(), "Token ghp_secret_1");
        assert_eq!(renv1.secret().as_str(), "acct_100");
        assert!(
            store
                .live_revoked()
                .read()
                .await
                .contains(&token_hash(tok0))
        );
        assert_eq!(rotated["grant"]["grant_id"].as_str().unwrap(), grant_id);
        let snap = store.snapshot().await;
        assert_eq!(snap.grants.len(), 1);
        assert_eq!(snap.grants[0].label, "github-dev-v2");
        assert!(snap.grants[0].revoked_at.is_none());

        let Json(shared) = get_grant_tokens(State(state.clone()), Path(grant_id.clone()))
            .await
            .unwrap();
        assert_eq!(shared["available"].as_bool(), Some(true));
        assert_eq!(shared["tokens"][0]["token"].as_str(), Some(r0));

        let Json(prefix_res) = set_prefix(
            State(state.clone()),
            Json(SetPrefixRequest {
                tag: Some("xyz".to_string()),
            }),
        )
        .await
        .unwrap();
        assert_eq!(prefix_res["prefix"].as_str(), Some("shd_xyz_"));
        let Json(ov) = overview(State(state.clone())).await;
        assert_eq!(ov["token_prefix"].as_str(), Some("shd_xyz_"));

        let Json(reset_res) = set_prefix(State(state), Json(SetPrefixRequest { tag: None }))
            .await
            .unwrap();
        assert_eq!(reset_res["prefix"].as_str(), Some("shd_v1_"));
    }
}

#[cfg(not(feature = "test-ssrf-bypass"))]
use crate::relay::is_blocked_ip;
use crate::{
    SealedEnvelope,
    crypto::{
        CryptoError, generate_keypair, key_fingerprint, parse_private, parse_public,
        prefix_from_tag, public_from_private, short_token_id, token_hash,
    },
    db::{DbConfig, DbProtocol, TlsSettings},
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

mod grants;
mod relay_control;
mod requests;
mod server;
mod test_request;

use grants::*;
use relay_control::*;
use requests::*;
pub use server::{serve, serve_proxy_only, serve_with_store};
use test_request::*;

pub struct UiConfig {
    pub listen: SocketAddr,
    pub relay_listen: SocketAddr,
    pub admin_token: String,
    pub allow_remote_ui: bool,
    pub ephemeral_admin_token: bool,
    pub db: DbConfig,
}

#[derive(Clone)]
struct UiState {
    relay: std::sync::Arc<RwLock<Option<RelayState>>>,
    relay_listen: SocketAddr,
    store: Store,
    test_client: reqwest::Client,
    db: std::sync::Arc<DbConfig>,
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
        "db_listen": {
            "postgres": state.db.postgres_listen.map(|a| a.to_string()),
            "redis": state.db.redis_listen.map(|a| a.to_string()),
        },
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
mod tests;

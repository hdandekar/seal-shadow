//! Starting, unlocking and locking the relay, and its health and fallback routes.

use super::*;

pub(super) async fn unlock_relay_internal(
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

pub(super) async fn start_relay(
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

pub(super) async fn lock_relay(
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

pub(super) async fn relay_status(State(state): State<UiState>) -> Json<Value> {
    Json(relay_status_json(&state).await)
}

pub(super) async fn relay_health(State(state): State<UiState>) -> Json<Value> {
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

pub(super) async fn relay_request(
    State(state): State<UiState>,
    request: axum::extract::Request,
) -> Response {
    let relay_state = state.relay.read().await.clone();
    match relay_state {
        Some(relay_state) => match relay(relay_state, request).await {
            Ok(response) | Err(response) => response,
        },
        None => ingress_error("locked", StatusCode::SERVICE_UNAVAILABLE),
    }
}

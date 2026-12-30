//! Starting the admin UI and relay servers, URL routing and the admin-token check.

use super::*;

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
            db: DbConfig::default(),
        },
        Store::ephemeral(),
    )
    .await
}

pub(super) fn build_ui_state(
    relay_listen: SocketAddr,
    store: Store,
    db: DbConfig,
) -> Result<UiState, String> {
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
        db: std::sync::Arc::new(db),
    })
}

pub(super) fn build_relay_router(state: UiState) -> Router {
    Router::new()
        .route("/_seal-shadow/health", get(relay_health))
        .fallback(relay_request)
        .with_state(state)
}

pub(super) fn local_base_for_port(saved_local_base: &str, port: u16) -> String {
    if let Ok(mut parsed) = reqwest::Url::parse(saved_local_base)
        && parsed.set_port(Some(port)).is_ok()
    {
        return parsed.to_string();
    }
    format!("http://127.0.0.1:{port}")
}

pub(super) async fn restore_saved_keypair(state: &UiState) -> Result<bool, String> {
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

pub(super) fn spawn_relay_signals(relay: std::sync::Arc<RwLock<Option<RelayState>>>) {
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

pub async fn serve_proxy_only(
    relay_listen: SocketAddr,
    store: Store,
    db: DbConfig,
) -> Result<(), String> {
    let state = build_ui_state(relay_listen, store, db)?;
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
    crate::db::start(state.db.clone(), state.relay.clone()).await?;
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

    let state = build_ui_state(config.relay_listen, store, config.db.clone())?;
    let ui_listener = TcpListener::bind(config.listen)
        .await
        .map_err(|error| error.to_string())?;
    let relay_listener = TcpListener::bind(config.relay_listen)
        .await
        .map_err(|error| error.to_string())?;

    let _ = restore_saved_keypair(&state).await;
    spawn_relay_signals(state.relay.clone());
    crate::db::start(state.db.clone(), state.relay.clone()).await?;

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

pub(super) async fn authenticate(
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

pub(super) fn has_valid_bearer_token(headers: &HeaderMap, expected: &str) -> bool {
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

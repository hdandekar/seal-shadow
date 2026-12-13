use crate::SealedEnvelope;
use crate::crypto::{
    CryptoError, TOKEN_PREFIX, key_fingerprint, public_from_private, short_token_id, token_hash,
    unseal_with_prefix,
};
use crate::store::{AuditEventInput, RelayRoute, Store, host_from_url};
use axum::{
    body::Body,
    http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri},
};
use futures_util::StreamExt;
use reqwest::Client;
use std::{
    collections::{HashMap, HashSet},
    future::poll_fn,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    task::Poll,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{RwLock, watch};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifecycle {
    Unlocked,
    Draining,
    Locked,
}

pub trait Unsealer: Send + Sync {
    fn unseal(&self, token: &str) -> Result<SealedEnvelope, CryptoError> {
        self.unseal_with_prefix(token, TOKEN_PREFIX)
    }
    fn unseal_with_prefix(&self, token: &str, prefix: &str) -> Result<SealedEnvelope, CryptoError>;
}

pub struct LocalUnsealer {
    private_key: RwLock<Option<Zeroizing<[u8; 32]>>>,
}

impl LocalUnsealer {
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            private_key: RwLock::new(Some(Zeroizing::new(key))),
        }
    }

    pub async fn zeroize(&self) {
        *self.private_key.write().await = None;
    }

    pub async fn is_unlocked(&self) -> bool {
        self.private_key.read().await.is_some()
    }

    /// Seals and signs a token this relay will accept; fails once locked.
    pub async fn seal_with_prefix(
        &self,
        envelope: &SealedEnvelope,
        prefix: &str,
    ) -> Result<String, CryptoError> {
        match self.private_key.read().await.as_ref() {
            Some(key) => crate::crypto::seal_with_prefix(key, envelope, prefix),
            None => Err(CryptoError::Locked),
        }
    }
}

impl Unsealer for LocalUnsealer {
    fn unseal_with_prefix(&self, token: &str, prefix: &str) -> Result<SealedEnvelope, CryptoError> {
        // This trait method is intentionally synchronous. The relay increments the
        // pre-dispatch counter and uses try_read to keep the key short-lived.
        let guard = self.private_key.try_read();
        match guard {
            Ok(read) => match read.as_ref() {
                Some(key) => unseal_with_prefix(token, key, prefix),
                None => Err(CryptoError::Decrypt),
            },
            Err(_) => Err(CryptoError::Decrypt),
        }
    }
}

struct PreDispatchGuard(std::sync::Arc<AtomicU64>);

impl Drop for PreDispatchGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Clone)]
pub struct RelayState {
    pub private_key: std::sync::Arc<LocalUnsealer>,
    pub public_key: String,
    pub fingerprint: String,
    pub local_base_display: String,
    pub lifecycle: std::sync::Arc<RwLock<Lifecycle>>,
    pub draining: std::sync::Arc<AtomicBool>,
    pub pre_dispatch: std::sync::Arc<AtomicU64>,
    pub active_streams: std::sync::Arc<AtomicUsize>,
    pub local_prefix: String,
    pub token_prefix: std::sync::Arc<RwLock<String>>,
    pub routes: std::sync::Arc<RwLock<HashMap<String, RelayRoute>>>,
    pub revoked_tokens: std::sync::Arc<RwLock<HashSet<String>>>,
    pub store: Option<Store>,
    pub client: Client,
    pub connect_timeout: std::time::Duration,
    pub idle_timeout: std::time::Duration,
    force_cancel: watch::Sender<bool>,
}

impl RelayState {
    pub fn new(
        key: [u8; 32],
        local_base: &Uri,
        connect_timeout: std::time::Duration,
        idle_timeout: std::time::Duration,
    ) -> Self {
        let prefix = normalize_prefix(local_base.path());
        let public_key = public_from_private(&key);
        let fingerprint = key_fingerprint(&public_key).unwrap_or_default();
        let local_base_display = local_base.to_string().trim_end_matches('/').to_string();
        // reqwest uses `rustls-no-provider`, so install the TLS backend before
        // constructing any client. Keeping this here also covers library users
        // and tests that don't enter through the binary's main function.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect_timeout)
            .build()
            .expect("valid HTTP client");
        let (force_cancel, _) = watch::channel(false);
        Self {
            private_key: std::sync::Arc::new(LocalUnsealer::new(key)),
            public_key,
            fingerprint,
            local_base_display,
            lifecycle: std::sync::Arc::new(RwLock::new(Lifecycle::Unlocked)),
            draining: std::sync::Arc::new(AtomicBool::new(false)),
            pre_dispatch: std::sync::Arc::new(AtomicU64::new(0)),
            active_streams: std::sync::Arc::new(AtomicUsize::new(0)),
            local_prefix: prefix,
            token_prefix: std::sync::Arc::new(RwLock::new(TOKEN_PREFIX.to_string())),
            routes: std::sync::Arc::new(RwLock::new(HashMap::new())),
            revoked_tokens: std::sync::Arc::new(RwLock::new(HashSet::new())),
            store: None,
            client,
            connect_timeout,
            idle_timeout,
            force_cancel,
        }
    }

    pub fn with_store(mut self, store: Store) -> Self {
        self.routes = store.live_routes();
        self.revoked_tokens = store.live_revoked();
        self.store = Some(store);
        self
    }

    pub async fn set_token_prefix(&self, prefix: String) {
        *self.token_prefix.write().await = prefix;
    }

    pub async fn graceful_lock(&self) {
        {
            let mut lifecycle = self.lifecycle.write().await;
            if *lifecycle == Lifecycle::Locked {
                return;
            }
            *lifecycle = Lifecycle::Draining;
            self.draining.store(true, Ordering::SeqCst);
        }
        while self.pre_dispatch.load(Ordering::SeqCst) != 0 {
            tokio::task::yield_now().await;
        }
        self.private_key.zeroize().await;
        *self.lifecycle.write().await = Lifecycle::Locked;
    }

    pub async fn forced_lock(&self) {
        {
            let mut lifecycle = self.lifecycle.write().await;
            *lifecycle = Lifecycle::Locked;
            self.draining.store(true, Ordering::SeqCst);
            self.force_cancel.send_replace(true);
        }
        self.private_key.zeroize().await;
    }

    async fn begin_pre_dispatch(&self) -> Option<PreDispatchGuard> {
        let lifecycle = self.lifecycle.read().await;
        if *lifecycle != Lifecycle::Unlocked {
            return None;
        }
        self.pre_dispatch.fetch_add(1, Ordering::SeqCst);
        Some(PreDispatchGuard(self.pre_dispatch.clone()))
    }

    pub async fn lifecycle_name(&self) -> &'static str {
        match *self.lifecycle.read().await {
            Lifecycle::Unlocked => "unlocked",
            Lifecycle::Draining => "draining",
            Lifecycle::Locked => "locked",
        }
    }
}

fn normalize_prefix(path: &str) -> String {
    if path.is_empty() || path == "/" {
        String::new()
    } else {
        path.trim_end_matches('/').to_string()
    }
}

pub fn route_matches(prefix: &str, path: &str) -> bool {
    if prefix.is_empty() {
        true
    } else {
        path == prefix || path.starts_with(&format!("{prefix}/"))
    }
}

pub fn ingress_error(code: &str, status: StatusCode) -> Response<Body> {
    let body = serde_json::json!({"error": code}).to_string();
    Response::builder()
        .status(status)
        .header("X-Seal-Shadow-Error", code)
        .header("Content-Type", "application/json")
        .body(Body::from(body))
        .unwrap()
}

pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip_octal_reserved_v4(ip)
        }
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_blocked_ip(IpAddr::V4(mapped));
            }
            ip.is_loopback()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
                || ip.is_unspecified()
                || ip_octal_reserved_v6(ip)
                || is_ipv6_transition_address(ip)
        }
    }
}

fn ip_octal_reserved_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    (o[0] == 100 && (o[1] & 0xc0) == 64)
        || o[0] == 0
        || o[0] >= 240
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
}

fn ip_octal_reserved_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] == 0x2001 && s[1] == 0xdb8)
        || (s[0] == 0x100 && s[1] == 0)
}

fn is_ipv6_transition_address(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let ipv4_compatible = s[..6].iter().all(|segment| *segment == 0);
    let ipv4_translated = s[..4].iter().all(|segment| *segment == 0) && s[4] == 0xffff && s[5] == 0;
    let nat64 = s[0] == 0x0064 && s[1] == 0xff9b && ((s[2] == 0 && s[3] == 0) || s[2] == 1);
    let six_to_four = s[0] == 0x2002;
    let teredo = s[0] == 0x2001 && s[1] == 0;
    ipv4_compatible || ipv4_translated || nat64 || six_to_four || teredo
}

pub fn find_tokens(text: &str) -> Vec<String> {
    find_tokens_with_prefix(text, TOKEN_PREFIX)
}

pub fn find_tokens_with_prefix(text: &str, prefix: &str) -> Vec<String> {
    let prefix_bytes = prefix.as_bytes();
    if prefix_bytes.is_empty() {
        return Vec::new();
    }
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut i = 0;
    while i + prefix_bytes.len() <= bytes.len() {
        if &bytes[i..i + prefix_bytes.len()] == prefix_bytes {
            i += prefix_bytes.len();
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_')
            {
                i += 1;
            }
            if i > start {
                found.push(format!("{prefix}{}", &text[start..i]));
            }
        } else {
            i += 1;
        }
    }
    let mut seen = HashSet::new();
    found.retain(|token| seen.insert(token.clone()));
    found
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    headers.remove("host");
    for name in [
        "connection",
        "transfer-encoding",
        "keep-alive",
        "proxy-connection",
        "upgrade",
    ] {
        headers.remove(name);
    }
    let nominated: Vec<HeaderName> = headers
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
}

#[derive(Default)]
struct RelayTelemetry {
    route_alias: Option<String>,
    upstream_host: Option<String>,
    token_short_id: Option<String>,
    token_ids: Vec<String>,
}

fn match_service_route(
    routes: &HashMap<String, RelayRoute>,
    path: &str,
) -> Option<(RelayRoute, String)> {
    let rest = path.strip_prefix("/s/")?;
    let (alias, remaining) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, String::new()),
    };
    let route = routes.get(alias)?;
    if !route.enabled {
        return None;
    }
    Some((route.clone(), remaining))
}

#[allow(clippy::too_many_arguments)]
fn emit_relay_audit(
    state: &RelayState,
    kind: &str,
    method: &Method,
    path: &str,
    telemetry: RelayTelemetry,
    status: u16,
    error_code: Option<String>,
    started: Instant,
) {
    let Some(store) = state.store.clone() else {
        return;
    };
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    let latency_ms = started.elapsed().as_millis() as u64;
    let route_display = telemetry
        .route_alias
        .as_ref()
        .map(|alias| format!("/s/{alias}"));
    let summary = match &error_code {
        Some(code) => format!("{method} {path} -> {status} ({code})"),
        None => format!("{method} {path} -> {status}"),
    };
    let token_ids = telemetry.token_ids;
    let is_error = kind == "relay.rejected";
    let input = AuditEventInput {
        kind: kind.to_string(),
        summary,
        route: route_display,
        upstream_host: telemetry.upstream_host,
        status: Some(status),
        error_code,
        latency_ms: Some(latency_ms),
        token_short_id: telemetry.token_short_id,
    };
    tokio::spawn(async move {
        let _ = store.record_relay_hit(&token_ids, status, is_error).await;
        let _ = store.record_audit_and_persist(input).await;
    });
}

pub async fn relay(
    state: RelayState,
    req: Request<Body>,
) -> Result<Response<Body>, Response<Body>> {
    let started = Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let mut telemetry = RelayTelemetry::default();
    let result = relay_inner(&state, req, &mut telemetry).await;
    match &result {
        Ok(response) => {
            emit_relay_audit(
                &state,
                "relay.request",
                &method,
                &path,
                telemetry,
                response.status().as_u16(),
                None,
                started,
            );
        }
        Err(response) => {
            let error_code = response
                .headers()
                .get("X-Seal-Shadow-Error")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            emit_relay_audit(
                &state,
                "relay.rejected",
                &method,
                &path,
                telemetry,
                response.status().as_u16(),
                error_code,
                started,
            );
        }
    }
    result
}

async fn relay_inner(
    state: &RelayState,
    mut req: Request<Body>,
    telemetry: &mut RelayTelemetry,
) -> Result<Response<Body>, Response<Body>> {
    let method = req.method().clone();
    let uri = req.uri().clone();

    if *state.lifecycle.read().await != Lifecycle::Unlocked {
        return Err(ingress_error("locked", StatusCode::SERVICE_UNAVAILABLE));
    }
    if uri.scheme().is_some() {
        return Err(ingress_error(
            "absolute-form-rejected",
            StatusCode::BAD_REQUEST,
        ));
    }
    if method == Method::CONNECT {
        return Err(ingress_error(
            "method-not-allowed",
            StatusCode::METHOD_NOT_ALLOWED,
        ));
    }
    let matched_route = {
        let routes = state.routes.read().await;
        match_service_route(&routes, uri.path())
    };
    if let Some((ref route, _)) = matched_route {
        telemetry.route_alias = Some(route.alias.clone());
    } else if !route_matches(&state.local_prefix, uri.path()) {
        return Err(ingress_error("route-mismatch", StatusCode::NOT_FOUND));
    }

    let mut headers = req.headers_mut().clone();
    let nominated: Vec<String> = headers
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(',').map(str::trim).map(str::to_string))
        .collect();
    strip_hop_headers(&mut headers);
    for name in nominated {
        headers.remove(name.as_str());
    }

    let mut token_text = String::new();
    for (_, value) in headers.iter() {
        if let Ok(text) = value.to_str() {
            token_text.push(' ');
            token_text.push_str(text);
        }
    }
    if let Some(query) = uri.query() {
        token_text.push('?');
        token_text.push_str(query);
    }
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok())
        && let Some(encoded) = auth.strip_prefix("Basic ")
    {
        use base64::{Engine, engine::general_purpose::STANDARD};
        if let Ok(decoded) = STANDARD.decode(encoded)
            && let Some(colon) = decoded.iter().position(|b| *b == b':')
            && let Ok(password) = std::str::from_utf8(&decoded[colon + 1..])
        {
            token_text.push(' ');
            token_text.push_str(password);
        }
    }
    let active_prefix = state.token_prefix.read().await.clone();
    let tokens = find_tokens_with_prefix(&token_text, &active_prefix);
    if tokens.is_empty() {
        return Err(ingress_error("missing-token", StatusCode::UNAUTHORIZED));
    }
    telemetry.token_ids = tokens.iter().map(|t| token_hash(t)).collect();

    let dispatch_guard = state
        .begin_pre_dispatch()
        .await
        .ok_or_else(|| ingress_error("locked", StatusCode::SERVICE_UNAVAILABLE))?;
    let mut envelopes = Vec::with_capacity(tokens.len());
    for token in &tokens {
        match state.private_key.unseal_with_prefix(token, &active_prefix) {
            Ok(env) => envelopes.push((token.clone(), env)),
            Err(_) => return Err(ingress_error("unseal-failed", StatusCode::UNAUTHORIZED)),
        }
    }
    telemetry.token_short_id = tokens.first().map(|t| short_token_id(&token_hash(t)));

    {
        let revoked = state.revoked_tokens.read().await;
        for token in &tokens {
            if revoked.contains(&token_hash(token)) {
                return Err(ingress_error("token-revoked", StatusCode::UNAUTHORIZED));
            }
        }
    }

    for (_, envelope) in &envelopes {
        if let Some(exp) = envelope.exp {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if exp <= now {
                return Err(ingress_error("token-expired", StatusCode::UNAUTHORIZED));
            }
        }
    }

    // The secret is substituted wherever its token appears, so every
    // appearance must be a credential position before anything is replaced.
    {
        let basic_password = basic_password(&headers);
        for (token, envelope) in &envelopes {
            if !token_placement_ok(
                token,
                envelope,
                &headers,
                uri.query(),
                basic_password.as_ref().map(|p| p.as_str()),
            ) {
                return Err(ingress_error("token-misplaced", StatusCode::BAD_REQUEST));
            }
        }
    }

    // Basic Auth mismatch is checked across tokens before destination conflicts.
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok())
        && let Some(encoded) = auth.strip_prefix("Basic ")
    {
        use base64::{Engine, engine::general_purpose::STANDARD};
        if let Ok(decoded) = STANDARD.decode(encoded)
            && let Some(colon) = decoded.iter().position(|b| *b == b':')
        {
            let user = String::from_utf8_lossy(&decoded[..colon]).into_owned();
            let password = &decoded[colon + 1..];
            if let Ok(password_text) = std::str::from_utf8(password) {
                for token in find_tokens(password_text) {
                    if let Some((_, envelope)) = envelopes.iter().find(|(t, _)| t == &token)
                        && let Some(expected) = &envelope.basic_user
                        && &user != expected
                    {
                        return Err(ingress_error(
                            "basic-user-mismatch",
                            StatusCode::UNAUTHORIZED,
                        ));
                    }
                }
            }
        }
    }

    let first_url = &envelopes[0].1.url;
    telemetry.upstream_host = host_from_url(first_url);
    if envelopes.iter().any(|(_, env)| &env.url != first_url) {
        return Err(ingress_error(
            "conflicting-destinations",
            StatusCode::UNAUTHORIZED,
        ));
    }
    let first_grant = envelopes
        .iter()
        .find_map(|(_, env)| env.grant_id.as_deref());
    if let Some(expected_gid) = first_grant
        && envelopes
            .iter()
            .any(|(_, env)| matches!(env.grant_id.as_deref(), Some(gid) if gid != expected_gid))
    {
        return Err(ingress_error(
            "conflicting-grants",
            StatusCode::UNAUTHORIZED,
        ));
    }
    if let Some((ref route, _)) = matched_route
        && let Some(ref expected_base) = route.upstream_base
    {
        let normalized_first = first_url.trim_end_matches('/');
        let normalized_expected = expected_base.trim_end_matches('/');
        if normalized_first != normalized_expected
            && !normalized_first.starts_with(&format!("{normalized_expected}/"))
        {
            return Err(ingress_error(
                "route-upstream-mismatch",
                StatusCode::FORBIDDEN,
            ));
        }
    }

    let (socket_ips, upstream_base) = match resolve_upstream(first_url).await {
        Ok(v) => v,
        Err(_) => return Err(ingress_error("blocked-destination", StatusCode::FORBIDDEN)),
    };
    if socket_ips.iter().any(|ip| is_blocked_ip(*ip)) {
        #[cfg(not(feature = "test-ssrf-bypass"))]
        return Err(ingress_error("blocked-destination", StatusCode::FORBIDDEN));
        #[cfg(feature = "test-ssrf-bypass")]
        let _ = &socket_ips;
    }

    let remaining = if let Some((_, rem)) = matched_route {
        rem
    } else if state.local_prefix.is_empty() {
        uri.path().to_string()
    } else if uri.path() == state.local_prefix {
        String::new()
    } else {
        uri.path()
            .strip_prefix(&format!("{}/", state.local_prefix))
            .map(|s| format!("/{s}"))
            .unwrap_or_default()
    };

    // Substitute token occurrences, preserving all non-token bytes.
    let mut query = Zeroizing::new(uri.query().unwrap_or_default().to_string());
    let mut header_values: Vec<(HeaderName, HeaderValue)> = Vec::new();
    for (name, value) in headers.iter() {
        if name.as_str() == "host" {
            continue;
        }
        let mut text = Zeroizing::new(value.as_bytes().to_vec());
        for (token, envelope) in &envelopes {
            let secret = envelope.secret();
            text = Zeroizing::new(replace_bytes(&text, token.as_bytes(), secret.as_bytes()));
        }
        if let Ok(value) = HeaderValue::from_bytes(text.as_slice()) {
            header_values.push((name.clone(), value));
        }
    }
    for (token, envelope) in &envelopes {
        let secret = envelope.secret();
        query = Zeroizing::new(query.replace(token, secret.as_str()));
    }

    let mut upstream = upstream_base.trim_end_matches('/').to_string();
    upstream.push_str(&remaining);
    if !query.is_empty() {
        upstream.push('?');
        upstream.push_str(query.as_str());
    }
    let upstream_url = reqwest::Url::parse(&upstream)
        .map_err(|_| ingress_error("blocked-destination", StatusCode::FORBIDDEN))?;

    // Parsing resolves `..` (also as `%2e%2e`), so check the path that will
    // actually be sent: it must stay under the token's URL.
    let base_path = reqwest::Url::parse(&upstream_base)
        .map(|base| base.path().trim_end_matches('/').to_string())
        .unwrap_or_default();
    let Some(relative_path) = path_under_base(upstream_url.path(), &base_path) else {
        return Err(ingress_error("path-outside-base", StatusCode::BAD_REQUEST));
    };
    if envelopes
        .iter()
        .any(|(_, envelope)| !token_scope_ok(envelope, &method, relative_path))
    {
        return Err(ingress_error("token-scope", StatusCode::FORBIDDEN));
    }

    let mut pinned = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(state.connect_timeout);
    let host = upstream_url.host_str().unwrap_or_default();
    // All validated addresses in one override: each `resolve` call replaces
    // the previous one, which left only the last address (often IPv6) to try.
    let port = upstream_url.port_or_known_default().unwrap_or(443);
    let pinned_addrs: Vec<SocketAddr> = socket_ips
        .iter()
        .map(|ip| SocketAddr::new(*ip, port))
        .collect();
    pinned = pinned.resolve_to_addrs(host, &pinned_addrs);
    let pinned_client = pinned
        .build()
        .map_err(|_| ingress_error("blocked-destination", StatusCode::FORBIDDEN))?;

    let is_basic_auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("Basic "));

    let mut upstream_headers = HeaderMap::new();
    for (name, value) in header_values {
        if name.as_str() == "authorization" && is_basic_auth {
            continue;
        }
        upstream_headers.append(name, value);
    }

    // Basic auth needs special handling after the general substitution.
    if is_basic_auth
        && let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok())
        && let Some(encoded) = auth.strip_prefix("Basic ")
    {
        use base64::{Engine, engine::general_purpose::STANDARD};
        if let Ok(decoded) = STANDARD.decode(encoded)
            && let Some(colon) = decoded.iter().position(|b| *b == b':')
        {
            let user = String::from_utf8_lossy(&decoded[..colon]).into_owned();
            let password =
                Zeroizing::new(String::from_utf8_lossy(&decoded[colon + 1..]).into_owned());
            let mut substituted = Zeroizing::new(password.to_string());
            for (token, envelope) in &envelopes {
                let secret = envelope.secret();
                if password.contains(token) {
                    if let Some(expected) = &envelope.basic_user {
                        if user == *expected {
                            substituted =
                                Zeroizing::new(substituted.replace(token, secret.as_str()));
                        }
                    } else {
                        substituted = Zeroizing::new(substituted.replace(token, secret.as_str()));
                    }
                }
            }
            if *substituted != *password {
                let credentials = Zeroizing::new(format!("{user}:{}", substituted.as_str()));
                let new_value = STANDARD.encode(credentials.as_bytes());
                upstream_headers.insert(
                    "authorization",
                    HeaderValue::from_str(&format!("Basic {new_value}"))
                        .unwrap_or_else(|_| HeaderValue::from_static("")),
                );
            }
        }
    }

    // Ask for an uncompressed response so secrets in it can be found and
    // replaced; compressed bodies would pass through unredacted.
    upstream_headers.insert("accept-encoding", HeaderValue::from_static("identity"));
    let redactor = Redactor::new(
        envelopes
            .iter()
            .map(|(token, envelope)| {
                (
                    Zeroizing::new(envelope.secret().as_bytes().to_vec()),
                    token.as_bytes().to_vec(),
                )
            })
            .collect(),
    );

    let mut out_req = pinned_client.request(method, upstream_url);
    out_req = out_req.headers(upstream_headers);
    let body = std::mem::replace(req.body_mut(), Body::empty());
    let stream = body
        .into_data_stream()
        .map(|item| item.map_err(std::io::Error::other));
    out_req = out_req.body(reqwest::Body::wrap_stream(stream));

    let mut force_rx = state.force_cancel.subscribe();
    let lifecycle_guard = state.lifecycle.read().await;
    if *lifecycle_guard != Lifecycle::Unlocked || *force_rx.borrow() {
        return Err(ingress_error("locked", StatusCode::SERVICE_UNAVAILABLE));
    }
    let mut send_future = Box::pin(out_req.send());
    let initial_poll = poll_fn(|cx| Poll::Ready(send_future.as_mut().poll(cx))).await;
    drop(lifecycle_guard);
    drop(dispatch_guard);
    let response_result = match initial_poll {
        Poll::Ready(result) => result,
        Poll::Pending => {
            tokio::select! {
                biased;
                _ = force_rx.changed() => {
                    return Ok(Response::builder()
                        .status(StatusCode::BAD_GATEWAY)
                        .body(Body::empty())
                        .unwrap());
                }
                result = &mut send_future => result,
            }
        }
    };

    let response = match response_result {
        Ok(response) => response,
        Err(_) => {
            return Ok(Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(Body::empty())
                .unwrap());
        }
    };

    let status =
        StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut downstream_headers = HeaderMap::new();
    let response_nominated: Vec<HeaderName> = response
        .headers()
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    for (name, value) in response.headers() {
        if is_hop_header(name.as_str()) {
            continue;
        }
        if response_nominated.iter().any(|nominated| nominated == name) {
            continue;
        }
        // The body length changes when a secret is replaced by its token.
        if name == axum::http::header::CONTENT_LENGTH {
            continue;
        }
        downstream_headers.append(name, redactor.header_value(value));
    }
    state.active_streams.fetch_add(1, Ordering::SeqCst);
    let active = state.active_streams.clone();
    let upstream_stream = response.bytes_stream();
    let mut stream_force_rx = state.force_cancel.subscribe();
    let force_stream = async move {
        if !*stream_force_rx.borrow() {
            let _ = stream_force_rx.changed().await;
        }
    };
    let stream = upstream_stream.take_until(force_stream);
    struct StreamGuard(std::sync::Arc<AtomicUsize>);
    impl Drop for StreamGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let guard = std::sync::Arc::new(StreamGuard(active));
    let redactor = std::sync::Arc::new(std::sync::Mutex::new(redactor));
    let flush = std::sync::Arc::clone(&redactor);
    let stream = stream
        .map(move |item| {
            let _ = &guard;
            item.map(|chunk| {
                let mut redactor = redactor.lock().unwrap_or_else(|e| e.into_inner());
                axum::body::Bytes::from(redactor.push(&chunk, false))
            })
        })
        .chain(futures_util::stream::once(async move {
            let mut redactor = flush.lock().unwrap_or_else(|e| e.into_inner());
            Ok(axum::body::Bytes::from(redactor.push(&[], true)))
        }));
    let body = Body::from_stream(stream);
    let mut downstream = Response::builder().status(status).body(body).unwrap();
    *downstream.headers_mut() = downstream_headers;
    Ok(downstream)
}

fn is_hop_header(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "transfer-encoding"
            | "keep-alive"
            | "proxy-connection"
            | "upgrade"
            | "trail"
    )
}

/// Whether every occurrence of `token` in the request is somewhere the
/// upstream treats as a credential. Anywhere else (a search or SOQL query, an
/// arbitrary header) the upstream may echo the value back, which would hand
/// the real secret to whoever holds the token.
///
/// A token bound to a header may appear only in that header (or in the Basic
/// password when bound to `authorization`). An unbound token, sealed before
/// binding existed, must be the whole credential: an entire header value with
/// an optional auth scheme, the entire Basic password, or the entire value of
/// a query parameter.
fn token_placement_ok(
    token: &str,
    envelope: &SealedEnvelope,
    headers: &HeaderMap,
    query: Option<&str>,
    basic_password: Option<&str>,
) -> bool {
    let bound = envelope.header.as_deref();
    let needle = token.as_bytes();
    for (name, value) in headers {
        let value = value.as_bytes();
        if !value.windows(needle.len()).any(|w| w == needle) {
            continue;
        }
        let allowed = match bound {
            Some(bound) => name.as_str() == bound,
            None => is_whole_credential(value, needle),
        };
        if !allowed {
            return false;
        }
    }
    if let Some(password) = basic_password
        && password.contains(token)
    {
        let allowed = match bound {
            Some(bound) => bound == "authorization",
            None => password == token,
        };
        if !allowed {
            return false;
        }
    }
    for pair in query.unwrap_or_default().split('&') {
        if !pair.contains(token) {
            continue;
        }
        let whole_value = matches!(pair.split_once('='), Some((_, value)) if value == token);
        if bound.is_some() || !whole_value {
            return false;
        }
    }
    true
}

/// `token` or `<scheme> token`, e.g. `Bearer shd_...`.
fn is_whole_credential(value: &[u8], token: &[u8]) -> bool {
    let Some(head) = value.strip_suffix(token) else {
        return false;
    };
    match head.strip_suffix(b" ") {
        None => head.is_empty(),
        Some(scheme) => {
            !scheme.is_empty()
                && scheme
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        }
    }
}

fn basic_password(headers: &HeaderMap) -> Option<Zeroizing<String>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let encoded = headers
        .get("authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Basic ")?;
    let decoded = Zeroizing::new(STANDARD.decode(encoded).ok()?);
    let colon = decoded.iter().position(|b| *b == b':')?;
    let password = std::str::from_utf8(&decoded[colon + 1..]).ok()?;
    Some(Zeroizing::new(password.to_string()))
}

/// The part of `path` below `base` (always starting with `/`, or empty), or
/// `None` if `path` is outside `base`.
fn path_under_base<'a>(path: &'a str, base: &str) -> Option<&'a str> {
    let rest = path.strip_prefix(base)?;
    (rest.is_empty() || rest.starts_with('/')).then_some(rest)
}

/// Whether a token's method and path limits allow this request. `path` is
/// relative to the token's URL.
fn token_scope_ok(envelope: &SealedEnvelope, method: &Method, path: &str) -> bool {
    if !envelope.methods.is_empty() && !envelope.methods.iter().any(|m| m == method.as_str()) {
        return false;
    }
    if envelope.paths.is_empty() {
        return true;
    }
    // Servers may decode these into `/` or `\` after our check.
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2f") || lower.contains("%5c") || path.contains('\\') {
        return false;
    }
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    envelope.paths.iter().any(|pattern| {
        let wanted: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
        wanted.len() <= segments.len()
            && wanted
                .iter()
                .zip(&segments)
                .all(|(want, got)| *want == "*" || want == got)
    })
}

/// Replaces upstream secrets with their tokens in a response body, chunk by
/// chunk. Bytes that could be the start of a secret split across chunks are
/// held back until the next chunk; everything else is passed on at once, so
/// streaming responses are not delayed.
struct Redactor {
    pairs: Vec<(Zeroizing<Vec<u8>>, Vec<u8>)>,
    carry: Zeroizing<Vec<u8>>,
}

impl Redactor {
    fn new(mut pairs: Vec<(Zeroizing<Vec<u8>>, Vec<u8>)>) -> Self {
        pairs.retain(|(secret, _)| !secret.is_empty());
        // Longest first, so a secret containing another is replaced whole.
        pairs.sort_by_key(|(secret, _)| std::cmp::Reverse(secret.len()));
        Self {
            pairs,
            carry: Zeroizing::new(Vec::new()),
        }
    }

    fn push(&mut self, chunk: &[u8], last: bool) -> Vec<u8> {
        let mut buf = Zeroizing::new(std::mem::take(&mut *self.carry));
        buf.extend_from_slice(chunk);
        let mut out = Vec::with_capacity(buf.len());
        let mut i = 0;
        'scan: while i < buf.len() {
            let rest = &buf[i..];
            for (secret, token) in &self.pairs {
                if rest.starts_with(secret) {
                    out.extend_from_slice(token);
                    i += secret.len();
                    continue 'scan;
                }
            }
            if !last
                && self
                    .pairs
                    .iter()
                    .any(|(secret, _)| secret.len() > rest.len() && secret.starts_with(rest))
            {
                break;
            }
            out.push(buf[i]);
            i += 1;
        }
        self.carry = Zeroizing::new(buf[i..].to_vec());
        out
    }

    fn header_value(&self, value: &HeaderValue) -> HeaderValue {
        let mut text = value.as_bytes().to_vec();
        for (secret, token) in &self.pairs {
            text = replace_bytes(&text, secret, token);
        }
        HeaderValue::from_bytes(&text).unwrap_or_else(|_| value.clone())
    }
}

fn replace_bytes(input: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i..].starts_with(needle) {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

async fn resolve_upstream(url: &str) -> Result<(Vec<IpAddr>, String), ()> {
    let url = reqwest::Url::parse(url).map_err(|_| ())?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(());
    }
    let host = url
        .host_str()
        .ok_or(())?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    let mut ips = Vec::new();
    if let Ok(ip) = host.parse::<IpAddr>() {
        ips.push(ip);
    } else {
        let resolved = tokio::net::lookup_host((host, url.port_or_known_default().unwrap_or(80)))
            .await
            .map_err(|_| ())?;
        ips.extend(resolved.map(|socket| socket.ip()));
    }
    if ips.is_empty() {
        return Err(());
    }
    let mut base_url = url.clone();
    base_url.set_query(None);
    base_url.set_fragment(None);
    let mut base = base_url.to_string();
    base = base.trim_end_matches('/').to_string();
    Ok((ips, base))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_route_boundaries() {
        assert!(route_matches("/api/v4", "/api/v4"));
        assert!(route_matches("/api/v4", "/api/v4/projects"));
        assert!(!route_matches("/api/v4", "/api/v40"));
        assert!(route_matches("", "/anything"));
    }

    #[test]
    fn discovers_distinct_tokens() {
        let text = "PRIVATE-TOKEN: shd_v1_aaa; note shd_v1_bbb and shd_v1_aaa";
        assert_eq!(
            find_tokens(text),
            vec!["shd_v1_aaa".to_string(), "shd_v1_bbb".to_string()]
        );
        let custom = "Authorization: Token shd_apl_xyz; Authorization: Bearer shd_v1_ignored";
        assert_eq!(
            find_tokens_with_prefix(custom, "shd_apl_"),
            vec!["shd_apl_xyz".to_string()]
        );
    }

    #[test]
    fn blocks_common_internal_ranges() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "224.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::10.0.0.1",
            "::ffff:0:0:0",
            "64:ff9b::a00:1",
            "64:ff9b:1::a00:1",
            "2002:0a00:0001::1",
            "2001:0000::1",
        ] {
            assert!(is_blocked_ip(ip.parse().unwrap()), "{ip}");
        }
        assert!(!is_blocked_ip("::ffff:8.8.8.8".parse().unwrap()));
    }

    #[tokio::test]
    async fn graceful_lock_waits_for_admitted_pre_dispatch_work() {
        let local_base: Uri = "http://127.0.0.1:8081/api".parse().unwrap();
        let state = RelayState::new(
            [7; 32],
            &local_base,
            std::time::Duration::from_secs(10),
            std::time::Duration::from_secs(60),
        );
        let permit = state.begin_pre_dispatch().await.unwrap();
        let lock_state = state.clone();
        let lock = tokio::spawn(async move {
            lock_state.graceful_lock().await;
        });

        while *state.lifecycle.read().await == Lifecycle::Unlocked {
            tokio::task::yield_now().await;
        }
        assert_eq!(*state.lifecycle.read().await, Lifecycle::Draining);
        assert!(state.private_key.is_unlocked().await);
        drop(permit);
        lock.await.unwrap();

        assert_eq!(*state.lifecycle.read().await, Lifecycle::Locked);
        assert!(!state.private_key.is_unlocked().await);
        assert!(state.begin_pre_dispatch().await.is_none());
    }

    #[test]
    fn matches_service_route_aliases_cleanly() {
        let mut routes = HashMap::new();
        routes.insert(
            "gitlab".to_string(),
            RelayRoute {
                alias: "gitlab".to_string(),
                upstream_base: Some("https://gitlab.com/api/v4".to_string()),
                description: String::new(),
                enabled: true,
                created_at: 0,
            },
        );
        routes.insert(
            "disabled".to_string(),
            RelayRoute {
                alias: "disabled".to_string(),
                upstream_base: None,
                description: String::new(),
                enabled: false,
                created_at: 0,
            },
        );
        let (route, rem) = match_service_route(&routes, "/s/gitlab/projects/1").unwrap();
        assert_eq!(route.alias, "gitlab");
        assert_eq!(rem, "/projects/1");

        let (route_root, rem_root) = match_service_route(&routes, "/s/gitlab").unwrap();
        assert_eq!(route_root.alias, "gitlab");
        assert_eq!(rem_root, "");

        assert!(match_service_route(&routes, "/s/gitlab2/projects").is_none());
        assert!(match_service_route(&routes, "/s/disabled/projects").is_none());
    }

    #[test]
    fn ingress_error_shape() {
        let response = ingress_error("locked", StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response.headers().get("x-seal-shadow-error").unwrap(),
            "locked"
        );
    }

    #[test]
    fn redacts_secrets_split_across_chunks() {
        let mut redactor = Redactor::new(vec![(
            Zeroizing::new(b"sekret".to_vec()),
            b"shd_v1_tok".to_vec(),
        )]);
        let mut out = redactor.push(b"error: bad key se", false);
        // Only the possible start of the secret is held back.
        assert_eq!(out, b"error: bad key ");
        out.extend(redactor.push(b"kret; ends with se", false));
        out.extend(redactor.push(b"", true));
        assert_eq!(out, b"error: bad key shd_v1_tok; ends with se");
    }
}

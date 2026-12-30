//! Sealing secrets into tokens, and creating, rotating, sharing and revoking tokens.

use super::*;

/// Checks an upstream URL and returns it normalised, its host, and its
/// database protocol (`None` for HTTP).
pub(super) async fn validate_and_normalize_upstream(
    state: &UiState,
    raw_url: &str,
) -> Result<(String, String, Option<DbProtocol>), (StatusCode, Json<Value>)> {
    let parsed = reqwest::Url::parse(raw_url).map_err(|_| bad_request("invalid upstream URL"))?;
    if let Some(protocol) = DbProtocol::from_scheme(parsed.scheme()) {
        let (url, host) = validate_database_url(state, parsed, protocol).await?;
        return Ok((url, host, Some(protocol)));
    }
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(bad_request(
            "upstream URL must use http, https, postgres, redis or rediss",
        ));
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
    Ok((normalized_url, host, None))
}

/// A database URL is kept with only its TLS settings; the user goes in the
/// username field and the password is the secret, never in the URL.
async fn validate_database_url(
    state: &UiState,
    mut url: reqwest::Url,
    protocol: DbProtocol,
) -> Result<(String, String), (StatusCode, Json<Value>)> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(bad_request(
            "leave the user and password out of the database URL: enter the user as the username and the password as the secret",
        ));
    }
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| bad_request("the database URL needs a host"))?
        .to_string();
    if protocol == DbProtocol::Postgres && url.path().trim_matches('/').contains('/') {
        return Err(bad_request(
            "the PostgreSQL URL path must be a single database name",
        ));
    }
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(k, _)| k == "sslmode" || k == "sslrootcert")
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if kept.is_empty() {
        url.set_query(None);
    } else {
        url.query_pairs_mut().clear().extend_pairs(&kept);
    }
    url.set_fragment(None);
    TlsSettings::from_url(&url).map_err(|e| bad_request(&e))?;
    crate::db::resolve_destination(&state.db, &url, protocol)
        .await
        .map_err(|e| bad_request(&e))?;
    Ok((url.as_str().trim_end_matches('/').to_string(), host))
}

/// Normalises a header name a token is bound to; the relay compares it
/// against `HeaderName::as_str`, which is always lower case.
pub(super) fn bound_header_name(name: &str) -> Result<String, (StatusCode, Json<Value>)> {
    axum::http::HeaderName::from_bytes(name.as_bytes())
        .map(|name| name.as_str().to_string())
        .map_err(|_| bad_request(&format!("invalid header name: {name}")))
}

pub(super) fn scope_methods(methods: &[String]) -> Result<Vec<String>, (StatusCode, Json<Value>)> {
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

pub(super) fn scope_paths(paths: &[String]) -> Result<Vec<String>, (StatusCode, Json<Value>)> {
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
pub(super) async fn seal_for_running_relay(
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

pub(super) async fn seal_key(
    State(state): State<UiState>,
    Json(request): Json<SealRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let pub_trimmed = request.public_key.trim().to_string();
    parse_public(&pub_trimmed).map_err(|_| bad_request("invalid public key"))?;
    let pk_fp = key_fingerprint(&pub_trimmed).map_err(|_| bad_request("invalid public key"))?;
    if request.secret.is_empty() {
        return Err(bad_request("upstream key cannot be empty"));
    }

    let (normalized_url, host, database) =
        validate_and_normalize_upstream(&state, &request.url).await?;
    if database.is_some()
        && (request.header.is_some() || !request.methods.is_empty() || !request.paths.is_empty())
    {
        return Err(bad_request(
            "header, methods and paths do not apply to database tokens",
        ));
    }
    let basic_user = request
        .basic_user
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());
    if database == Some(DbProtocol::Postgres) && basic_user.is_none() {
        return Err(bad_request("a PostgreSQL token needs the database user"));
    }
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
        basic_user,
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

#[allow(clippy::too_many_arguments)]
pub(super) async fn build_sealed_grant(
    state: &UiState,
    pub_key: &str,
    url: &str,
    label: &str,
    issued_to: Vec<String>,
    headers_in: Vec<(String, Zeroizing<String>)>,
    basic_user: Option<String>,
    existing_identity: Option<(String, String, u64)>,
) -> Result<(TokenGrantRecord, Vec<Value>, Vec<(String, String)>), (StatusCode, Json<Value>)> {
    let basic_user = basic_user
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());
    if basic_user.as_deref().is_some_and(|u| u.contains(':')) {
        return Err(bad_request("Basic auth username cannot contain ':'"));
    }
    let pub_trimmed = pub_key.trim().to_string();
    parse_public(&pub_trimmed).map_err(|_| bad_request("invalid public key"))?;
    let pk_fp = key_fingerprint(&pub_trimmed).map_err(|_| bad_request("invalid public key"))?;
    if headers_in.is_empty() {
        return Err(bad_request(
            "at least one header with a secret value is required",
        ));
    }
    let (normalized_url, host, database) = validate_and_normalize_upstream(state, url).await?;
    if database.is_some() && headers_in.len() != 1 {
        return Err(bad_request(
            "a database token has exactly one secret: the password",
        ));
    }
    if database == Some(DbProtocol::Postgres) && basic_user.is_none() {
        return Err(bad_request("a PostgreSQL token needs the database user"));
    }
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
            basic_user: basic_user.clone(),
            exp: None,
            grant_id: Some(grant_id.clone()),
            // Database tokens are a password, not a header value.
            header: if database.is_some() {
                None
            } else {
                Some(bound_header_name(&clean_name)?)
            },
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
        basic_user,
        created_at,
        revoked_at: None,
        requests: 0,
        today_requests: 0,
    };
    Ok((grant, response_tokens, secret_pairs))
}

pub(super) async fn seal_and_record_grant(
    state: &UiState,
    pub_key: &str,
    url: &str,
    label: &str,
    issued_to: Vec<String>,
    headers_in: Vec<(String, Zeroizing<String>)>,
    basic_user: Option<String>,
) -> Result<(TokenGrantRecord, Vec<Value>), (StatusCode, Json<Value>)> {
    let (grant, response_tokens, secret_pairs) = build_sealed_grant(
        state, pub_key, url, label, issued_to, headers_in, basic_user, None,
    )
    .await?;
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

pub(super) async fn create_grant(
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
        request.basic_user,
    )
    .await?;
    Ok(Json(json!({ "grant": grant, "tokens": tokens })))
}

pub(super) async fn update_grant_meta(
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

pub(super) async fn rotate_grant(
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
            existing.basic_user.clone(),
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
            existing.basic_user.clone(),
        )
        .await?
    };
    Ok(Json(json!({ "grant": new_grant, "tokens": tokens })))
}

pub(super) async fn get_grant_tokens(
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

pub(super) async fn revoke_grant(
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

pub(super) async fn list_tokens(State(state): State<UiState>) -> Json<Value> {
    let snap = state.store.snapshot().await;
    Json(json!({ "tokens": snap.issued_tokens }))
}

pub(super) async fn revoke_token(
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

pub(super) async fn unrevoke_token(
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

pub(super) async fn delete_token_record(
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

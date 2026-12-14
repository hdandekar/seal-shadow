//! The web page's test-request feature: sending a request through the local relay.

use super::*;

pub(super) async fn run_test_inspect(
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

pub(super) fn relay_loopback_target(relay_listen: SocketAddr) -> SocketAddr {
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

pub(super) async fn run_test_request(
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
pub(super) fn relay_test_url(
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

pub(super) fn normalize_test_path(raw: &str) -> Result<String, (StatusCode, Json<Value>)> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') || trimmed.starts_with("//") {
        return Err(bad_request(
            "test request path must start with '/' and target the local relay",
        ));
    }
    Ok(trimmed.to_string())
}

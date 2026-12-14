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

use super::server::has_valid_bearer_token;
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
        db: std::sync::Arc::new(DbConfig::default()),
    };

    let Json(created) = create_grant(
        State(state.clone()),
        Json(CreateGrantRequest {
            public_key: pub_key.clone(),
            url: "https://8.8.8.8/api".to_string(),
            label: Some("two-header-token".to_string()),
            issued_to: vec!["alice@co.com".to_string(), "bob@co.com".to_string()],
            headers: vec![
                GrantHeaderInput {
                    name: "X-Key-One".to_string(),
                    secret: Zeroizing::new("key_one_secret".to_string()),
                },
                GrantHeaderInput {
                    name: "X-Key-Two".to_string(),
                    secret: Zeroizing::new("key_two_secret".to_string()),
                },
            ],
            basic_user: None,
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
    assert_eq!(env0.secret().as_str(), "key_one_secret");
    assert_eq!(env1.secret().as_str(), "key_two_secret");
    assert_eq!(env0.grant_id.as_deref(), Some(grant_id.as_str()));
    assert_eq!(env1.grant_id.as_deref(), Some(grant_id.as_str()));

    // Rotate: keep the X-Key-One secret cached, replace X-Key-Two
    let Json(rotated) = rotate_grant(
        State(state.clone()),
        Path(grant_id.clone()),
        Json(RotateGrantRequest {
            public_key: pub_key,
            url: "https://8.8.8.8/api".to_string(),
            label: "two-header-token-v2".to_string(),
            issued_to: vec!["alice@co.com".to_string()],
            revoke_old: true,
            headers: vec![
                RotateHeaderInput {
                    name: "X-Key-One".to_string(),
                    secret: None,
                },
                RotateHeaderInput {
                    name: "X-Key-Two".to_string(),
                    secret: Some(Zeroizing::new("key_two_rotated".to_string())),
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
    assert_eq!(renv0.secret().as_str(), "key_one_secret");
    assert_eq!(renv1.secret().as_str(), "key_two_rotated");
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
    assert_eq!(snap.grants[0].label, "two-header-token-v2");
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

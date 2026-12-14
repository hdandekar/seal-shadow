use super::*;
use crate::crypto::generate_keypair;

#[tokio::test]
async fn persists_keys_routes_tokens_and_revocations() {
    let dir = std::env::temp_dir().join(format!("seal-shadow-store-test-{}", now_secs()));
    let _ = std::fs::remove_dir_all(&dir);

    let store = Store::open(Some(dir.clone())).unwrap();
    let (pub_key, _) = generate_keypair();
    let saved_key = store.save_public_key("Central", &pub_key).await.unwrap();
    let route = store
        .save_route(
            "gitlab",
            Some("https://gitlab.com/api/v4".to_string()),
            "GitLab".to_string(),
            true,
        )
        .await
        .unwrap();
    assert_eq!(route.alias, "gitlab");

    let token_id = sha256_hex(b"shd_v1_dummy");
    store
        .record_issued_token(IssuedTokenRecord {
            token_id: token_id.clone(),
            short_id: token_id[..12].to_string(),
            label: "dev-token".to_string(),
            issued_to: "alice@example.com".to_string(),
            service_name: "GitLab API v4".to_string(),
            upstream_url: "https://gitlab.com/api/v4".to_string(),
            route_alias: Some("gitlab".to_string()),
            public_key_fingerprint: saved_key.fingerprint.clone(),
            created_at: now_secs(),
            expires_at: None,
            revoked_at: None,
            revoke_reason: None,
            grant_id: None,
            header_name: None,
        })
        .await
        .unwrap();
    store
        .revoke_token(&token_id, Some("rotated".to_string()))
        .await
        .unwrap();
    assert!(store.live_revoked().read().await.contains(&token_id));

    let reopened = Store::open(Some(dir.clone())).unwrap();
    let snap = reopened.snapshot().await;
    assert_eq!(snap.public_keys.len(), 1);
    assert_eq!(snap.routes.len(), 1);
    assert_eq!(snap.issued_tokens.len(), 1);
    assert!(reopened.live_revoked().read().await.contains(&token_id));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn encrypted_sqlite_round_trip_and_wrong_key_rejected() {
    let dir = std::env::temp_dir().join(format!("seal-shadow-enc-test-{}", now_secs()));
    let _ = std::fs::remove_dir_all(&dir);

    let store = Store::open_with_key(Some(dir.clone()), Some("my-secret-passphrase")).unwrap();
    store.set_token_tag(Some("apl")).await.unwrap();
    let (pub_key, priv_key) = generate_keypair();
    store.save_public_key("Org Key", &pub_key).await.unwrap();
    store
        .save_keypair_config(&SavedKeypairConfig {
            private_key: priv_key.to_string(),
            local_base: "http://127.0.0.1:9001".to_string(),
            token_tag: "apl".to_string(),
        })
        .unwrap();

    assert!(Store::open_with_key(Some(dir.clone()), Some("wrong-key")).is_err());
    assert!(Store::open_with_key(Some(dir.clone()), None).is_err());

    let reopened = Store::open_with_key(Some(dir.clone()), Some("my-secret-passphrase")).unwrap();
    let snap = reopened.snapshot().await;
    assert_eq!(snap.token_tag, "apl");
    assert!(snap.encrypted_persistence);
    assert!(snap.has_saved_keypair);
    let cfg = reopened.load_saved_keypair().unwrap().unwrap();
    assert_eq!(cfg.local_base, "http://127.0.0.1:9001");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn daily_request_tracking_and_reconciliation() {
    let store = Store::ephemeral();
    let token_id = sha256_hex(b"shd_apl_test");
    store
        .record_grant(
            TokenGrantRecord {
                grant_id: "grant_1".to_string(),
                short_id: "grant_1".to_string(),
                label: "test-token".to_string(),
                issued_to: vec!["alice@co.com".to_string(), "bob@co.com".to_string()],
                service_name: "api.example.com".to_string(),
                upstream_url: "https://api.example.com".to_string(),
                public_key_fingerprint: "abcd1234".to_string(),
                headers: vec![TokenGrantHeader {
                    name: "Authorization".to_string(),
                    token_id: token_id.clone(),
                    short_id: token_id[..12].to_string(),
                }],
                basic_user: None,
                created_at: now_secs(),
                revoked_at: None,
                requests: 0,
                today_requests: 0,
            },
            vec![(token_id.clone(), "ghp_secret".to_string())],
        )
        .await
        .unwrap();

    store
        .record_relay_hit(std::slice::from_ref(&token_id), 200, false)
        .await
        .unwrap();
    store
        .record_relay_hit(std::slice::from_ref(&token_id), 200, false)
        .await
        .unwrap();
    store
        .record_relay_hit(std::slice::from_ref(&token_id), 401, true)
        .await
        .unwrap();

    let summary_before = store.usage_summary().await;
    assert_eq!(summary_before.today_requests, 2);
    assert_eq!(summary_before.today_errors, 1);

    let reconciled = store.reconcile_daily_stats(true).unwrap();
    assert_eq!(reconciled, 1);

    let summary_after = store.usage_summary().await;
    assert_eq!(summary_after.today_requests, 2);
    assert_eq!(summary_after.today_errors, 1);
    assert_eq!(summary_after.total_requests, 2);
}

#[test]
fn validates_route_aliases() {
    assert_eq!(normalize_alias("GitLab_1").unwrap(), "gitlab_1");
    assert!(normalize_alias("health").is_err());
    assert!(normalize_alias("bad/slash").is_err());
    assert!(normalize_alias("").is_err());
}

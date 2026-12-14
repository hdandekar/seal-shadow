use super::*;

#[test]
fn round_trip_envelope() {
    let (_, priv_key) = generate_keypair();
    let priv_bytes = parse_private(priv_key.as_str()).unwrap();
    let envelope = SealedEnvelope {
        v: 1,
        url: "https://example.com/api".to_string(),
        secret: Zeroizing::new("s3cret".to_string()),
        basic_user: Some("dev@example.com".to_string()),
        exp: None,
        grant_id: None,
        header: None,
        methods: Vec::new(),
        paths: Vec::new(),
    };
    let token = seal(&priv_bytes, &envelope).unwrap();
    assert!(token.starts_with(TOKEN_PREFIX));
    let decoded = unseal(&token, &priv_bytes).unwrap();
    assert_eq!(decoded.url, envelope.url);
    assert_eq!(decoded.secret.as_str(), envelope.secret.as_str());
}

#[test]
fn accepts_only_tokens_signed_by_the_same_relay() {
    let (pub_key, priv_key) = generate_keypair();
    let (_, other_priv) = generate_keypair();
    let priv_bytes = parse_private(priv_key.as_str()).unwrap();
    let other_bytes = parse_private(other_priv.as_str()).unwrap();
    let envelope = SealedEnvelope {
        v: 1,
        url: "https://example.com".to_string(),
        secret: Zeroizing::new("secret".to_string()),
        basic_user: None,
        exp: None,
        grant_id: None,
        header: None,
        methods: Vec::new(),
        paths: Vec::new(),
    };
    // Another relay's token.
    let token = seal(&other_bytes, &envelope).unwrap();
    assert!(matches!(
        unseal(&token, &priv_bytes),
        Err(CryptoError::Decrypt)
    ));

    // Encrypted correctly to this relay's public key, but not signed by it:
    // what anyone holding the public key could make.
    let recipient = PublicKey::from(parse_public(&pub_key).unwrap());
    let mut wire = encrypt_envelope(&recipient, &envelope).unwrap();
    wire.extend_from_slice(&[0u8; TOKEN_MAC_LEN]);
    let forged = format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(wire));
    assert!(matches!(
        unseal(&forged, &priv_bytes),
        Err(CryptoError::Decrypt)
    ));
}

#[test]
fn derives_public_key_and_fingerprints() {
    let (pub_key, priv_key) = generate_keypair();
    let priv_bytes = parse_private(priv_key.as_str()).unwrap();
    assert_eq!(public_from_private(&priv_bytes), pub_key);
    let fp = key_fingerprint(&pub_key).unwrap();
    assert_eq!(fp.len(), 16);
    let th = token_hash("shd_v1_example");
    assert_eq!(th.len(), 64);
    assert_eq!(short_token_id(&th).len(), 12);
}

#[test]
fn generates_distinct_admin_tokens() {
    let first = generate_admin_token();
    let second = generate_admin_token();
    assert_eq!(first.len(), 64);
    assert_eq!(second.len(), 64);
    assert_ne!(first, second);
    assert!(first.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn custom_prefix_seal_unseal_and_store_blob() {
    let tag = normalize_token_tag(Some("APL")).unwrap();
    assert_eq!(tag, "apl");
    let prefix = prefix_from_tag(&tag);
    assert_eq!(prefix, "shd_apl_");
    assert!(normalize_token_tag(Some("ab")).is_err());

    let (_, priv_key) = generate_keypair();
    let priv_bytes = parse_private(priv_key.as_str()).unwrap();
    let envelope = SealedEnvelope {
        v: 1,
        url: "https://api.example.com".to_string(),
        secret: Zeroizing::new("ghp_123".to_string()),
        basic_user: None,
        exp: None,
        grant_id: Some("grant_abc".to_string()),
        header: None,
        methods: Vec::new(),
        paths: Vec::new(),
    };
    let token = seal_with_prefix(&priv_bytes, &envelope, &prefix).unwrap();
    assert!(token.starts_with("shd_apl_"));
    assert!(unseal(&token, &priv_bytes).is_err());
    let decoded = unseal_with_prefix(&token, &priv_bytes, &prefix).unwrap();
    assert_eq!(decoded.grant_id.as_deref(), Some("grant_abc"));

    let salt = random_salt();
    let key = derive_store_key("my-long-secret-key", &salt);
    let blob = encrypt_store_blob(&key, b"hello sqlite").unwrap();
    assert_eq!(
        decrypt_store_blob(&key, &blob).unwrap().as_slice(),
        b"hello sqlite"
    );
    let wrong = derive_store_key("wrong-key", &salt);
    assert!(decrypt_store_blob(&wrong, &blob).is_err());
}

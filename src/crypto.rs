use crate::SealedEnvelope;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{TryRng, rngs::SysRng};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub const AAD: &[u8] = b"shd_v1";
pub const STORE_AAD: &[u8] = b"seal-shadow/store/v1";
pub const TOKEN_PREFIX: &str = "shd_v1_";
pub const PUB_PREFIX: &str = "shd_pub_";
pub const PRIV_PREFIX: &str = "shd_priv_";

pub fn normalize_token_tag(tag: Option<&str>) -> Result<String, String> {
    let clean = tag.unwrap_or("").trim().to_ascii_lowercase();
    if clean.is_empty() {
        return Ok(String::new());
    }
    if clean.len() != 3
        || !clean
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(
            "token prefix tag must be 3 lowercase letters or digits (e.g. apl)".to_string(),
        );
    }
    Ok(clean)
}

pub fn prefix_from_tag(tag: &str) -> String {
    if tag.is_empty() {
        TOKEN_PREFIX.to_string()
    } else {
        format!("shd_{tag}_")
    }
}

#[derive(Debug)]
pub enum CryptoError {
    BadKey,
    BadToken,
    Decrypt,
    /// The relay is locked: its private key is gone.
    Locked,
}

/// Length of the signature at the end of every token.
const TOKEN_MAC_LEN: usize = 32;

/// Signs a token with a key only the relay can derive, so that holding the
/// public key is not enough to create tokens the relay will accept.
fn token_mac(private: &[u8; 32], prefix: &str, wire: &[u8]) -> Hmac<Sha256> {
    let hk = Hkdf::<Sha256>::new(None, private);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(b"seal-shadow/token-auth/v1", key.as_mut())
        .expect("32-byte HKDF output");
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_ref()).expect("HMAC takes any key length");
    mac.update(prefix.as_bytes());
    mac.update(wire);
    mac
}

pub fn generate_keypair() -> (String, Zeroizing<String>) {
    let private_bytes = random_bytes::<32>();
    let public = public_from_private(&private_bytes);
    (
        public,
        Zeroizing::new(format!(
            "{PRIV_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(&private_bytes[..])
        )),
    )
}

pub fn public_from_private(private: &[u8; 32]) -> String {
    let sk = StaticSecret::from(*private);
    let pk = PublicKey::from(&sk);
    format!("{PUB_PREFIX}{}", URL_SAFE_NO_PAD.encode(pk.as_bytes()))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub fn generate_admin_token() -> String {
    let bytes = random_bytes::<32>();
    hex_encode(bytes.as_ref())
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_encode(&digest)
}

pub fn key_fingerprint(pub_value: &str) -> Result<String, CryptoError> {
    parse_public(pub_value)?;
    Ok(sha256_hex(pub_value.as_bytes())[..16].to_string())
}

pub fn token_hash(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

pub fn short_token_id(hash: &str) -> String {
    hash.chars().take(12).collect()
}

pub fn parse_public(value: &str) -> Result<[u8; 32], CryptoError> {
    let encoded = value.strip_prefix(PUB_PREFIX).ok_or(CryptoError::BadKey)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| CryptoError::BadKey)?;
    bytes.try_into().map_err(|_| CryptoError::BadKey)
}

pub fn parse_private(value: &str) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let encoded = value.strip_prefix(PRIV_PREFIX).ok_or(CryptoError::BadKey)?;
    let bytes = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| CryptoError::BadKey)?,
    );
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::BadKey)?;
    Ok(Zeroizing::new(arr))
}

/// Seals and signs a token for the relay holding `private`.
pub fn seal(private: &[u8; 32], envelope: &SealedEnvelope) -> Result<String, CryptoError> {
    seal_with_prefix(private, envelope, TOKEN_PREFIX)
}

pub fn seal_with_prefix(
    private: &[u8; 32],
    envelope: &SealedEnvelope,
    prefix: &str,
) -> Result<String, CryptoError> {
    let mut wire = encrypt_envelope(&PublicKey::from(&StaticSecret::from(*private)), envelope)?;
    let signature = token_mac(private, prefix, &wire).finalize().into_bytes();
    wire.extend_from_slice(&signature);
    Ok(format!("{prefix}{}", URL_SAFE_NO_PAD.encode(wire)))
}

/// The unsigned token bytes: ephemeral public key, nonce, ciphertext.
fn encrypt_envelope(
    recipient_pub: &PublicKey,
    envelope: &SealedEnvelope,
) -> Result<Vec<u8>, CryptoError> {
    let ephemeral_bytes = random_bytes::<32>();
    let ephemeral_sk = StaticSecret::from(*ephemeral_bytes);
    let ephemeral_pub = PublicKey::from(&ephemeral_sk);
    let shared = ephemeral_sk.diffie_hellman(recipient_pub);
    let mut salt = Vec::with_capacity(64);
    salt.extend_from_slice(ephemeral_pub.as_bytes());
    salt.extend_from_slice(recipient_pub.as_bytes());
    let key_bytes = derive_key(shared.as_bytes(), &salt);
    let nonce_bytes = random_bytes::<12>();

    let plaintext =
        Zeroizing::new(serde_json::to_vec(envelope).map_err(|_| CryptoError::BadToken)?);
    let cipher = ChaCha20Poly1305::new_from_slice(key_bytes.as_ref())
        .expect("HKDF generated a valid ChaCha20Poly1305 key");
    let nonce = Nonce::try_from(&nonce_bytes[..]).expect("nonce has the required length");
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: AAD,
            },
        )
        .map_err(|_| CryptoError::BadToken)?;

    let mut wire = Vec::with_capacity(32 + 12 + ciphertext.len() + TOKEN_MAC_LEN);
    wire.extend_from_slice(ephemeral_pub.as_bytes());
    wire.extend_from_slice(&nonce_bytes[..]);
    wire.extend_from_slice(&ciphertext);
    Ok(wire)
}

pub fn unseal(token: &str, private: &[u8; 32]) -> Result<SealedEnvelope, CryptoError> {
    unseal_with_prefix(token, private, TOKEN_PREFIX)
}

pub fn unseal_with_prefix(
    token: &str,
    private: &[u8; 32],
    prefix: &str,
) -> Result<SealedEnvelope, CryptoError> {
    let encoded = token.strip_prefix(prefix).ok_or(CryptoError::BadToken)?;
    let wire = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| CryptoError::BadToken)?;
    if wire.len() < 32 + 12 + 16 + TOKEN_MAC_LEN {
        return Err(CryptoError::BadToken);
    }
    let (wire, signature) = wire.split_at(wire.len() - TOKEN_MAC_LEN);
    token_mac(private, prefix, wire)
        .verify_slice(signature)
        .map_err(|_| CryptoError::Decrypt)?;
    let ephemeral: [u8; 32] = wire[..32].try_into().unwrap();
    let nonce = &wire[32..44];
    let ciphertext = &wire[44..];
    let ephemeral_pub = PublicKey::from(ephemeral);
    let recipient_sk = StaticSecret::from(*private);
    let recipient_pub = PublicKey::from(&recipient_sk);
    let shared = recipient_sk.diffie_hellman(&ephemeral_pub);
    let mut salt = Vec::with_capacity(64);
    salt.extend_from_slice(ephemeral_pub.as_bytes());
    salt.extend_from_slice(recipient_pub.as_bytes());
    let key_bytes = derive_key(shared.as_bytes(), &salt);
    let cipher = ChaCha20Poly1305::new_from_slice(key_bytes.as_ref())
        .expect("HKDF generated a valid ChaCha20Poly1305 key");
    let nonce = Nonce::try_from(nonce).map_err(|_| CryptoError::BadToken)?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: AAD,
                },
            )
            .map_err(|_| CryptoError::Decrypt)?,
    );
    let envelope: SealedEnvelope =
        serde_json::from_slice(&plaintext).map_err(|_| CryptoError::BadToken)?;
    if envelope.v != 1 {
        return Err(CryptoError::BadToken);
    }
    Ok(envelope)
}

fn derive_key(shared: &[u8], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), shared);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(b"seal-shadow/v1", out.as_mut())
        .expect("32-byte HKDF output");
    out
}

pub fn derive_store_key(passphrase: &str, salt: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), passphrase.as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(STORE_AAD, out.as_mut())
        .expect("32-byte HKDF store key");
    out
}

pub fn random_salt() -> [u8; 32] {
    *random_bytes::<32>()
}

pub fn encrypt_store_blob(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let nonce_bytes = random_bytes::<12>();
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::BadKey)?;
    let nonce = Nonce::try_from(&nonce_bytes[..]).expect("nonce length");
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: STORE_AAD,
            },
        )
        .map_err(|_| CryptoError::BadToken)?;
    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes[..]);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn decrypt_store_blob(key: &[u8; 32], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if blob.len() < 12 + 16 {
        return Err(CryptoError::Decrypt);
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::BadKey)?;
    let nonce = Nonce::try_from(&blob[..12]).expect("nonce length");
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &blob[12..],
                aad: STORE_AAD,
            },
        )
        .map_err(|_| CryptoError::Decrypt)?;
    Ok(Zeroizing::new(plaintext))
}

fn random_bytes<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut bytes = Zeroizing::new([0u8; N]);
    SysRng
        .try_fill_bytes(&mut *bytes)
        .expect("operating system random source failed");
    bytes
}

#[cfg(test)]
mod tests {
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
            url: "https://api.github.com".to_string(),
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
}

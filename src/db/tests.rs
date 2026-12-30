use super::*;
use std::net::IpAddr;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn address_ranges_match_only_their_addresses() {
    let local: IpRange = "127.0.0.1/32".parse().unwrap();
    assert!(local.contains(ip("127.0.0.1")));
    assert!(local.contains(ip("::ffff:127.0.0.1")));
    assert!(!local.contains(ip("127.0.0.2")));

    let office: IpRange = "10.0.0.0/8".parse().unwrap();
    assert!(office.contains(ip("10.200.1.2")));
    assert!(!office.contains(ip("11.0.0.1")));
    assert!(!office.contains(ip("::1")));

    let single: IpRange = "fd00::5".parse().unwrap();
    assert!(single.contains(ip("fd00::5")));
    assert!(!single.contains(ip("fd00::6")));

    assert!(
        "0.0.0.0/0"
            .parse::<IpRange>()
            .unwrap()
            .contains(ip("8.8.8.8"))
    );
    for bad in ["10.0.0.0/33", "not-an-address", "10.0.0.0/x", ""] {
        assert!(bad.parse::<IpRange>().is_err(), "{bad}");
    }
}

#[test]
fn private_destinations_need_an_allowed_range() {
    if cfg!(feature = "test-ssrf-bypass") {
        return;
    }
    let config = DbConfig {
        allowed_destinations: vec!["127.0.0.1/32".parse().unwrap()],
        ..Default::default()
    };
    assert!(config.destination_allowed(ip("127.0.0.1")));
    assert!(config.destination_allowed(ip("8.8.8.8")));
    assert!(!config.destination_allowed(ip("10.0.0.1")));
    assert!(!config.destination_allowed(ip("169.254.169.254")));
    assert!(!DbConfig::default().destination_allowed(ip("127.0.0.1")));
}

#[test]
fn tls_settings_follow_sslmode_like_libpq() {
    use tls::TlsMode;
    let mode = |url: &str| {
        TlsSettings::from_url(&reqwest::Url::parse(url).unwrap()).map(|s| (s.mode, s.root_cert))
    };
    assert_eq!(mode("postgres://h/db").unwrap().0, TlsMode::Prefer);
    assert_eq!(
        mode("postgres://h/db?sslmode=require").unwrap().0,
        TlsMode::Require
    );
    let (verify, root) = mode("postgres://h/db?sslmode=verify-full&sslrootcert=/ca.pem").unwrap();
    assert_eq!(verify, TlsMode::VerifyFull);
    assert_eq!(root.unwrap().to_str(), Some("/ca.pem"));
    assert!(
        mode("postgres://h/db?sslrootcert=system")
            .unwrap()
            .1
            .is_none()
    );
    assert_eq!(
        mode("postgres://h/db?sslmode=verify-ca").unwrap().0,
        TlsMode::VerifyFull
    );
    assert!(mode("postgres://h/db?sslmode=bogus").is_err());
    assert_eq!(mode("redis://h").unwrap().0, TlsMode::Disable);
    assert_eq!(mode("rediss://h").unwrap().0, TlsMode::VerifyFull);
    assert!(mode("redis://h?sslmode=require").is_err());
}

#[tokio::test]
async fn redis_commands_are_bounded() {
    let mut ok = tokio::io::BufReader::new(&b"*2\r\n$4\r\nAUTH\r\n$3\r\ntok\r\n"[..]);
    let command = redis::read_command(&mut ok).await.unwrap().unwrap();
    assert_eq!(command, vec![b"AUTH".to_vec(), b"tok".to_vec()]);

    for bad in [
        &b"*99\r\n"[..],
        &b"*1\r\n$99999999\r\n"[..],
        &b"PING\r\n"[..],
        &b"*1\r\n$4\r\nAUTHxx"[..],
    ] {
        let mut reader = tokio::io::BufReader::new(bad);
        assert!(redis::read_command(&mut reader).await.is_err());
    }
}

#[test]
fn postgres_startup_parameters_must_be_well_formed() {
    let params = postgres::parse_params(b"user\0app\0database\0db\0\0").unwrap();
    assert_eq!(
        params,
        vec![
            ("user".to_string(), "app".to_string()),
            ("database".to_string(), "db".to_string())
        ]
    );
    assert!(postgres::parse_params(b"user\0app\0").is_none());
    assert!(postgres::parse_params(b"user\0").is_none());
}

#[test]
fn redis_login_finds_the_user_and_password() {
    let at = |words: &[&str]| {
        let command: Vec<Vec<u8>> = words.iter().map(|w| w.as_bytes().to_vec()).collect();
        redis::login_of(&command)
    };
    assert_eq!(at(&["AUTH", "tok"]), Some((None, 1)));
    assert_eq!(at(&["auth", "alice", "tok"]), Some((Some(1), 2)));
    assert_eq!(
        at(&["HELLO", "3", "AUTH", "alice", "tok", "SETNAME", "app"]),
        Some((Some(3), 4))
    );
    assert_eq!(at(&["HELLO", "3"]), None);
    assert_eq!(at(&["HELLO", "3", "AUTH", "alice"]), None);
    assert_eq!(at(&["AUTH", "a", "b", "c"]), None);
    assert_eq!(at(&["GET", "AUTH", "a", "b"]), None);
}

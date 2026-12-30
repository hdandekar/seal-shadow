//! PostgreSQL: the relay acts as the server towards the application (asking
//! for the password in plain form, which is the token), and as the client
//! towards the real database (logging in with SCRAM-SHA-256, MD5 or a plain
//! password). After login it forwards bytes unchanged.

use super::{
    Accepted, BoxStream, DbConfig, DbProtocol, Ended, Rejection, SessionLog, TlsSettings, before,
    check_token, connect, login_deadline, pipe, resolve_destination, tls::TlsMode,
};
use crate::relay::RelayState;
use postgres_protocol::authentication::{
    md5_hash,
    sasl::{ChannelBinding, SCRAM_SHA_256, ScramSha256},
};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::RwLock,
};
use zeroize::Zeroizing;

const SSL_REQUEST: i32 = 80_877_103;
const GSSENC_REQUEST: i32 = 80_877_104;
const CANCEL_REQUEST: i32 = 80_877_102;
const PROTOCOL_MAJOR_3: i32 = 3;
/// Largest startup packet or pre-login message accepted.
const MAX_LOGIN_MESSAGE: usize = 16 * 1024;
/// Largest message accepted from the database before the session starts.
const MAX_GREETING_MESSAGE: usize = 1024 * 1024;

/// Where to send a query cancellation for a session, keyed by the
/// `BackendKeyData` (process id, secret key) the database gave it.
#[derive(Clone)]
struct CancelTarget {
    addrs: Vec<SocketAddr>,
    host: String,
    tls: TlsSettings,
}

type CancelMap = Arc<Mutex<HashMap<(i32, i32), CancelTarget>>>;

/// Removes a session's cancel key however the session ends.
struct CancelKey {
    map: CancelMap,
    key: (i32, i32),
}

impl Drop for CancelKey {
    fn drop(&mut self) {
        if let Ok(mut map) = self.map.lock() {
            map.remove(&self.key);
        }
    }
}

pub(super) async fn serve(
    listener: TcpListener,
    config: Arc<DbConfig>,
    relay: Arc<RwLock<Option<RelayState>>>,
) {
    let cancels: CancelMap = Arc::default();
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let config = config.clone();
        let relay = relay.clone();
        let cancels = cancels.clone();
        tokio::spawn(async move {
            let state = relay.read().await.clone();
            let _ = handle(stream, state, &config, &cancels).await;
        });
    }
}

async fn handle(
    mut client: TcpStream,
    state: Option<RelayState>,
    config: &DbConfig,
    cancels: &CancelMap,
) -> std::io::Result<()> {
    let started = Instant::now();
    let deadline = login_deadline();
    let params = loop {
        let (code, body) = before(deadline, read_startup_packet(&mut client)).await?;
        match code {
            SSL_REQUEST | GSSENC_REQUEST => client.write_all(b"N").await?,
            CANCEL_REQUEST => {
                forward_cancel(state.as_ref(), cancels, &body).await;
                return Ok(());
            }
            code if code >> 16 == PROTOCOL_MAJOR_3 => {
                let params = parse_params(&body).ok_or_else(invalid)?;
                if code & 0xffff != 0 {
                    // A newer 3.x client: tell it to speak 3.0 and which
                    // protocol options were not understood.
                    let unknown: Vec<&str> = params
                        .iter()
                        .map(|(k, _)| k.as_str())
                        .filter(|k| k.starts_with("_pq_."))
                        .collect();
                    client.write_all(&negotiate_protocol(&unknown)).await?;
                }
                break params;
            }
            _ => {
                client
                    .write_all(&error_response("0A000", "unsupported frontend protocol"))
                    .await?;
                return Ok(());
            }
        }
    };
    let get = |key: &str| {
        params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };
    let Some(user) = get("user").map(str::to_string) else {
        client
            .write_all(&error_response(
                "28000",
                "no PostgreSQL user name specified",
            ))
            .await?;
        return Ok(());
    };
    let database = get("database").unwrap_or(&user).to_string();
    let log = SessionLog {
        protocol: DbProtocol::Postgres,
        user: &user,
        database: Some(&database),
        started,
    };

    let Some(state) = state else {
        return refuse(&mut client, None, None, &log, Rejection::Locked).await;
    };

    client.write_all(&auth_request(3, &[])).await?;
    let (tag, body) = before(deadline, read_message(&mut client, MAX_LOGIN_MESSAGE)).await?;
    if tag != b'p' {
        return Ok(());
    }
    let presented = Zeroizing::new(
        String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body)).into_owned(),
    );

    let accepted = match check_token(&state, &presented, DbProtocol::Postgres).await {
        Ok(accepted) => accepted,
        Err(why) => return refuse(&mut client, Some(&state), None, &log, why).await,
    };
    let sealed_user = accepted.envelope.basic_user.clone().unwrap_or_default();
    let sealed_database = sealed_database(&accepted.url, &sealed_user);
    let mismatch = if user != sealed_user {
        Some(Rejection::UserMismatch)
    } else if database != sealed_database {
        Some(Rejection::DatabaseMismatch)
    } else {
        None
    };
    if let Some(why) = mismatch {
        return refuse(&mut client, Some(&state), Some(&accepted), &log, why).await;
    }

    let mut upstream = match login_upstream(&state, config, &accepted, &params).await {
        Ok(upstream) => upstream,
        Err(why) => return refuse(&mut client, Some(&state), Some(&accepted), &log, why).await,
    };
    client.write_all(&auth_request(0, &[])).await?;

    // Forward the server's greeting (parameters, cancel key) until it is
    // ready for queries; an error here (such as an unknown database) ends it.
    let mut _cancel_key = None;
    loop {
        let (tag, body) = match read_message(&mut upstream.stream, MAX_GREETING_MESSAGE).await {
            Ok(message) => message,
            Err(_) => {
                log.rejected(Some(&state), Some(&accepted), &Rejection::UpstreamConnect);
                return Ok(());
            }
        };
        client.write_all(&message(tag, &body)).await?;
        match tag {
            b'K' if body.len() >= 8 => {
                let pid = i32::from_be_bytes(body[0..4].try_into().unwrap());
                let secret = i32::from_be_bytes(body[4..8].try_into().unwrap());
                cancels.lock().unwrap().insert(
                    (pid, secret),
                    CancelTarget {
                        addrs: upstream.addrs.clone(),
                        host: upstream.host.clone(),
                        tls: upstream.tls.clone(),
                    },
                );
                _cancel_key = Some(CancelKey {
                    map: cancels.clone(),
                    key: (pid, secret),
                });
            }
            b'E' => {
                let why = Rejection::UpstreamAuth(error_message(&body));
                log.rejected(Some(&state), Some(&accepted), &why);
                return Ok(());
            }
            b'Z' => break,
            _ => {}
        }
    }

    log.connected(&state, &accepted);
    let ended = pipe(&state, &accepted, &mut client, &mut *upstream.stream).await;
    if matches!(ended, Ended::Revoked | Ended::Expired | Ended::Locked) {
        let _ = client
            .write_all(&error_response("57P01", "seal-shadow ended this session"))
            .await;
    }
    log.ended(&state, &accepted, &ended);
    Ok(())
}

/// Ends a login with the error a wrong password gets, and records why.
async fn refuse(
    client: &mut TcpStream,
    state: Option<&RelayState>,
    accepted: Option<&Accepted>,
    log: &SessionLog<'_>,
    why: Rejection,
) -> std::io::Result<()> {
    log.rejected(state, accepted, &why);
    let (code, text) = match why {
        Rejection::Locked => ("57P03", "the seal-shadow relay is locked".to_string()),
        _ => (
            "28P01",
            format!("password authentication failed for user \"{}\"", log.user),
        ),
    };
    client.write_all(&error_response(code, &text)).await
}

/// The database a token is for: the URL's path, or (as in PostgreSQL) the
/// user name when the URL has none.
fn sealed_database(url: &reqwest::Url, user: &str) -> String {
    let path = url.path().trim_start_matches('/');
    if path.is_empty() {
        user.to_string()
    } else {
        percent_decode(path)
    }
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct Upstream {
    stream: BoxStream,
    addrs: Vec<SocketAddr>,
    host: String,
    tls: TlsSettings,
}

/// Connects to the sealed database and logs in with the real password.
async fn login_upstream(
    state: &RelayState,
    config: &DbConfig,
    accepted: &Accepted,
    client_params: &[(String, String)],
) -> Result<Upstream, Rejection> {
    let url = &accepted.url;
    let host = url.host_str().unwrap_or_default().to_string();
    let tls = TlsSettings::from_url(url).map_err(Rejection::UpstreamTls)?;
    let addrs = resolve_destination(config, url, DbProtocol::Postgres)
        .await
        .map_err(Rejection::Destination)?;
    let tcp = connect(state, &addrs).await?;
    let mut stream = negotiate_tls(tcp, &host, &tls).await?;

    let user = accepted.envelope.basic_user.clone().unwrap_or_default();
    let database = sealed_database(url, &user);
    let mut params = vec![
        ("user".to_string(), user.clone()),
        ("database".to_string(), database),
    ];
    params.extend(
        client_params
            .iter()
            .filter(|(k, _)| k != "user" && k != "database" && !k.starts_with("_pq_."))
            .cloned(),
    );
    let io = |_| Rejection::UpstreamConnect;
    stream
        .write_all(&startup_message(&params))
        .await
        .map_err(io)?;

    let password = accepted.envelope.secret();
    let mut scram: Option<ScramSha256> = None;
    loop {
        let (tag, body) = read_message(&mut stream, MAX_LOGIN_MESSAGE)
            .await
            .map_err(io)?;
        match tag {
            b'R' if body.len() >= 4 => {
                let code = i32::from_be_bytes(body[0..4].try_into().unwrap());
                let data = &body[4..];
                let reply = match code {
                    0 => {
                        return Ok(Upstream {
                            stream,
                            addrs,
                            host,
                            tls,
                        });
                    }
                    3 => Some(password_message(password.as_bytes())),
                    5 if data.len() >= 4 => {
                        let salt: [u8; 4] = data[0..4].try_into().unwrap();
                        let hashed =
                            Zeroizing::new(md5_hash(user.as_bytes(), password.as_bytes(), salt));
                        Some(password_message(hashed.as_bytes()))
                    }
                    10 => {
                        let offers_scram = data
                            .split(|b| *b == 0)
                            .any(|m| m == SCRAM_SHA_256.as_bytes());
                        if !offers_scram {
                            return Err(Rejection::UpstreamAuth(
                                "the server offers no SASL method the relay supports".into(),
                            ));
                        }
                        let s =
                            ScramSha256::new(password.as_bytes(), ChannelBinding::unsupported());
                        let reply = sasl_initial_response(SCRAM_SHA_256, s.message());
                        scram = Some(s);
                        Some(reply)
                    }
                    11 => {
                        let s = scram
                            .as_mut()
                            .ok_or(Rejection::Protocol("unexpected SASL"))?;
                        s.update(data)
                            .map_err(|e| Rejection::UpstreamAuth(e.to_string()))?;
                        Some(message(b'p', s.message()))
                    }
                    12 => {
                        let s = scram
                            .as_mut()
                            .ok_or(Rejection::Protocol("unexpected SASL"))?;
                        s.finish(data)
                            .map_err(|e| Rejection::UpstreamAuth(e.to_string()))?;
                        None
                    }
                    other => {
                        return Err(Rejection::UpstreamAuth(format!(
                            "unsupported login method {other} (only password, MD5 and SCRAM-SHA-256 are supported)"
                        )));
                    }
                };
                if let Some(reply) = reply {
                    stream.write_all(&reply).await.map_err(io)?;
                }
            }
            b'E' => return Err(Rejection::UpstreamAuth(error_message(&body))),
            b'v' | b'N' => {}
            _ => return Err(Rejection::Protocol("unexpected message during login")),
        }
    }
}

/// Asks the server for TLS if the sslmode wants it, as libpq does.
async fn negotiate_tls(
    mut tcp: TcpStream,
    host: &str,
    tls: &TlsSettings,
) -> Result<BoxStream, Rejection> {
    if tls.mode == TlsMode::Disable {
        return Ok(Box::new(tcp));
    }
    let io = |_| Rejection::UpstreamConnect;
    let mut request = Vec::with_capacity(8);
    request.extend_from_slice(&8i32.to_be_bytes());
    request.extend_from_slice(&SSL_REQUEST.to_be_bytes());
    tcp.write_all(&request).await.map_err(io)?;
    let mut answer = [0u8; 1];
    tcp.read_exact(&mut answer).await.map_err(io)?;
    match answer[0] {
        b'S' => tls.connect(tcp, host).await,
        b'N' if tls.mode == TlsMode::Prefer => Ok(Box::new(tcp)),
        b'N' => Err(Rejection::UpstreamTls(
            "the server does not support TLS, but the token's sslmode requires it".into(),
        )),
        _ => Err(Rejection::Protocol("unexpected answer to the TLS request")),
    }
}

async fn forward_cancel(state: Option<&RelayState>, cancels: &CancelMap, body: &[u8]) {
    let (Some(state), true) = (state, body.len() >= 8) else {
        return;
    };
    let pid = i32::from_be_bytes(body[0..4].try_into().unwrap());
    let secret = i32::from_be_bytes(body[4..8].try_into().unwrap());
    let target = cancels.lock().unwrap().get(&(pid, secret)).cloned();
    let Some(target) = target else {
        return;
    };
    let Ok(tcp) = connect(state, &target.addrs).await else {
        return;
    };
    let Ok(mut stream) = negotiate_tls(tcp, &target.host, &target.tls).await else {
        return;
    };
    let mut packet = Vec::with_capacity(16);
    packet.extend_from_slice(&16i32.to_be_bytes());
    packet.extend_from_slice(&CANCEL_REQUEST.to_be_bytes());
    packet.extend_from_slice(&body[0..8]);
    let _ = stream.write_all(&packet).await;
    let _ = stream.shutdown().await;
}

fn invalid() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid message")
}

/// A startup-phase packet: length, then a 4-byte code, then the rest.
async fn read_startup_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<(i32, Vec<u8>)> {
    let len = reader.read_i32().await?;
    let len = usize::try_from(len).map_err(|_| invalid())?;
    if !(8..=MAX_LOGIN_MESSAGE).contains(&len) {
        return Err(invalid());
    }
    let code = reader.read_i32().await?;
    let mut body = vec![0u8; len - 8];
    reader.read_exact(&mut body).await?;
    Ok((code, body))
}

/// A regular message: 1-byte tag, length (counting itself), body.
async fn read_message<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    max: usize,
) -> std::io::Result<(u8, Vec<u8>)> {
    let tag = reader.read_u8().await?;
    let len = reader.read_i32().await?;
    let len = usize::try_from(len).map_err(|_| invalid())?;
    if len < 4 || len - 4 > max {
        return Err(invalid());
    }
    let mut body = vec![0u8; len - 4];
    reader.read_exact(&mut body).await?;
    Ok((tag, body))
}

/// `key\0value\0…\0` pairs of a startup message, ending with an extra `\0`.
pub(super) fn parse_params(body: &[u8]) -> Option<Vec<(String, String)>> {
    let pairs = body.strip_suffix(&[0])?;
    if pairs.is_empty() {
        return Some(Vec::new());
    }
    let fields: Vec<&[u8]> = pairs.strip_suffix(&[0])?.split(|b| *b == 0).collect();
    if !fields.len().is_multiple_of(2) || fields.iter().step_by(2).any(|key| key.is_empty()) {
        return None;
    }
    fields
        .chunks(2)
        .map(|pair| {
            Some((
                String::from_utf8(pair[0].to_vec()).ok()?,
                String::from_utf8(pair[1].to_vec()).ok()?,
            ))
        })
        .collect()
}

fn message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 5);
    out.push(tag);
    out.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn auth_request(code: i32, data: &[u8]) -> Vec<u8> {
    let mut body = code.to_be_bytes().to_vec();
    body.extend_from_slice(data);
    message(b'R', &body)
}

fn password_message(password: &[u8]) -> Vec<u8> {
    let mut body = Zeroizing::new(password.to_vec());
    body.push(0);
    message(b'p', &body)
}

fn sasl_initial_response(mechanism: &str, data: &[u8]) -> Vec<u8> {
    let mut body = mechanism.as_bytes().to_vec();
    body.push(0);
    body.extend_from_slice(&(data.len() as i32).to_be_bytes());
    body.extend_from_slice(data);
    message(b'p', &body)
}

fn startup_message(params: &[(String, String)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(PROTOCOL_MAJOR_3 << 16).to_be_bytes());
    for (key, value) in params {
        body.extend_from_slice(key.as_bytes());
        body.push(0);
        body.extend_from_slice(value.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut out = ((body.len() + 4) as i32).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

fn negotiate_protocol(unknown: &[&str]) -> Vec<u8> {
    let mut body = 0i32.to_be_bytes().to_vec();
    body.extend_from_slice(&(unknown.len() as i32).to_be_bytes());
    for name in unknown {
        body.extend_from_slice(name.as_bytes());
        body.push(0);
    }
    message(b'v', &body)
}

fn error_response(code: &str, text: &str) -> Vec<u8> {
    let mut body = Vec::new();
    for (field, value) in [(b'S', "FATAL"), (b'V', "FATAL"), (b'C', code), (b'M', text)] {
        body.push(field);
        body.extend_from_slice(value.as_bytes());
        body.push(0);
    }
    body.push(0);
    message(b'E', &body)
}

/// The `M` (message) field of an ErrorResponse.
fn error_message(body: &[u8]) -> String {
    body.split(|b| *b == 0)
        .find_map(|field| field.strip_prefix(b"M"))
        .map(|m| String::from_utf8_lossy(m).into_owned())
        .unwrap_or_else(|| "login failed".to_string())
}

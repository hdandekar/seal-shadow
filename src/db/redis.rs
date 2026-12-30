//! Redis: the password travels in the `AUTH` or `HELLO … AUTH` command. The
//! relay answers commands itself until the application authenticates with a
//! token, sends that command to the real server with the real password, and
//! after a successful login forwards bytes unchanged.

use super::{
    DbConfig, DbProtocol, Ended, Rejection, SessionLog, TlsSettings, before, check_token, connect,
    login_deadline, pipe, resolve_destination, tls::TlsMode,
};
use crate::relay::RelayState;
use std::{sync::Arc, time::Instant};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::RwLock,
};
use zeroize::Zeroizing;

const MAX_ARGS: usize = 32;
const MAX_ARG_LEN: usize = 64 * 1024;
const MAX_LINE: usize = 1024;

const WRONGPASS: &[u8] = b"-WRONGPASS invalid username-password pair or user is disabled.\r\n";
const NOAUTH: &[u8] = b"-NOAUTH Authentication required.\r\n";
const LOCKED: &[u8] = b"-ERR the seal-shadow relay is locked\r\n";

pub(super) async fn serve(
    listener: TcpListener,
    config: Arc<DbConfig>,
    relay: Arc<RwLock<Option<RelayState>>>,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let config = config.clone();
        let relay = relay.clone();
        tokio::spawn(async move {
            let state = relay.read().await.clone();
            let _ = handle(stream, state, &config).await;
        });
    }
}

async fn handle(
    client: TcpStream,
    state: Option<RelayState>,
    config: &DbConfig,
) -> std::io::Result<()> {
    let started = Instant::now();
    let deadline = login_deadline();
    let mut client = BufReader::new(client);
    // Every command before the login gets NOAUTH, as from a real server.
    let (mut command, (user_index, password_index)) = loop {
        let Some(command) = before(deadline, read_command(&mut client)).await? else {
            return Ok(());
        };
        match login_of(&command) {
            Some(at) => break (command, at),
            None => client.get_mut().write_all(NOAUTH).await?,
        }
    };
    // No user, or an empty one (older redis-cli sends `AUTH "" password` for
    // `redis://:password@host`), means the default user.
    let user = match user_index.map(|i| &command[i]) {
        Some(name) if !name.is_empty() => String::from_utf8_lossy(name).into_owned(),
        _ => "default".to_string(),
    };
    let presented = Zeroizing::new(String::from_utf8_lossy(&command[password_index]).into_owned());
    let log = SessionLog {
        protocol: DbProtocol::Redis,
        user: &user,
        database: None,
        started,
    };

    let refusal = async |client: &mut TcpStream, state, accepted, why: Rejection| {
        log.rejected(state, accepted, &why);
        let reply = if matches!(why, Rejection::Locked) {
            LOCKED
        } else {
            WRONGPASS
        };
        client.write_all(reply).await
    };
    let Some(state) = state else {
        return refusal(client.get_mut(), None, None, Rejection::Locked).await;
    };
    let accepted = match check_token(&state, &presented, DbProtocol::Redis).await {
        Ok(accepted) => accepted,
        Err(why) => return refusal(client.get_mut(), Some(&state), None, why).await,
    };
    if user != accepted.envelope.basic_user.as_deref().unwrap_or("default") {
        let why = Rejection::UserMismatch;
        return refusal(client.get_mut(), Some(&state), Some(&accepted), why).await;
    }

    // The same command, with the real password in place of the token (and
    // the user named, since Redis itself refuses an empty user name).
    if let Some(i) = user_index {
        command[i] = user.as_bytes().to_vec();
    }
    command[password_index] = accepted.envelope.secret().as_bytes().to_vec();
    let encoded = Zeroizing::new(encode_command(&command));
    zeroize::Zeroize::zeroize(&mut command[password_index]);

    let mut upstream = match open_upstream(&state, config, &accepted).await {
        Ok(upstream) => upstream,
        Err(why) => return refusal(client.get_mut(), Some(&state), Some(&accepted), why).await,
    };
    // Only the reply's first line is needed: an error is a single line, and
    // anything else (OK, or HELLO's map) is passed on below as it arrives.
    let first_line = async {
        upstream.get_mut().write_all(&encoded).await?;
        read_line(&mut upstream).await
    };
    let line = match first_line.await {
        Ok(line) => line,
        Err(_) => {
            let why = Rejection::UpstreamConnect;
            return refusal(client.get_mut(), Some(&state), Some(&accepted), why).await;
        }
    };
    if let Some(error) = line.strip_prefix(b"-") {
        let why = Rejection::UpstreamAuth(String::from_utf8_lossy(error).into_owned());
        return refusal(client.get_mut(), Some(&state), Some(&accepted), why).await;
    }
    let mut reply = line;
    reply.extend_from_slice(b"\r\n");
    client.get_mut().write_all(&reply).await?;

    // Pass on anything either side already sent that is still buffered.
    let pending_from_client = client.buffer().to_vec();
    let pending_from_upstream = upstream.buffer().to_vec();
    let mut client = client.into_inner();
    let mut upstream = upstream.into_inner();
    upstream.write_all(&pending_from_client).await?;
    client.write_all(&pending_from_upstream).await?;

    log.connected(&state, &accepted);
    let ended = pipe(&state, &accepted, &mut client, &mut *upstream).await;
    if matches!(ended, Ended::Revoked | Ended::Expired | Ended::Locked) {
        let _ = client.shutdown().await;
    }
    log.ended(&state, &accepted, &ended);
    Ok(())
}

async fn open_upstream(
    state: &RelayState,
    config: &DbConfig,
    accepted: &super::Accepted,
) -> Result<BufReader<super::BoxStream>, Rejection> {
    let url = &accepted.url;
    let tls = TlsSettings::from_url(url).map_err(Rejection::UpstreamTls)?;
    let addrs = resolve_destination(config, url, DbProtocol::Redis)
        .await
        .map_err(Rejection::Destination)?;
    let tcp = connect(state, &addrs).await?;
    let stream = if tls.mode == TlsMode::Disable {
        Box::new(tcp)
    } else {
        tls.connect(tcp, url.host_str().unwrap_or_default()).await?
    };
    Ok(BufReader::new(stream))
}

/// Where the user (if any) and the password are in a login command:
/// `AUTH [user] password` or `HELLO protover AUTH user password [...]`.
pub(super) fn login_of(command: &[Vec<u8>]) -> Option<(Option<usize>, usize)> {
    let name = &command[0];
    if name.eq_ignore_ascii_case(b"AUTH") {
        return match command.len() {
            2 => Some((None, 1)),
            3 => Some((Some(1), 2)),
            _ => None,
        };
    }
    if !name.eq_ignore_ascii_case(b"HELLO") {
        return None;
    }
    let at = command
        .iter()
        .position(|arg| arg.eq_ignore_ascii_case(b"AUTH"))?;
    (at + 2 < command.len()).then_some((Some(at + 1), at + 2))
}

async fn read_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut line = Vec::new();
    let read = (&mut *reader)
        .take(MAX_LINE as u64)
        .read_until(b'\n', &mut line)
        .await?;
    if read == 0 {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    if !line.ends_with(b"\r\n") {
        return Err(invalid());
    }
    line.truncate(line.len() - 2);
    Ok(line)
}

fn invalid() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid RESP")
}

fn parse_len(line: &[u8]) -> std::io::Result<i64> {
    std::str::from_utf8(line)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(invalid)
}

/// A client command: an array of bulk strings. `None` when the client closed.
pub(super) async fn read_command<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Option<Vec<Vec<u8>>>> {
    let line = match read_line(reader).await {
        Ok(line) => line,
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    };
    let count = line
        .strip_prefix(b"*")
        .map(parse_len)
        .transpose()?
        .ok_or_else(invalid)?;
    if !(1..=MAX_ARGS as i64).contains(&count) {
        return Err(invalid());
    }
    let mut args = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let line = read_line(reader).await?;
        let len = line
            .strip_prefix(b"$")
            .map(parse_len)
            .transpose()?
            .ok_or_else(invalid)?;
        if !(0..=MAX_ARG_LEN as i64).contains(&len) {
            return Err(invalid());
        }
        let mut arg = vec![0u8; len as usize + 2];
        reader.read_exact(&mut arg).await?;
        if !arg.ends_with(b"\r\n") {
            return Err(invalid());
        }
        arg.truncate(len as usize);
        args.push(arg);
    }
    Ok(Some(args))
}

fn encode_command(args: &[Vec<u8>]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

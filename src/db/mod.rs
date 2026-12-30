//! Relaying database connections. The application logs in to the relay with a
//! token as its password; the relay checks the token, logs in to the real
//! database with the real password, then copies bytes in both directions.
//! A plain byte-forwarding proxy cannot do this: database logins send a hash
//! or challenge response, never a password that could be swapped in transit.

mod postgres;
mod redis;
mod tls;

use crate::SealedEnvelope;
use crate::crypto::{short_token_id, token_hash};
use crate::relay::{Lifecycle, RelayState, Unsealer, find_tokens_with_prefix, is_blocked_ip};
use crate::store::AuditEventInput;
use std::{
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::RwLock,
};

pub(crate) use tls::TlsSettings;

/// How often an open session re-checks that its token is still valid.
const RECHECK_EVERY: Duration = Duration::from_secs(1);
/// How long a client has to log in, so idle unauthenticated connections
/// cannot pile up.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(30);

/// The time by which a new connection must have logged in.
pub(crate) fn login_deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + LOGIN_TIMEOUT
}

/// Runs a read from the client, failing once the login deadline has passed.
pub(crate) async fn before<T>(
    deadline: tokio::time::Instant,
    read: impl std::future::Future<Output = std::io::Result<T>>,
) -> std::io::Result<T> {
    tokio::time::timeout_at(deadline, read)
        .await
        .map_err(|_| std::io::ErrorKind::TimedOut)?
}

/// Where each database relay listens when its flag is given without an
/// address. Each protocol has its own port, so a new one (MySQL, SSH) adds a
/// flag and a default here.
pub const DEFAULT_PG_LISTEN: &str = "127.0.0.1:6432";
pub const DEFAULT_REDIS_LISTEN: &str = "127.0.0.1:6380";

/// Database protocols the relay can log in to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DbProtocol {
    Postgres,
    Redis,
}

impl DbProtocol {
    /// The protocol a sealed URL's scheme stands for, if it is a database one.
    pub(crate) fn from_scheme(scheme: &str) -> Option<Self> {
        match scheme {
            "postgres" | "postgresql" => Some(Self::Postgres),
            "redis" | "rediss" => Some(Self::Redis),
            _ => None,
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Postgres => 5432,
            Self::Redis => 6379,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Redis => "redis",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Postgres => "PostgreSQL",
            Self::Redis => "Redis",
        }
    }

    fn flag(self) -> &'static str {
        match self {
            Self::Postgres => "--pg-listen",
            Self::Redis => "--redis-listen",
        }
    }
}

/// An address range written as CIDR (`10.0.0.0/8`) or a single address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpRange {
    network: IpAddr,
    prefix: u8,
}

impl IpRange {
    fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl FromStr for IpRange {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let bad = || format!("'{text}' is not an address range such as 10.0.0.0/8 or 127.0.0.1");
        let (addr, prefix) = match text.trim().split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (text.trim(), None),
        };
        let network = canonical(addr.parse::<IpAddr>().map_err(|_| bad())?);
        let max = if network.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p.parse::<u8>().ok().filter(|p| *p <= max).ok_or_else(bad)?,
            None => max,
        };
        Ok(Self { network, prefix })
    }
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// Database listeners and the private address ranges database tokens may reach.
#[derive(Clone, Debug, Default)]
pub struct DbConfig {
    pub postgres_listen: Option<SocketAddr>,
    pub redis_listen: Option<SocketAddr>,
    pub allowed_destinations: Vec<IpRange>,
}

impl DbConfig {
    /// Public addresses are always allowed; blocked (private, loopback, …)
    /// ones only inside an `--allow-db-destination` range.
    fn destination_allowed(&self, ip: IpAddr) -> bool {
        if cfg!(feature = "test-ssrf-bypass") {
            return true;
        }
        !is_blocked_ip(ip) || self.allowed_destinations.iter().any(|r| r.contains(ip))
    }
}

/// Resolves a sealed database URL's host and checks every address against the
/// allowed destinations. Used when sealing and again before connecting.
pub(crate) async fn resolve_destination(
    config: &DbConfig,
    url: &reqwest::Url,
    protocol: DbProtocol,
) -> Result<Vec<SocketAddr>, String> {
    let host = url
        .host_str()
        .ok_or("the database URL needs a host")?
        .trim_start_matches('[')
        .trim_end_matches(']');
    let port = url.port().unwrap_or(protocol.default_port());
    let ips: Vec<IpAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| format!("could not resolve {host}"))?
            .map(|a| a.ip())
            .collect(),
    };
    if ips.is_empty() {
        return Err(format!("could not resolve {host}"));
    }
    if let Some(ip) = ips.iter().find(|ip| !config.destination_allowed(**ip)) {
        return Err(format!(
            "{host} resolves to {ip}, a private or local address; to allow it, start seal-shadow with --allow-db-destination {}",
            single_range(*ip)
        ));
    }
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

fn single_range(ip: IpAddr) -> String {
    match canonical(ip) {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => format!("{v6}/128"),
    }
}

/// Starts the enabled database listeners. `relay` is the running relay, or
/// `None` while it is locked; it is looked up for every new connection.
pub(crate) async fn start(
    config: Arc<DbConfig>,
    relay: Arc<RwLock<Option<RelayState>>>,
) -> Result<(), String> {
    if let Some(addr) = config.postgres_listen {
        let listener = bind(DbProtocol::Postgres, addr).await?;
        tokio::spawn(postgres::serve(listener, config.clone(), relay.clone()));
    }
    if let Some(addr) = config.redis_listen {
        let listener = bind(DbProtocol::Redis, addr).await?;
        tokio::spawn(redis::serve(listener, config.clone(), relay.clone()));
    }
    Ok(())
}

/// Binds a database relay's port; if it is taken, says which flag picks
/// another.
async fn bind(protocol: DbProtocol, addr: SocketAddr) -> Result<TcpListener, String> {
    let (title, flag) = (protocol.title(), protocol.flag());
    let other = addr.port().checked_add(1).unwrap_or(addr.port() - 1);
    let listener = TcpListener::bind(addr).await.map_err(|e| match e.kind() {
        std::io::ErrorKind::AddrInUse => format!(
            "{addr} is already in use, so the {title} relay cannot start; \
             choose another address with {flag} ADDR:PORT (for example {flag} {}:{})",
            addr.ip(),
            other
        ),
        _ => format!("{title} relay on {addr}: {e}"),
    })?;
    println!("seal-shadow {title} relay listening on {addr}");
    Ok(listener)
}

/// Why a login through the relay failed. The application only ever sees a
/// generic "wrong password"; the code goes to the audit log.
#[derive(Debug)]
pub(crate) enum Rejection {
    Locked,
    NotAToken,
    Unseal,
    Revoked,
    Expired,
    WrongProtocol,
    UserMismatch,
    DatabaseMismatch,
    Destination(String),
    UpstreamConnect,
    UpstreamTls(String),
    UpstreamAuth(String),
    Protocol(&'static str),
}

impl Rejection {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::NotAToken => "missing-token",
            Self::Unseal => "unseal-failed",
            Self::Revoked => "token-revoked",
            Self::Expired => "token-expired",
            Self::WrongProtocol => "wrong-protocol",
            Self::UserMismatch => "user-mismatch",
            Self::DatabaseMismatch => "database-mismatch",
            Self::Destination(_) => "blocked-destination",
            Self::UpstreamConnect => "upstream-unreachable",
            Self::UpstreamTls(_) => "upstream-tls",
            Self::UpstreamAuth(_) => "upstream-login-failed",
            Self::Protocol(_) => "protocol-error",
        }
    }

    fn detail(&self) -> Option<&str> {
        match self {
            Self::Destination(d) | Self::UpstreamTls(d) | Self::UpstreamAuth(d) => Some(d),
            Self::Protocol(d) => Some(d),
            _ => None,
        }
    }
}

/// A token that passed every check, with what the session needs from it.
pub(crate) struct Accepted {
    pub token_id: String,
    pub envelope: SealedEnvelope,
    pub url: reqwest::Url,
}

/// Checks a presented password the way the HTTP relay checks a token: it must
/// be exactly one token with the active prefix, signed by this relay, not
/// revoked or expired, and sealed for this protocol. (Sealing already refuses
/// header, method and path limits on database tokens.)
pub(crate) async fn check_token(
    state: &RelayState,
    presented: &str,
    protocol: DbProtocol,
) -> Result<Accepted, Rejection> {
    if *state.lifecycle.read().await != Lifecycle::Unlocked {
        return Err(Rejection::Locked);
    }
    let prefix = state.token_prefix.read().await.clone();
    if !presented.starts_with(&prefix) || find_tokens_with_prefix(presented, &prefix) != [presented]
    {
        return Err(Rejection::NotAToken);
    }
    let envelope = state
        .private_key
        .unseal_with_prefix(presented, &prefix)
        .map_err(|_| Rejection::Unseal)?;
    let token_id = token_hash(presented);
    if state.revoked_tokens.read().await.contains(&token_id) {
        return Err(Rejection::Revoked);
    }
    if expired(envelope.exp) {
        return Err(Rejection::Expired);
    }
    let url = reqwest::Url::parse(&envelope.url).map_err(|_| Rejection::WrongProtocol)?;
    if DbProtocol::from_scheme(url.scheme()) != Some(protocol) {
        return Err(Rejection::WrongProtocol);
    }
    Ok(Accepted {
        token_id,
        envelope,
        url,
    })
}

fn expired(exp: Option<u64>) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    exp.is_some_and(|exp| exp <= now)
}

/// Connects to the first reachable of the checked addresses.
pub(crate) async fn connect(
    state: &RelayState,
    addrs: &[SocketAddr],
) -> Result<TcpStream, Rejection> {
    for addr in addrs {
        if let Ok(Ok(stream)) =
            tokio::time::timeout(state.connect_timeout, TcpStream::connect(addr)).await
        {
            let _ = stream.set_nodelay(true);
            return Ok(stream);
        }
    }
    Err(Rejection::UpstreamConnect)
}

pub(crate) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
pub(crate) type BoxStream = Box<dyn Stream>;

/// How an open session ended.
pub(crate) enum Ended {
    Closed { to_upstream: u64, to_client: u64 },
    Failed,
    Revoked,
    Expired,
    Locked,
}

impl Ended {
    fn describe(&self) -> String {
        match self {
            Self::Closed {
                to_upstream,
                to_client,
            } => format!("closed ({to_upstream} bytes sent, {to_client} received)"),
            Self::Failed => "connection error".to_string(),
            Self::Revoked => "closed: token revoked".to_string(),
            Self::Expired => "closed: token expired".to_string(),
            Self::Locked => "closed: relay locked".to_string(),
        }
    }
}

/// Copies bytes both ways until either side closes, the token is revoked or
/// expires, or the relay is force-locked.
pub(crate) async fn pipe<A, B>(
    state: &RelayState,
    accepted: &Accepted,
    client: &mut A,
    upstream: &mut B,
) -> Ended
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut force = state.subscribe_force_cancel();
    if *force.borrow() {
        return Ended::Locked;
    }
    let mut ticker = tokio::time::interval(RECHECK_EVERY);
    let copy = tokio::io::copy_bidirectional(client, upstream);
    tokio::pin!(copy);
    loop {
        tokio::select! {
            result = &mut copy => {
                return match result {
                    Ok((to_upstream, to_client)) => Ended::Closed { to_upstream, to_client },
                    Err(_) => Ended::Failed,
                };
            }
            _ = force.changed() => {
                if *force.borrow() {
                    return Ended::Locked;
                }
            }
            _ = ticker.tick() => {
                if state.revoked_tokens.read().await.contains(&accepted.token_id) {
                    return Ended::Revoked;
                }
                if expired(accepted.envelope.exp) {
                    return Ended::Expired;
                }
            }
        }
    }
}

/// What the audit log records about one connection.
pub(crate) struct SessionLog<'a> {
    pub protocol: DbProtocol,
    pub user: &'a str,
    pub database: Option<&'a str>,
    pub started: Instant,
}

impl SessionLog<'_> {
    fn target(&self) -> String {
        match self.database {
            Some(db) => format!("{} {}@{}", self.protocol.name(), self.user, db),
            None => format!("{} {}", self.protocol.name(), self.user),
        }
    }

    pub(crate) fn rejected(
        &self,
        state: Option<&RelayState>,
        accepted: Option<&Accepted>,
        why: &Rejection,
    ) {
        let summary = match why.detail() {
            Some(detail) => format!("{} rejected ({}): {detail}", self.target(), why.code()),
            None => format!("{} rejected ({})", self.target(), why.code()),
        };
        self.record(
            state,
            accepted,
            "db.rejected",
            summary,
            401,
            Some(why.code()),
        );
    }

    /// Counts the connection in the usage stats once its login succeeded, so
    /// long-lived (pooled) connections show up while they are in use.
    pub(crate) fn connected(&self, state: &RelayState, accepted: &Accepted) {
        let Some(store) = state.store.clone() else {
            return;
        };
        let token_ids = vec![accepted.token_id.clone()];
        tokio::spawn(async move {
            let _ = store.record_relay_hit(&token_ids, 200, false).await;
        });
    }

    /// Writes the session summary to the audit log. Its usage was counted by
    /// `connected`.
    pub(crate) fn ended(&self, state: &RelayState, accepted: &Accepted, ended: &Ended) {
        let summary = format!("{} {}", self.target(), ended.describe());
        self.record(
            Some(state),
            Some(accepted),
            "db.session",
            summary,
            200,
            None,
        );
    }

    fn record(
        &self,
        state: Option<&RelayState>,
        accepted: Option<&Accepted>,
        kind: &str,
        summary: String,
        status: u16,
        error_code: Option<&str>,
    ) {
        let Some(store) = state.and_then(|s| s.store.clone()) else {
            return;
        };
        let token_ids: Vec<String> = accepted.map(|a| a.token_id.clone()).into_iter().collect();
        let input = AuditEventInput {
            kind: kind.to_string(),
            summary,
            route: None,
            upstream_host: accepted.and_then(|a| a.url.host_str().map(str::to_string)),
            status: Some(status),
            error_code: error_code.map(str::to_string),
            latency_ms: Some(self.started.elapsed().as_millis() as u64),
            token_short_id: accepted.map(|a| short_token_id(&a.token_id)),
        };
        // Refusals count as errors in usage; a successful connection was
        // counted at login by `connected`.
        let is_error = error_code.is_some();
        tokio::spawn(async move {
            if is_error && !token_ids.is_empty() {
                let _ = store.record_relay_hit(&token_ids, status, is_error).await;
            }
            let _ = store.record_audit_and_persist(input).await;
        });
    }
}

#[cfg(test)]
mod tests;

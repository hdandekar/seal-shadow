use clap::Parser;
use seal_shadow::{
    crypto::generate_admin_token,
    db::{DEFAULT_PG_LISTEN, DEFAULT_REDIS_LISTEN, DbConfig, IpRange},
    store::{Store, resolve_data_dir, resolve_db_key},
    ui::{UiConfig, serve_proxy_only, serve_with_store},
};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "seal-shadow",
    about = "Local credential-brokering HTTP proxy & admin console"
)]
struct Cli {
    /// Admin UI listen address (loopback only unless --allow-remote-ui is passed)
    #[arg(long, default_value = "127.0.0.1:8082")]
    listen: std::net::SocketAddr,

    /// Proxy listen address for developer apps
    #[arg(long, default_value = "127.0.0.1:8081")]
    relay_listen: std::net::SocketAddr,

    /// Directory where store.db is persisted
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Run completely in memory without writing store.db to disk
    #[arg(long, default_value_t = false)]
    ephemeral: bool,

    /// Allow binding the Admin UI to non-loopback addresses (place behind HTTPS/VPN)
    #[arg(long, default_value_t = false)]
    allow_remote_ui: bool,

    /// Environment variable holding the passphrase to encrypt store.db at rest
    #[arg(long)]
    key_env: Option<String>,

    /// Default 3-character token prefix tag (e.g. apl -> shd_apl_...)
    #[arg(long)]
    tag: Option<String>,

    /// Run only the proxy listener using an already-configured encrypted store.db (no Admin UI)
    #[arg(long, default_value_t = false)]
    proxy_only: bool,

    /// Start the PostgreSQL relay, on 127.0.0.1:6432 or the address given
    /// (off unless set)
    #[arg(long, value_name = "ADDR:PORT", num_args = 0..=1, default_missing_value = DEFAULT_PG_LISTEN)]
    pg_listen: Option<std::net::SocketAddr>,

    /// Start the Redis relay, on 127.0.0.1:6380 or the address given (off
    /// unless set)
    #[arg(long, value_name = "ADDR:PORT", num_args = 0..=1, default_missing_value = DEFAULT_REDIS_LISTEN)]
    redis_listen: Option<std::net::SocketAddr>,

    /// Private or local address range database tokens may connect to, e.g.
    /// 127.0.0.1/32 or 10.0.0.0/8 (repeatable; public addresses need nothing)
    #[arg(long = "allow-db-destination", value_name = "CIDR")]
    allow_db_destination: Vec<IpRange>,
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("seal-shadow: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let cli = Cli::parse();
    if cli.proxy_only && cli.ephemeral {
        return Err(
            "--proxy-only cannot be used with --ephemeral (requires a persisted store.db)"
                .to_string(),
        );
    }

    let db_key = resolve_db_key(cli.key_env.as_deref())?;
    let has_explicit_dir = cli.data_dir.is_some()
        || std::env::var("SEAL_SHADOW_DATA_DIR")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
    let resolved_dir = resolve_data_dir(cli.data_dir, cli.ephemeral);
    if resolved_dir.is_none() && !cli.ephemeral {
        if db_key.is_some() || cli.proxy_only {
            return Err(
                "cannot find a data directory (HOME and LOCALAPPDATA are unset); pass --data-dir"
                    .to_string(),
            );
        }
        eprintln!(
            "seal-shadow: warning: cannot find a data directory (HOME and LOCALAPPDATA are unset); running without disk persistence. Pass --data-dir to keep data."
        );
    }
    let store = match Store::open_with_key(resolved_dir, db_key.as_deref().map(|s| s.as_str())) {
        Ok(store) => store,
        Err(err) if !has_explicit_dir && !cli.ephemeral && db_key.is_none() && !cli.proxy_only => {
            eprintln!("seal-shadow: warning: {err}; running without disk persistence");
            Store::ephemeral()
        }
        Err(err) => return Err(err),
    };

    if let Some(tag_val) = cli.tag {
        store.set_token_tag(Some(&tag_val)).await?;
    }

    let db = DbConfig {
        postgres_listen: cli.pg_listen,
        redis_listen: cli.redis_listen,
        allowed_destinations: cli.allow_db_destination,
    };

    if cli.proxy_only {
        return serve_proxy_only(cli.relay_listen, store, db).await;
    }

    let (admin_token, ephemeral_admin_token) =
        resolve_ui_admin_token(std::env::var("SEAL_SHADOW_ADMIN_TOKEN"))?;
    serve_with_store(
        UiConfig {
            listen: cli.listen,
            relay_listen: cli.relay_listen,
            admin_token,
            allow_remote_ui: cli.allow_remote_ui,
            ephemeral_admin_token,
            db,
        },
        store,
    )
    .await
}

fn resolve_ui_admin_token(
    env_value: Result<String, std::env::VarError>,
) -> Result<(String, bool), String> {
    match env_value {
        Ok(token) if token.is_empty() => {
            Err("SEAL_SHADOW_ADMIN_TOKEN must not be empty".to_string())
        }
        Ok(token) if token.len() < 32 => {
            Err("SEAL_SHADOW_ADMIN_TOKEN must be at least 32 bytes".to_string())
        }
        Ok(token) => Ok((token, false)),
        Err(std::env::VarError::NotPresent) => Ok((generate_admin_token(), true)),
        Err(_) => Err("SEAL_SHADOW_ADMIN_TOKEN must be set".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_ui_admin_token;
    use std::env::VarError;

    #[test]
    fn generates_temp_admin_token_when_env_unset() {
        let (token, is_temp) = resolve_ui_admin_token(Err(VarError::NotPresent)).unwrap();
        assert!(is_temp);
        assert!(token.len() >= 32);
    }

    #[test]
    fn explicit_admin_token_is_validated_and_preferred() {
        let short = resolve_ui_admin_token(Ok("too-short".to_string())).unwrap_err();
        assert_eq!(short, "SEAL_SHADOW_ADMIN_TOKEN must be at least 32 bytes");

        let explicit = "0123456789abcdef0123456789abcdef".to_string();
        let (token, is_temp) = resolve_ui_admin_token(Ok(explicit.clone())).unwrap();
        assert!(!is_temp);
        assert_eq!(token, explicit);
    }
}

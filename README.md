# seal-shadow

`seal-shadow` is a local credential-brokering relay for HTTP APIs. It keeps an
upstream API key out of application configuration and gives the application a
sealed `shd_v1_...` capability instead. While the daemon is unlocked, it
unseals that capability in memory, substitutes the real key into the request,
and relays the request to its encrypted destination.

The project is an early v1. A sealed token is a bearer capability: anyone who
holds it can use it while the relay is unlocked, within the limits sealed into
it (see [Limiting what a token can do](#limiting-what-a-token-can-do)).

## Security model

What the relay does with every request:

- **Accepts only tokens it signed.** Every token is signed with a key derived
  from the relay's private key, and the signature is checked before anything
  is decrypted. The public key is not secret, but holding it is not enough to
  make a token the relay accepts. This also means tokens can only be created
  while the relay they are for is running (with the private key loaded).
- **Unseals only in credential positions.** A token is replaced with its secret
  only where a credential belongs: in the header it was bound to (all tokens
  created in the web UI are bound), or, for tokens without a header, as a whole
  header value (optionally after a scheme such as `Bearer`), a whole Basic
  password, or a whole query parameter value. A token anywhere else, for
  example inside a search query the API might echo back, is rejected with
  `400 token-misplaced`.
- **Keeps the request inside the token's URL.** The path is resolved (`..`,
  also written `%2e%2e`) before it is checked; a request that would leave the
  token's URL is rejected with `400 path-outside-base`.
- **Enforces the token's limits.** Methods and path patterns sealed into a
  token are checked before anything is sent (`403 token-scope`).
- **Blocks internal destinations.** Upstream URLs and their resolved addresses
  are checked against blocked IP ranges when sealing and again right before
  connecting. Connections are pinned to the checked addresses, and redirects
  are not followed.
- **Keeps secrets out of responses.** If the upstream sends a secret back (in
  an error message or a debug endpoint), it is replaced with its token in the
  response headers and body. The relay asks upstreams for uncompressed
  responses so it can do this; an upstream that compresses anyway is passed
  through unchanged.
- **Records what was called.** Each relayed or rejected request is written to
  the audit log (method, path without the query, status, upstream host, short
  token id; never bodies or secrets). Read it with `GET /api/audit` on the
  admin UI.
- **Locks on a signal.** `SIGUSR1` locks gracefully: new requests are rejected
  and active streams can finish. `SIGUSR2` locks immediately. Restart to
  unlock.

What is stored on disk (`store.db`, mode `0600`, skipped with `--ephemeral`):

- Without `--key-env`: templates, routes, token records (ids, labels, never
  the tokens' secrets) and the audit log, unencrypted. The relay's private key
  and upstream secrets are not written.
- With `--key-env`: all of the above encrypted with ChaCha20-Poly1305, plus the
  relay's private key and the secrets of multi-header tokens, so the relay can
  restart and rotate them on its own.

What it does **not** protect against:

- **Misuse of a valid token.** Whoever has the token can call the API with it,
  as far as its limits allow. Use short lifetimes, limits and revocation.
- **Anyone who can read the relay's memory or `store.db` with its
  passphrase.** That is the same as having the secrets.
- **Secrets in compressed responses**, or a secret that an upstream changes
  before sending it back (for example, encoded differently).

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Limiting what a token can do

`POST /api/seal` on the admin UI accepts optional limits, sealed into the token
so they cannot be changed. The relay for `public_key` must be running:

```json
{
  "public_key": "...",
  "url": "https://api.github.com",
  "secret": "github_pat_...",
  "header": "Authorization",
  "methods": ["GET"],
  "paths": ["/repos/my-org/*/issues"],
  "ttl": 3600
}
```

- `header`: the only request header the token may be used in.
- `methods`: allowed HTTP methods; any method when absent.
- `paths`: allowed path patterns, relative to `url`. A pattern allows its own
  path and everything below it; `*` matches one path segment. Any path when
  absent. A request path containing an encoded `/` or `\` (`%2F`, `%5C`) is
  refused for tokens with path limits.
- `ttl`: lifetime in seconds.

Tokens created with the web UI's multi-header form are bound to their header
but do not have method or path limits yet.

## Build

Requires Rust/Cargo 1.88 or newer (edition 2024) and Python 3 for the
end-to-end tests.

```sh
cargo build --release
```

The binary is `target/release/seal-shadow`.

Each [GitHub release](https://github.com/hdandekar/seal-shadow/releases) has a
`.tar.gz` archive per platform with the binary, README and license:

| Platform | Archive |
| --- | --- |
| Linux x86_64 | `seal-shadow-<version>-x86_64-linux.tar.gz` |
| Linux arm64 | `seal-shadow-<version>-aarch64-linux.tar.gz` |
| macOS (Apple silicon) | `seal-shadow-<version>-aarch64-macos.tar.gz` |
| Windows x86_64 | `seal-shadow-<version>-x86_64-windows.tar.gz` |
| Windows arm64 | `seal-shadow-<version>-aarch64-windows.tar.gz` |

## Quickstart

Start the Admin UI and local proxy with a single command:

```sh
./seal-shadow
```

On startup it prints:
- **Admin UI URL** (`http://127.0.0.1:8082`) and **Proxy URL** (`http://127.0.0.1:8081`)
- A temporary **admin token** (unless `SEAL_SHADOW_ADMIN_TOKEN` is set) and a 1-click **`quick open`** link

Then:
1. Open the Admin UI and click **Create new key & start proxy**.
2. Open **Create Token**, pick a service template (or enter any URL/headers), and generate `shd_...` pseudo tokens.
3. In your app, change the API base URL to the **Proxy URL** (`http://127.0.0.1:8081`) and swap the real secret for the pseudo token while keeping your normal header name and auth scheme (`Bearer `, `Token `, `Basic `, etc.).

## CLI Options

Pass any combination of these flags to `./seal-shadow`:

| Flag | Default | Purpose |
| --- | --- | --- |
| `--ephemeral` | `false` | Run completely in memory; do not write `store.db` to disk |
| `--listen <ADDR:PORT>` | `127.0.0.1:8082` | Admin UI listen address |
| `--relay-listen <ADDR:PORT>` | `127.0.0.1:8081` | Proxy listen address used by apps |
| `--allow-remote-ui` | `false` | Allow non-loopback `--listen` (e.g. `0.0.0.0`); place behind HTTPS/VPN |
| `--key-env <ENV_VAR>` | unset | Name of the env var holding your passphrase to encrypt `store.db` at rest |
| `--data-dir <PATH>` | `~/.local/share/seal-shadow` | Directory where `store.db` (`0600`) is stored |
| `--tag <3CHARS>` | `v1` | Default 3-character token prefix (e.g. `--tag apl` → `shd_apl_...`) |
| `--proxy-only` | `false` | Start only the proxy from an existing encrypted `store.db` (disables UI; `GET /_seal-shadow/health` + `SIGUSR1`/`SIGUSR2` lock) |

Supported environment variables:
- `SEAL_SHADOW_ADMIN_TOKEN`: Optional fixed bearer token (`>= 32` bytes) for UI login; if omitted, a random one-time token is generated and printed on startup.
- `SEAL_SHADOW_KEY` / `SEAL_SHADOW_DB_KEY`: Default env vars checked for the `store.db` encryption passphrase when `--key-env` is not specified.
- `SEAL_SHADOW_DATA_DIR`: Alternative to `--data-dir`.

### Encrypting persisted data (`--key-env`)

The `--key-env` passphrase is **not generated by `seal-shadow`**—you choose or generate it yourself (just like a database or vault password) and reuse the same passphrase on future runs:

```sh
# 1. Generate your own passphrase once and save it in your password manager / secrets store
export MY_OWN_KEY="$(openssl rand -hex 32)"

# 2. Run seal-shadow pointing --key-env to that variable name
./seal-shadow --key-env MY_OWN_KEY
```

With `--key-env`, `seal-shadow` encrypts `store.db` (templates, issued pseudo tokens, wrapped proxy keypair, and daily usage stats) with ChaCha20-Poly1305. On subsequent restarts—or when deploying `./seal-shadow --key-env MY_OWN_KEY --proxy-only`—the same passphrase decrypts `store.db` and unlocks the proxy automatically. If the passphrase is lost, `store.db` cannot be decrypted.

## Web UI overview

- **Setup**: Set an optional 3-character token prefix (`shd_<tag>_...`), create/start keys in 1 click (or import a `.key`; tokens are signed with it, so a `.pub` alone cannot create tokens), and copy the Proxy URL.
- **Create Token**: Service templates alongside multi-header token generation (`Service URL`, `Token label`, `Issued to` teammates) with exact header substitution and show/hide secret toggles.
- **Tokens**: Searchable ledger with request counts and a slide-over **Token Inspector** to **Copy / Share** (`.env`, `curl`, quick `Issued to` edits), **Test Upstream**, **Edit / Rotate**, or **Revoke** (`401 token-revoked`).
- **Usage**: Daily per-token request and error summary backed by SQLite daily reconciliation.

## Using with agent-shadow

[agent-shadow](https://github.com/hdandekar/agent-shadow) runs coding agents in
an isolated container. The two tools are independent; used together, the
agent's container only ever holds `shd_...` tokens, while seal-shadow and the
real secrets stay outside it.

seal-shadow can run in one of two places:

- **On the host**, listening on the host's address on the workspace's
  container network. Simplest; works with Apple `container` and Docker.
- **In a container** next to the agent's, on the same network. Needed for
  rootless Podman, whose container networks have no address on the host.

What has been verified with `scripts/check-agent-shadow.sh`:

| Engine | seal-shadow on the host | seal-shadow in a container |
| :--- | :--- | :--- |
| Apple `container` (macOS) | ✅ shared and `--isolated` | not tested |
| Docker, rootful (Ubuntu 24.04) | ✅ shared and `--isolated` | ✅ shared and `--isolated` |
| Podman, rootless (Ubuntu 24.04) | ❌ does not work (no host address) | ✅ shared and `--isolated` |

Not covered: other Linux distributions, rootless Docker, WSL2. Run the check
on your own machine before relying on a setup (see
[Checking your setup](#checking-your-setup)).

### On the host (Apple `container`, Docker)

```
agent container ──http──▶ seal-shadow on the host side of the
  (shd_ token only)       workspace network ──https──▶ real API
```

1. Find the host's address on the workspace network, with a container of the
   workspace running (`agent-shadow start` in the project folder):

   ```sh
   container network inspect shadow-net | grep ipv4Gateway        # macOS
   docker network inspect shadow-net --format '{{range .IPAM.Config}}{{.Gateway}}{{end}}'
   ```

   For an `--isolated` workspace the network is `shadow-<slug>-net`
   (`agent-shadow list` shows it).

2. Start seal-shadow with the relay on that address (example `192.168.64.1`).
   The admin UI stays on `127.0.0.1`:

   ```sh
   ./seal-shadow --relay-listen 192.168.64.1:8081
   ```

3. In the admin UI, start the proxy with the base URL
   `http://192.168.64.1:8081` and create a token for the service, naming the
   header the app sends it in (for example `Authorization`).

4. Pass only the token and the relay address into the session:

   ```sh
   agent-shadow run --env GITHUB_TOKEN=shd_... --env GITHUB_API_URL=http://192.168.64.1:8081 claude
   ```

### In a container (Podman, Docker)

```
agent container ──http──▶ seal-shadow container ──https──▶ real API
  (shd_ token only)       (relay only, same network)
```

Keys and tokens are set up on the host; the container runs only the relay
(`--proxy-only`) from the encrypted store, so the admin UI never runs inside
it. Examples use `podman`; the same commands work with `docker`.

1. On the host, set up an encrypted store, then stop seal-shadow:

   ```sh
   export SEAL_KEY="$(openssl rand -hex 32)"   # keep it in your password manager
   ./seal-shadow --data-dir ~/.local/share/seal-shadow-agent --key-env SEAL_KEY
   ```

   In the admin UI, create a key, start the proxy with the base URL
   `http://127.0.0.1:8081`, and create the tokens. Then stop seal-shadow.

2. Run the relay as a container on the workspace network. The binary and the
   host's CA certificates are mounted read-only (seal-shadow verifies HTTPS
   with the system certificate store):

   ```sh
   podman create --name seal-shadow-relay --network shadow-net \
     -v ~/.local/share/seal-shadow-agent:/data \
     -v "$PWD/target/release/seal-shadow:/usr/local/bin/seal-shadow:ro" \
     -v /etc/ssl/certs:/etc/ssl/certs:ro \
     -e SEAL_KEY docker.io/library/ubuntu:24.04 \
     seal-shadow --proxy-only --data-dir /data --key-env SEAL_KEY \
       --relay-listen 0.0.0.0:8081
   podman start seal-shadow-relay
   ```

   For an `--isolated` workspace, keep `--network shadow-net` (it is the
   relay's way out to the internet) and also attach the isolated network
   before starting:

   ```sh
   podman network connect shadow-<slug>-net seal-shadow-relay
   ```

3. Find the relay's address on the workspace's network:

   ```sh
   podman inspect -f '{{(index .NetworkSettings.Networks "shadow-net").IPAddress}}' seal-shadow-relay
   ```

   (Use `shadow-<slug>-net` for an `--isolated` workspace.) The address can
   change when the container restarts.

4. Pass only the token and that address into the session, as in step 4 above.

### What to know

- The app must use the relay's base URL and send the token in the header it
  was created for; anywhere else the relay rejects it (`token-misplaced`).
- Only clients that let you set the API base URL go through seal-shadow.
  Tools with a fixed hostname (for example `gh` calling `api.github.com`)
  bypass it; with a sealed token in their configuration they fail to
  authenticate rather than leak a secret.
- Requests through the relay leave from seal-shadow, not from the agent's
  container, so they are not subject to agent-shadow's `--isolated`
  allowlist. On `--isolated` workspaces agent-shadow sets `NO_PROXY` to the
  workspace subnet, so clients reach the relay directly rather than through
  its egress proxy.
- Anything in the container that can read the token can use it through the
  relay while seal-shadow is unlocked. Revoke the token in the UI when the
  session is over.

### Checking your setup

```sh
cargo build --release
scripts/check-agent-shadow.sh ~/work/my-app                         # on the host, shared network
scripts/check-agent-shadow.sh ~/work/my-app --isolated              # on the host, isolated network
scripts/check-agent-shadow.sh ~/work/my-app --relay-in-container    # in a container (add --isolated too)
```

The script sets seal-shadow up as described above, creates a token for a dummy
secret against `https://httpbin.org` (override with `ECHO_BASE`), and checks
from inside the agent's container that the secret is not in its environment,
the token is swapped through the relay, a misplaced token is rejected, and the
token sent straight to the API is useless. On `--isolated`, agent-shadow may
ask to allow `httpbin.org`; choose **Deny**.

The **agent-shadow check** workflow (Actions → Run workflow) runs every
combination against real Docker and rootless Podman on GitHub's Ubuntu
machines.

## Development

Run the app directly in development with `cargo run` before building or cutting a release:

```sh
# Ephemeral dev mode (prints a temporary admin token if SEAL_SHADOW_ADMIN_TOKEN is unset)
cargo run -- --ephemeral
```

- Encrypted `store.db` dev run: `MY_OWN_KEY="..." cargo run -- --key-env MY_OWN_KEY --data-dir /tmp/seal-shadow-dev`.
- Custom ports/binding: `cargo run -- --listen 0.0.0.0:9002 --relay-listen 0.0.0.0:9001 --allow-remote-ui --ephemeral`.
- Local loopback mock upstream testing: `cargo run --features test-ssrf-bypass -- --ephemeral`.

Run the Rust unit tests, and the checks CI runs before them:

```sh
cargo fmt --check
cargo clippy --all-targets --features test-ssrf-bypass -- -D warnings
cargo test
```

Behaviour of the relay and admin API is tested end to end in Python, against
the real binary. The tests build the normal binary and a separate binary with
the test-only loopback SSRF bypass for the local mock upstream:

```sh
python3 tests/e2e.py
```

The `test-ssrf-bypass` feature exists only to let the test daemon connect to a
loopback mock API. Do not enable it for production builds.

To publish a release, run the Release workflow from the `main` branch in
GitHub Actions and enter a version tag such as `v0.1.1`. The workflow creates
the tag on `main` (or uses it, if it already points at `main`), runs the Rust
and Python tests, builds the release binaries and creates a GitHub release.
Pull requests run tests but do not publish artifacts.

## License

This project is available under the MIT License. See [LICENSE](LICENSE).

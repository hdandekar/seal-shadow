# Using seal-shadow

How to run seal-shadow for real: starting and unlocking it, creating tokens
for HTTP APIs and databases, managing them, and what every option and error
means. For what seal-shadow protects against, see the
[security model](README.md#security-model) in the README.

- [How it works](#how-it-works)
- [On its own or with a sandbox](#on-its-own-or-with-a-sandbox)
- [Starting seal-shadow](#starting-seal-shadow)
- [HTTP APIs](#http-apis)
- [Databases (PostgreSQL and Redis)](#databases-postgresql-and-redis)
- [Managing tokens](#managing-tokens)
- [Locking](#locking)
- [Reference](#reference)

## How it works

The real secret goes into seal-shadow once. You get back a `shd_...` token
that holds the secret encrypted, readable only by the running seal-shadow
that made it. The app keeps the token where it kept the secret (an `.env`
file, a config file) and talks to seal-shadow instead of the real service.
seal-shadow checks the token, puts the real secret in and passes the traffic
on.

Anyone who copies the token, from a leaked `.env` for example, has nothing
they can use without reaching that seal-shadow while it is unlocked.

## On its own or with a sandbox

seal-shadow needs nothing else. Anything that can be pointed at it and given
a token in place of a key or password can use it: an app reading `.env`,
`curl`, `psql` or `redis-cli` on your machine, scripts, dev containers, CI
jobs, or a teammate's machine that can reach the relay.

On its own, it protects secrets from whatever reads your configuration: a
dependency that sends `.env` somewhere, a log, a copied config file. They only
get tokens.

It does not protect secrets from a process that can read all your files as
your user. Such a process can find `seal-shadow.key`, the `--key-env`
passphrase in your shell or its startup script, and `store.db`, and with them
recover the real secrets. A coding agent or other untrusted code running
directly on your machine has that access.

For those, run the agent or code in a sandbox (a container or VM) that
receives only the tokens, while seal-shadow, its key and its passphrase stay
outside. [agent-shadow](https://github.com/hdandekar/agent-shadow) is one such
sandbox for coding agents; see
[Using with agent-shadow](README.md#using-with-agent-shadow) for the setup.

## Starting seal-shadow

```sh
./seal-shadow
```

It prints the admin UI address (`http://127.0.0.1:8082`), the relay address
apps use (`http://127.0.0.1:8081`) and an admin token for logging in to the
UI, with a link that logs in directly.

In the UI, click **Create new key & start proxy**. This creates the relay's
keypair, starts the relay, and downloads `seal-shadow.key`. Keep that file
safe: tokens are signed and encrypted with this key, so it is what makes
them work.

### Keeping tokens working across restarts

What happens on restart depends on how seal-shadow was started:

| Started with | On restart |
| --- | --- |
| `--ephemeral` | Nothing is kept. Tokens made before stop working. |
| neither option (default) | `store.db` keeps token records, labels and the audit log, but not the key. Load `seal-shadow.key` in the UI (**Upload .key & start proxy**) and the old tokens work again. |
| `--key-env VAR` | `store.db` is encrypted with your passphrase and also holds the key and the secrets. seal-shadow unlocks itself on start. |

For anything beyond trying it out, use `--key-env`. You choose the
passphrase; seal-shadow does not generate it:

```sh
export SEAL_KEY="$(openssl rand -hex 32)"   # save it in your password manager
./seal-shadow --key-env SEAL_KEY
```

On Windows, in PowerShell:

```powershell
$b = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
$env:SEAL_KEY = -join ($b | ForEach-Object { $_.ToString('x2') })   # save it in your password manager
.\seal-shadow.exe --key-env SEAL_KEY
```

To reuse a saved passphrase later, set it with `export SEAL_KEY=...` (or
`$env:SEAL_KEY = "..."` in PowerShell) before starting seal-shadow. The other
examples in this guide use `./seal-shadow`; on Windows run
`.\seal-shadow.exe` with the same options.

`store.db` is then encrypted with ChaCha20-Poly1305. If the passphrase is
lost, `store.db` cannot be decrypted. Without `--key-env`, seal-shadow also
reads the passphrase from `SEAL_SHADOW_KEY` or `SEAL_SHADOW_DB_KEY` when set.

### Running the relay without the admin UI

Once tokens exist in an encrypted `store.db`, the relay can run on its own,
with no admin UI:

```sh
./seal-shadow --key-env SEAL_KEY --proxy-only
```

`GET /_seal-shadow/health` on the relay address reports whether it is
running.

### Where it listens

By default everything listens on `127.0.0.1`, reachable only from the same
machine. When apps run elsewhere (in a container, a VM, another machine),
bind the relay where they can reach it, for example
`--relay-listen 192.168.64.1:8081`. The admin UI should stay on `127.0.0.1`;
binding it elsewhere needs `--allow-remote-ui` and belongs behind HTTPS or a
VPN. For running next to agent-shadow containers, see
[Using with agent-shadow](README.md#using-with-agent-shadow).

## HTTP APIs

### Creating a token

1. In the UI, open **Create Token**.
2. Pick a service template (GitHub, OpenAI, Anthropic, Stripe and others) or
   enter the API's base URL yourself, for example `https://api.github.com`.
3. For each header that carries a secret, enter the header name and the real
   value exactly as the API expects it, for example `Authorization` with
   `Bearer ghp_...`. Each header gets its own token.
4. Optionally add a label and who it is issued to, then generate.

The result is one token per header, and `.env` lines ready to copy.

### Using it in the app

Change two things in the app:

- the API base URL becomes the relay address, for example
  `http://127.0.0.1:8081` instead of `https://api.github.com`;
- the secret becomes the token, sent in the same header.

```sh
# before
curl -H "Authorization: Bearer ghp_real..." https://api.github.com/user
# after
curl -H "Authorization: shd_v1_..." http://127.0.0.1:8081/user
```

The path is kept as is: `/user` on the relay goes to
`https://api.github.com/user`. A token works only in the header it was made
for; anywhere else the relay refuses it with `token-misplaced`.

For APIs that use Basic auth (the UI shows a username field for those), the
app sends `username:shd_...` as the Basic credentials. If you enter the
username when creating the token, the relay refuses it with any other
username.

The **Test Upstream** tab of a token sends a request through the relay so you
can check it before handing the token out.

### Limiting what a token can do

`POST /api/seal` on the admin UI (with the admin token as
`Authorization: Bearer ...`) creates a single token with limits sealed into
it, so they cannot be changed afterwards. The relay for `public_key` must be
running:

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

A token without `header` is accepted only where a credential belongs: as a
whole header value (optionally after a scheme such as `Bearer`), as a whole
Basic password, or as a whole query parameter value.

Tokens created with the UI's multi-header form are bound to their header but
do not have method or path limits.

## Databases (PostgreSQL and Redis)

A database password cannot be swapped inside the connection the way an API
key is swapped in a header, so for databases seal-shadow logs in itself: the
app connects to seal-shadow with the token as its password, seal-shadow
checks the token, logs in to the real database with the real password, and
then passes the connection through unchanged.

```sh
# before: the real passwords are in the file
DATABASE_URL=postgres://app_user:Pr0d-p4ss@db.example.com:5432/app?sslmode=verify-full
REDIS_URL=rediss://:R3dis-p4ss@cache.example.com:6379

# after: only seal-shadow can turn the token into the password
DATABASE_URL=postgresql://app_user:shd_v1_...@127.0.0.1:6432/app?sslmode=disable
REDIS_URL=redis://:shd_v1_...@127.0.0.1:6380
```

### Setting it up

1. Start seal-shadow with a listener for each database type you use. Each
   type has its own port, off unless you ask for it. One port serves every
   database of that type; the token decides which server is reached.

   ```sh
   ./seal-shadow --key-env SEAL_KEY --pg-listen --redis-listen
   ```

   Given alone, the flags use these default ports:

   | Flag | Default address |
   | --- | --- |
   | `--pg-listen` | `127.0.0.1:6432` |
   | `--redis-listen` | `127.0.0.1:6380` |

   To listen elsewhere, for example on a container network, give the address:
   `--pg-listen 192.168.64.1:6432`. If a port is already taken, seal-shadow
   does not start and names the flag to choose another:

   ```text
   127.0.0.1:6432 is already in use, so the PostgreSQL relay cannot start;
   choose another address with --pg-listen ADDR:PORT (for example --pg-listen 127.0.0.1:6433)
   ```

2. If the database has a private or local address, allow it (see the next
   section). Databases with a public address need nothing.
3. In the UI, pick the **PostgreSQL** or **Redis** template. Enter:
   - the database URL **without** user or password, for example
     `postgres://db.example.com:5432/app?sslmode=verify-full` or
     `rediss://cache.example.com:6379`;
   - the database user (required for PostgreSQL; for Redis only when you use
     an ACL user);
   - the real password.
4. The result is a ready `DATABASE_URL` or `REDIS_URL` line. Put it in the
   app's configuration instead of the real one.

### Private and local databases

Database tokens cannot reach private, loopback or link-local addresses unless
you allow them. Allow only what you need with `--allow-db-destination`
(repeatable), which applies to database tokens only:

| Where the database is | What to add |
| --- | --- |
| A managed database with a public address (RDS, Cloud SQL, Supabase, Neon) | nothing |
| Docker on this machine, published on a port (`-p 5432:5432`) | `--allow-db-destination 127.0.0.1/32` |
| seal-shadow itself in a container, and the database another container on the same Docker network | that network's range, e.g. `--allow-db-destination 172.18.0.0/16` (shown by `docker network inspect <network>`) |
| A company network over VPN | the database's address, e.g. `--allow-db-destination 10.1.2.3/32`, or its subnet |

If a range is missing, creating the token fails with a message naming the
address and the exact flag to add, for example:

```text
db.internal resolves to 10.1.2.3, a private or local address; to allow it,
start seal-shadow with --allow-db-destination 10.1.2.3/32
```

The same check runs again on every connection, so a host name that later
resolves to another address is refused too.

### What each token is tied to

- **PostgreSQL:** one user on one database of one server. Connecting as
  another user or to another database fails as a wrong password.
- **Redis:** one server, and the ACL user if you entered one (otherwise the
  default user).
- A database token is refused by the HTTP relay, and an HTTP token by the
  database listeners.

Every refusal looks like a wrong password to the app; the reason is in the
audit log (see [Database refusals](#database-refusals)).

### TLS

- **App to seal-shadow:** always plain text (`sslmode=disable` for
  PostgreSQL, `redis://` for Redis). The token is useless without the relay,
  and the relay listens only where you bind it.
- **seal-shadow to the database:** follows the `sslmode` in the database URL,
  with the same meaning as in libpq: `disable`, `prefer` (the default),
  `require` (encrypted, certificate not checked) and `verify-full`
  (certificate checked against the system's trusted roots, including the host
  name). `verify-ca` is checked like `verify-full`.
  Managed databases that use their own certificate authority (Amazon RDS,
  Cloud SQL) need `sslrootcert=/path/to/their-ca.pem` in the URL. For Redis,
  `rediss://` means TLS with `verify-full`, and also accepts `sslrootcert`.
- Client certificates are not supported; only password logins are relayed.

### Connecting from apps

seal-shadow speaks the PostgreSQL and Redis protocols themselves, so any
driver can connect. Only the way each app writes its settings differs; it
always comes down to seal-shadow's host and port, the user, and the token as
the password. Tokens contain only letters, digits, `-` and `_`, so they need
no escaping.

| Client | Settings |
| --- | --- |
| `psql` and libpq-based clients (psycopg), Go (pgx), Node.js (`pg`), Python (asyncpg) | `postgresql://app_user:shd_v1_...@127.0.0.1:6432/app?sslmode=disable` |
| Java (PostgreSQL JDBC driver) | URL `jdbc:postgresql://127.0.0.1:6432/app?sslmode=disable`, with user `app_user` and password `shd_v1_...` set separately (for example `spring.datasource.username` and `spring.datasource.password`) |
| .NET (Npgsql) | `Host=127.0.0.1;Port=6432;Database=app;Username=app_user;Password=shd_v1_...;SSL Mode=Disable` |
| `redis-cli`, go-redis, ioredis, redis-py | `redis://:shd_v1_...@127.0.0.1:6380`, or `redis://user:shd_v1_...@...` for an ACL user |
| .NET (StackExchange.Redis) | `127.0.0.1:6380,password=shd_v1_...` (add `user=...` for an ACL user) |

Tested through seal-shadow against real PostgreSQL and Redis servers: `psql`
and `redis-cli`, and in `tests/db_drivers.py` (run in CI) the PostgreSQL JDBC
driver, pgx, node-postgres, Npgsql and asyncpg (which does not use libpq),
with go-redis, ioredis, StackExchange.Redis and redis-py. The checks cover
logging in, statement timeouts that cancel a running query, wrong tokens, and
Redis commands; `tests/db_drivers/` lists the versions.

A driver set to refuse plain password requests (`require_auth=scram-sha-256`,
`channel_binding=require`) or to require TLS cannot connect through
seal-shadow: it asks the app for the password in plain form, because it needs
the token itself, not a hash of it. Both settings are off by default.

### What works

- PostgreSQL logins with SCRAM-SHA-256, MD5 and plain passwords; query
  cancellation (`Ctrl+C` in `psql`) is passed through.
- Redis `AUTH` and `HELLO … AUTH`, with or without an ACL user, RESP2 and
  RESP3.
- Revoking a token closes its open connections within about a second.
- Connections that have not logged in after 30 seconds are closed.

Known limits:

- A Redis client that sends `AUTH` again on an open connection is refused,
  because that second `AUTH` is passed through to the server unchanged. New
  connections are not affected.
- After login, the connection can do anything the database user may. Give
  each token a database user with only the rights it needs.

## Managing tokens

The **Tokens** page lists every token with its usage. Open one for:

- **Copy / Share**: `.env` lines, a `curl` example or the database URL, and
  who it is issued to.
- **Test Upstream** (HTTP tokens only).
- **Edit / Rotate**: change the real secret or details and get new tokens.
- **Revoke**: the token stops working at once (`token-revoked`); open
  database connections using it are closed.

**Usage** shows requests and errors per token per day. A database connection
counts as one request, counted when its login succeeds; each refusal counts
as an error.

**Audit log**: every relayed or refused request and every database session is
recorded (method, path without the query, status, upstream host, short token
id; never bodies or secrets). Read it with `GET /api/audit` on the admin UI.

## Locking

Locking stops all use of tokens until seal-shadow is restarted:

- `kill -USR1 <pid>`: locks gracefully. New requests are refused and
  requests already in progress can finish.
- `kill -USR2 <pid>`: locks immediately, also closing database connections.

While locked, HTTP requests get `503 locked` and database logins are refused.

Windows has no such signals. There, use **Stop proxy** on the admin UI's
Setup page (a graceful lock), or stop the process; with `--proxy-only` (no
UI), stopping the process is the only way.

## Reference

### Command-line options

| Flag | Default | Purpose |
| --- | --- | --- |
| `--ephemeral` | `false` | Keep everything in memory; do not write `store.db` |
| `--listen <ADDR:PORT>` | `127.0.0.1:8082` | Admin UI address |
| `--relay-listen <ADDR:PORT>` | `127.0.0.1:8081` | HTTP relay address used by apps |
| `--allow-remote-ui` | `false` | Allow a non-loopback `--listen` (e.g. `0.0.0.0`); put it behind HTTPS or a VPN |
| `--key-env <ENV_VAR>` | unset | Name of the environment variable holding the passphrase that encrypts `store.db` |
| `--data-dir <PATH>` | `~/.local/share/seal-shadow`; on Windows `%LOCALAPPDATA%\seal-shadow` | Directory for `store.db` (mode `0600` on Linux and macOS) |
| `--tag <3CHARS>` | `v1` | Token prefix, e.g. `--tag apl` gives `shd_apl_...` |
| `--proxy-only` | `false` | Run only the relay from an encrypted `store.db`, without the admin UI |
| `--pg-listen [ADDR:PORT]` | off | Start the PostgreSQL relay; alone it listens on `127.0.0.1:6432` |
| `--redis-listen [ADDR:PORT]` | off | Start the Redis relay; alone it listens on `127.0.0.1:6380` |
| `--allow-db-destination <CIDR>` | none | Private or local address range database tokens may reach, e.g. `127.0.0.1/32` (repeatable) |

### Environment variables

- `SEAL_SHADOW_ADMIN_TOKEN`: a fixed admin token (at least 32 bytes) for
  logging in to the UI. When unset, a random one is printed on each start.
- `SEAL_SHADOW_KEY` / `SEAL_SHADOW_DB_KEY`: read for the `store.db`
  passphrase when `--key-env` is not given.
- `SEAL_SHADOW_DATA_DIR`: instead of `--data-dir`.

### HTTP relay errors

The relay refuses a request with one of these codes, in the
`X-Seal-Shadow-Error` response header and the audit log:

| Status | Code | Meaning |
| --- | --- | --- |
| 401 | `missing-token` | No `shd_...` token in the request |
| 401 | `unseal-failed` | Not a token from this relay, or damaged |
| 401 | `token-revoked` | The token was revoked |
| 401 | `token-expired` | The token's lifetime is over |
| 401 | `basic-user-mismatch` | Basic auth with another username than the token's |
| 401 | `conflicting-destinations` / `conflicting-grants` | Several tokens in one request that belong to different services |
| 400 | `token-misplaced` | The token is somewhere it may not be used (another header, inside a value) |
| 400 | `path-outside-base` | The path would leave the token's URL (`..`) |
| 400 | `wrong-protocol` | A database token sent to the HTTP relay |
| 400 | `absolute-form-rejected` | The request was sent as to a forward proxy; use the relay as the base URL instead |
| 403 | `token-scope` | Method or path outside the token's limits |
| 403 | `blocked-destination` | The service resolves to a private or internal address |
| 403 | `route-upstream-mismatch` | The token is for another service than this route |
| 404 | `route-mismatch` | The path is not served by this relay |
| 405 | `method-not-allowed` | `CONNECT`, which the relay never forwards |
| 503 | `locked` | The relay is locked or has no key loaded |

### Database refusals

The app sees a wrong-password error (PostgreSQL `28P01`, Redis `WRONGPASS`
or `NOAUTH`), except when seal-shadow is locked, which it says plainly. The
audit log has the reason:

| Code | Meaning |
| --- | --- |
| `missing-token` | The password is not a `shd_...` token |
| `unseal-failed` | Not a token from this relay, or damaged |
| `token-revoked` / `token-expired` | The token was revoked or has expired |
| `wrong-protocol` | An HTTP token, or a token for the other database type |
| `user-mismatch` | Connected as another user than the token's |
| `database-mismatch` | Connected to another database than the token's |
| `blocked-destination` | The database resolves to an address outside `--allow-db-destination` |
| `upstream-unreachable` | The database could not be reached |
| `upstream-tls` | TLS to the database failed, for example an untrusted certificate |
| `upstream-login-failed` | The database refused the real password |
| `protocol-error` | The app sent something seal-shadow could not read |
| `locked` | seal-shadow is locked (before a key is loaded, nothing is recorded) |

#!/usr/bin/env python3
"""End-to-end tests for the PostgreSQL and Redis relays, against real servers
and the real psql and redis-cli clients.

Needs PostgreSQL (initdb, pg_ctl, psql), Redis (redis-server, redis-cli) and
openssl. They are looked up in the directories named by PG_BIN and REDIS_BIN,
then on PATH. The tests are skipped when any is missing, unless
SEAL_SHADOW_REQUIRE_DB_TESTS is set (as in CI).
"""
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True  # importing e2e.py would leave tests/__pycache__
sys.path.insert(0, str(Path(__file__).resolve().parent))
from e2e import ROOT, debug_binary, free_port, http_request, terminate_process, wait_for_http  # noqa: E402

ADMIN_TOKEN = "db-e2e-admin-token-0123456789abcdef"


def tool(name, env_dir):
    directory = os.environ.get(env_dir)
    if directory and (Path(directory) / name).exists():
        return str(Path(directory) / name)
    return shutil.which(name)


TOOLS = {
    "initdb": tool("initdb", "PG_BIN"),
    "pg_ctl": tool("pg_ctl", "PG_BIN"),
    "psql": tool("psql", "PG_BIN"),
    "redis-server": tool("redis-server", "REDIS_BIN"),
    "redis-cli": tool("redis-cli", "REDIS_BIN"),
    "openssl": shutil.which("openssl"),
}
MISSING = [name for name, path in TOOLS.items() if not path]
if MISSING and os.environ.get("SEAL_SHADOW_REQUIRE_DB_TESTS"):
    raise SystemExit(f"database tests required but tools are missing: {', '.join(MISSING)}")


def wait_for_port(port, proc=None, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise AssertionError(f"process exited early: {proc.stderr.read() if proc.stderr else ''}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"nothing listening on port {port}")


@unittest.skipIf(MISSING, f"missing tools: {', '.join(MISSING)}")
class DatabaseServers(unittest.TestCase):
    """Starts PostgreSQL, Redis and seal-shadow once for a test class. Also
    used by tests/db_drivers.py."""

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="seal-shadow-db-e2e-")
        cls.dir = Path(cls.temp.name)
        subprocess.run(["cargo", "build", "--quiet", "--bin", "seal-shadow"], cwd=ROOT, check=True)
        cls.binary = cls.dir / "seal-shadow"
        shutil.copy2(debug_binary(), cls.binary)
        cls.processes = []
        try:
            cls.start_postgres()
            cls.start_redis()
            cls.start_seal_shadow()
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for proc in getattr(cls, "processes", []):
            terminate_process(proc)
        if getattr(cls, "pg_data", None) and cls.pg_data.exists():
            subprocess.run(
                [TOOLS["pg_ctl"], "-D", str(cls.pg_data), "-m", "immediate", "stop"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        cls.temp.cleanup()

    # -- servers -------------------------------------------------------------

    @classmethod
    def start_postgres(cls):
        cls.pg_port = free_port()
        cls.pg_data = cls.dir / "pgdata"
        # A test CA and a server certificate it signs, for sslmode=verify-full.
        cls.pg_ca = cls.dir / "ca.crt"
        cert, key, ext = cls.dir / "server.crt", cls.dir / "server.key", cls.dir / "server.ext"
        ext.write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n")
        for args in (
            ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=seal-shadow-test-ca",
             "-keyout", str(cls.dir / "ca.key"), "-out", str(cls.pg_ca)],
            ["req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1",
             "-keyout", str(key), "-out", str(cls.dir / "server.csr")],
            ["x509", "-req", "-in", str(cls.dir / "server.csr"), "-days", "2", "-CA", str(cls.pg_ca),
             "-CAkey", str(cls.dir / "ca.key"), "-CAcreateserial", "-extfile", str(ext), "-out", str(cert)],
        ):
            subprocess.run([TOOLS["openssl"], *args], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        key.chmod(0o600)
        subprocess.run(
            [TOOLS["initdb"], "-D", str(cls.pg_data), "-U", "postgres", "-E", "UTF8",
             "--auth-local=trust", "--auth-host=scram-sha-256"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        with open(cls.pg_data / "postgresql.conf", "a") as conf:
            conf.write(
                f"\nlisten_addresses = '127.0.0.1'\nport = {cls.pg_port}\n"
                f"unix_socket_directories = '{cls.dir}'\n"
                f"ssl = on\nssl_cert_file = '{cert}'\nssl_key_file = '{key}'\n"
            )
        (cls.pg_data / "pg_hba.conf").write_text(
            "local all all trust\n"
            "host all app_md5 127.0.0.1/32 md5\n"
            "host all app_plain 127.0.0.1/32 password\n"
            "host all all 127.0.0.1/32 scram-sha-256\n"
        )
        subprocess.run(
            [TOOLS["pg_ctl"], "-D", str(cls.pg_data), "-l", str(cls.dir / "pg.log"), "-w", "start"],
            check=True, stdout=subprocess.DEVNULL,
        )
        cls.admin_sql(
            "CREATE ROLE app_scram LOGIN PASSWORD 'scram-secret'",
            "CREATE DATABASE app OWNER app_scram",
            "CREATE DATABASE other",
            "CREATE ROLE app_plain LOGIN PASSWORD 'plain-secret'",
            "SET password_encryption = 'md5'; CREATE ROLE app_md5 LOGIN PASSWORD 'md5-secret'",
        )

    @classmethod
    def admin_sql(cls, *statements):
        commands = [arg for sql in statements for arg in ("-c", sql)]
        subprocess.run(
            [TOOLS["psql"], "-h", str(cls.dir), "-p", str(cls.pg_port), "-U", "postgres",
             "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-q", *commands],
            check=True, stdout=subprocess.DEVNULL,
        )

    @classmethod
    def start_redis(cls):
        cls.redis_port, cls.redis_tls_port = free_port(), free_port()
        # The TLS port reuses the PostgreSQL test certificate and its CA.
        proc = subprocess.Popen(
            [TOOLS["redis-server"], "--port", str(cls.redis_port), "--bind", "127.0.0.1",
             "--tls-port", str(cls.redis_tls_port), "--tls-cert-file", str(cls.dir / "server.crt"),
             "--tls-key-file", str(cls.dir / "server.key"), "--tls-ca-cert-file", str(cls.pg_ca),
             "--tls-auth-clients", "no",
             "--save", "", "--appendonly", "no", "--requirepass", "default-secret",
             "--user", "alice", "on", ">alice-secret", "~*", "&*", "+@all"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
        cls.processes.append(proc)
        wait_for_port(cls.redis_port, proc)

    @classmethod
    def start_seal_shadow(cls):
        ui_port, relay_port = free_port(), free_port()
        cls.pg_relay, cls.redis_relay = free_port(), free_port()
        cls.ui_base = f"http://127.0.0.1:{ui_port}"
        cls.relay_base = f"http://127.0.0.1:{relay_port}"
        env = dict(os.environ, SEAL_SHADOW_ADMIN_TOKEN=ADMIN_TOKEN)
        proc = subprocess.Popen(
            [str(cls.binary), "--ephemeral",
             "--listen", f"127.0.0.1:{ui_port}", "--relay-listen", f"127.0.0.1:{relay_port}",
             "--pg-listen", f"127.0.0.1:{cls.pg_relay}",
             "--redis-listen", f"127.0.0.1:{cls.redis_relay}",
             "--allow-db-destination", "127.0.0.1/32"],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
        cls.processes.append(proc)
        wait_for_http(cls.ui_base + "/", proc)
        _, keys = cls.api("POST", "keygen", {})
        cls.public_key = keys["public_key"]
        status, _ = cls.api(
            "POST", "relay/start",
            {"local_base": cls.relay_base, "private_key": keys["private_key"]},
        )
        assert status == 200, status

    # -- helpers -------------------------------------------------------------

    @classmethod
    def api(cls, method, path, body=None):
        status, _, data = http_request(
            f"{cls.ui_base}/api/{path}",
            method=method,
            headers={"Authorization": f"Bearer {ADMIN_TOKEN}", "Content-Type": "application/json"},
            data=json.dumps(body).encode() if body is not None else None,
            timeout=10,
        )
        return status, json.loads(data) if data else None

    @classmethod
    def grant(cls, url, password, user=None):
        """Creates a token the way the web page does; returns (token, grant id)."""
        status, body = cls.api(
            "POST", "grants",
            {"public_key": cls.public_key, "url": url, "basic_user": user,
             "headers": [{"name": "password", "secret": password}]},
        )
        assert status == 200, body
        return body["tokens"][0]["token"], body["grant"]["grant_id"]

    @classmethod
    def pg_url(cls, database="app", sslmode="disable", extra=""):
        return f"postgres://127.0.0.1:{cls.pg_port}/{database}?sslmode={sslmode}{extra}"

    def psql(self, user, token, database, sql, timeout=15):
        url = f"postgresql://{user}:{token}@127.0.0.1:{self.pg_relay}/{database}?sslmode=disable"
        return subprocess.run(
            [TOOLS["psql"], url, "-tAc", sql],
            capture_output=True, text=True, timeout=timeout,
            env=dict(os.environ, PGCONNECT_TIMEOUT="5"),
        )

    def redis_cli(self, *args, timeout=10):
        return subprocess.run(
            [TOOLS["redis-cli"], "-h", "127.0.0.1", "-p", str(self.redis_relay),
             "--no-auth-warning", *args],
            capture_output=True, text=True, timeout=timeout,
        )

    def last_audit(self, kind):
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            _, body = self.api("GET", "audit")
            events = [e for e in body["events"] if e["kind"] == kind]
            if events:
                return events[0]
            time.sleep(0.1)
        self.fail(f"no {kind} audit event")

    def connections_counted(self, grant_id):
        _, body = self.api("GET", "overview")
        grant = next(g for g in body["store"]["grants"] if g["grant_id"] == grant_id)
        return grant["requests"]

    def assert_rejected(self, result, code):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("password authentication failed", result.stderr)
        self.assertEqual(self.last_audit("db.rejected")["error_code"], code)

    @classmethod
    def redis_url(cls):
        return f"redis://127.0.0.1:{cls.redis_port}"


class DatabaseRelayE2E(DatabaseServers):
    # -- PostgreSQL ----------------------------------------------------------

    def test_pg_logs_in_with_scram_md5_and_plain_passwords(self):
        for user, password in [("app_scram", "scram-secret"), ("app_md5", "md5-secret"),
                               ("app_plain", "plain-secret")]:
            with self.subTest(user=user):
                token, _ = self.grant(self.pg_url(), password, user)
                result = self.psql(user, token, "app", "select current_user || '@' || current_database()")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), f"{user}@app")

    def test_pg_tls_to_the_database_follows_sslmode(self):
        root = f"&sslrootcert={self.pg_ca}"
        token, _ = self.grant(self.pg_url(sslmode="verify-full", extra=root), "scram-secret", "app_scram")
        result = self.psql("app_scram", token, "app",
                           "select ssl from pg_stat_ssl where pid = pg_backend_pid()")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "t")

        # The test certificate is not trusted by the system.
        token, _ = self.grant(self.pg_url(sslmode="verify-full"), "scram-secret", "app_scram")
        self.assert_rejected(self.psql("app_scram", token, "app", "select 1"), "upstream-tls")

    def test_pg_token_is_tied_to_its_user_and_database(self):
        token, _ = self.grant(self.pg_url(), "scram-secret", "app_scram")
        self.assert_rejected(self.psql("app_md5", token, "app", "select 1"), "user-mismatch")
        self.assert_rejected(self.psql("app_scram", token, "other", "select 1"), "database-mismatch")

    def test_pg_wrong_real_password_is_reported_in_the_audit_log(self):
        token, _ = self.grant(self.pg_url(), "not-the-password", "app_scram")
        self.assert_rejected(self.psql("app_scram", token, "app", "select 1"), "upstream-login-failed")

    def test_pg_refuses_non_tokens_and_http_tokens(self):
        self.assert_rejected(self.psql("app_scram", "scram-secret", "app", "select 1"), "missing-token")
        http_token, _ = self.grant("https://1.1.1.1/api", "secret")
        self.assert_rejected(self.psql("app_scram", http_token, "app", "select 1"), "wrong-protocol")

    def test_http_relay_refuses_database_tokens(self):
        token, _ = self.grant(self.pg_url(), "scram-secret", "app_scram")
        status, headers, _ = http_request(
            self.relay_base + "/anything", headers={"Authorization": f"Bearer {token}"}
        )
        self.assertEqual(status, 400)
        self.assertEqual(headers.get("X-Seal-Shadow-Error"), "wrong-protocol")

    def test_pg_revoking_a_token_closes_its_open_session(self):
        token, grant_id = self.grant(self.pg_url(), "scram-secret", "app_scram")
        url = f"postgresql://app_scram:{token}@127.0.0.1:{self.pg_relay}/app?sslmode=disable"
        started = time.monotonic()
        proc = subprocess.Popen([TOOLS["psql"], url, "-tAc", "select pg_sleep(20)"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(1.5)
            # Usage counts the connection while it is still open.
            self.assertEqual(self.connections_counted(grant_id), 1)
            status, _ = self.api("POST", f"grants/{grant_id}/revoke", {"reason": "test"})
            self.assertEqual(status, 200)
            proc.wait(timeout=10)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(self.connections_counted(grant_id), 1)
            self.assertLess(time.monotonic() - started, 10)
            self.assertIn("token revoked", self.last_audit("db.session")["summary"])
            self.assert_rejected(self.psql("app_scram", token, "app", "select 1"), "token-revoked")
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.communicate()

    def test_pg_cancel_reaches_the_database(self):
        token, _ = self.grant(self.pg_url(), "scram-secret", "app_scram")
        url = f"postgresql://app_scram:{token}@127.0.0.1:{self.pg_relay}/app?sslmode=disable"
        started = time.monotonic()
        proc = subprocess.Popen([TOOLS["psql"], url, "-tAc", "select pg_sleep(20)"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(1.5)
        proc.send_signal(signal.SIGINT)  # psql sends a CancelRequest
        _, stderr = proc.communicate(timeout=10)
        self.assertLess(time.monotonic() - started, 10)
        self.assertIn("canceling statement due to user request", stderr)

    def test_sealing_refuses_private_addresses_outside_the_allowed_ranges(self):
        status, body = self.api(
            "POST", "grants",
            {"public_key": self.public_key, "url": "postgres://10.255.255.1:5432/app",
             "basic_user": "app", "headers": [{"name": "password", "secret": "x"}]},
        )
        self.assertEqual(status, 400)
        self.assertIn("--allow-db-destination 10.255.255.1/32", body["error"])

    # -- Redis ---------------------------------------------------------------

    def test_redis_default_user(self):
        token, _ = self.grant(self.redis_url(), "default-secret")
        # The REDIS_URL form the web page gives out.
        url = f"redis://:{token}@127.0.0.1:{self.redis_relay}"
        result = self.redis_cli("-u", url, "SET", "greeting", "hello")
        self.assertEqual(result.stdout.strip(), "OK", result.stderr)
        result = self.redis_cli("-u", url, "GET", "greeting")
        self.assertEqual(result.stdout.strip(), "hello")
        # Older redis-cli versions send that URL as AUTH with an empty user.
        with socket.create_connection(("127.0.0.1", self.redis_relay), timeout=5) as conn:
            conn.sendall(b"*3\r\n$4\r\nAUTH\r\n$0\r\n\r\n$%d\r\n%s\r\n" % (len(token), token.encode()))
            reply = b""
            while not reply.endswith(b"\r\n") and (chunk := conn.recv(100)):
                reply += chunk
            self.assertEqual(reply, b"+OK\r\n")

    def test_redis_acl_user_with_hello_3(self):
        token, _ = self.grant(self.redis_url(), "alice-secret", "alice")
        result = self.redis_cli("-3", "--user", "alice", "--pass", token, "ACL", "WHOAMI")
        self.assertEqual(result.stdout.strip(), "alice", result.stderr)

    def test_redis_tls_to_the_server_verifies_its_certificate(self):
        tls_url = f"rediss://127.0.0.1:{self.redis_tls_port}"
        token, _ = self.grant(f"{tls_url}?sslrootcert={self.pg_ca}", "default-secret")
        result = self.redis_cli("-a", token, "PING")
        self.assertEqual(result.stdout.strip(), "PONG", result.stderr)

        token, _ = self.grant(tls_url, "default-secret")  # test CA not trusted
        result = self.redis_cli("-a", token, "PING")
        self.assertIn("WRONGPASS", result.stdout + result.stderr)
        self.assertEqual(self.last_audit("db.rejected")["error_code"], "upstream-tls")

    def test_redis_revoking_a_token_closes_its_open_session(self):
        token, grant_id = self.grant(self.redis_url(), "default-secret")
        started = time.monotonic()
        proc = subprocess.Popen(
            [TOOLS["redis-cli"], "-h", "127.0.0.1", "-p", str(self.redis_relay),
             "--no-auth-warning", "-a", token, "BLPOP", "never-filled", "20"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            time.sleep(1.5)
            self.assertEqual(self.connections_counted(grant_id), 1)
            status, _ = self.api("POST", f"grants/{grant_id}/revoke", {"reason": "test"})
            self.assertEqual(status, 200)
            proc.wait(timeout=10)
            self.assertLess(time.monotonic() - started, 10)
            self.assertIn("token revoked", self.last_audit("db.session")["summary"])
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.communicate()

    def test_redis_refuses_other_users_revoked_tokens_and_no_login(self):
        token, grant_id = self.grant(self.redis_url(), "alice-secret", "alice")
        result = self.redis_cli("--user", "bob", "--pass", token, "PING")
        self.assertIn("WRONGPASS", result.stdout + result.stderr)
        self.assertEqual(self.last_audit("db.rejected")["error_code"], "user-mismatch")

        result = self.redis_cli("PING")
        self.assertIn("NOAUTH", result.stdout + result.stderr)

        self.api("POST", f"grants/{grant_id}/revoke", {"reason": "test"})
        result = self.redis_cli("--user", "alice", "--pass", token, "PING")
        self.assertIn("WRONGPASS", result.stdout + result.stderr)
        self.assertEqual(self.last_audit("db.rejected")["error_code"], "token-revoked")


if __name__ == "__main__":
    unittest.main()

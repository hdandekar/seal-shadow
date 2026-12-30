#!/usr/bin/env python3
"""Black-box end-to-end tests for seal-shadow's single-command server, UI API, and proxy."""

import base64
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener


ROOT = Path(__file__).resolve().parents[1]


def debug_binary():
    """The debug build of seal-shadow, wherever Cargo puts its build output
    (CARGO_TARGET_DIR or a Cargo config can move it out of target/)."""
    metadata = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    )
    return Path(json.loads(metadata.stdout)["target_directory"]) / "debug" / "seal-shadow"
TOKEN_PREFIX = "shd_v1_"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, _request, _fp, _code, _message, _headers, _new_url):
        return None


class MockUpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # The last request the upstream received. Read it from here, not from the
    # relay response: the relay replaces secrets in responses with tokens.
    received = None

    def log_message(self, _format, *_args):
        pass

    def do_GET(self):
        if self.path == "/api/v4/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(b"data: first\n\n")
            self.wfile.flush()
            time.sleep(0.35)
            try:
                self.wfile.write(b"data: second\n\n")
                self.wfile.flush()
            except BrokenPipeError:
                pass
            self.close_connection = True
            return
        if self.path == "/api/v4/redirect":
            self.send_response(302)
            self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._reply()

    def do_POST(self):
        self._reply()

    def _reply(self):
        size = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(size) if size else b""
        data = {
            "method": self.command,
            "path": self.path,
            "headers": {name.lower(): value for name, value in self.headers.items()},
            "body": body.decode("utf-8"),
        }
        MockUpstreamHandler.received = data
        encoded = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def http_request(url, method="GET", headers=None, data=None, timeout=3):
    request = Request(url, method=method, headers=headers or {}, data=data)
    opener = build_opener(NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.headers, response.read()
    except HTTPError as response:
        return response.code, response.headers, response.read()


def wait_for_http(url, proc, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise AssertionError(f"process exited early: {err}")
        try:
            status, _, _ = http_request(url)
            if status == 200:
                return
        except (URLError, ConnectionError, TimeoutError):
            time.sleep(0.05)
    raise AssertionError(f"server at {url} did not become ready")


def terminate_process(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    if proc.stderr:
        proc.stderr.close()
    if proc.stdout:
        proc.stdout.close()


class SealShadowE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="seal-shadow-e2e-")
        cls.production_binary = Path(cls.temp.name) / "seal-shadow-production"
        subprocess.run(
            ["cargo", "build", "--quiet", "--bin", "seal-shadow"],
            cwd=ROOT,
            check=True,
        )
        shutil.copy2(debug_binary(), cls.production_binary)
        subprocess.run(
            ["cargo", "build", "--quiet", "--features", "test-ssrf-bypass"],
            cwd=ROOT,
            check=True,
        )
        cls.binary = debug_binary()

        cls.upstream = ThreadingHTTPServer(("127.0.0.1", 0), MockUpstreamHandler)
        cls.upstream_thread = threading.Thread(
            target=cls.upstream.serve_forever, daemon=True
        )
        cls.upstream_thread.start()
        cls.upstream_base = (
            f"http://127.0.0.1:{cls.upstream.server_port}/api/v4"
        )

    @classmethod
    def tearDownClass(cls):
        cls.upstream.shutdown()
        cls.upstream.server_close()
        cls.upstream_thread.join(timeout=2)
        cls.temp.cleanup()

    def api_call(self, ui_base, admin_token, method, path, body=None, authorized=True):
        headers = {}
        if authorized:
            headers["Authorization"] = f"Bearer {admin_token}"
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        status, resp_headers, resp_body = http_request(
            f"{ui_base}/api/{path}",
            method=method,
            headers=headers,
            data=data,
        )
        return status, resp_headers, json.loads(resp_body)

    def setUp(self):
        self.admin_token = "test-admin-token-for-relay-tests-01"
        self.ui_port = free_port()
        self.port = free_port()
        self.ui_base = f"http://127.0.0.1:{self.ui_port}"
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.local_base = f"{self.base_url}/api/v4"

        env = os.environ.copy()
        env["SEAL_SHADOW_ADMIN_TOKEN"] = self.admin_token
        self.process = subprocess.Popen(
            [
                str(self.binary),
                "--listen",
                f"127.0.0.1:{self.ui_port}",
                "--relay-listen",
                f"127.0.0.1:{self.port}",
                "--ephemeral",
            ],
            cwd=ROOT,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        wait_for_http(self.ui_base + "/", self.process)

        _, _, keys = self.api_call(self.ui_base, self.admin_token, "POST", "keygen", {})
        self.public_key = keys["public_key"]
        self.private_key = keys["private_key"]

        status, _, started = self.api_call(
            self.ui_base,
            self.admin_token,
            "POST",
            "relay/start",
            {"local_base": self.local_base, "private_key": self.private_key},
        )
        self.assertEqual(status, 200)
        self.assertEqual(started["status"], "unlocked")
        self.token = self.seal("upstream-secret")
        self.wait_for_health()

    def tearDown(self):
        terminate_process(self.process)

    def seal(self, secret, *, basic_user=None, ttl=None, upstream=None, **limits):
        """Seal through the admin API. `limits`: header, methods, paths."""
        status, _, sealed = self.api_call(
            self.ui_base,
            self.admin_token,
            "POST",
            "seal",
            {
                "public_key": self.public_key,
                "url": upstream or self.upstream_base,
                "secret": secret,
                "basic_user": basic_user,
                "ttl": ttl,
                **limits,
            },
        )
        self.assertEqual(status, 200)
        token = sealed["token"]
        self.assertRegex(token, rf"^{TOKEN_PREFIX}[A-Za-z0-9_-]+$")
        return token

    def wait_for_health(self):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                self.fail(f"daemon exited early: {self.process.stderr.read()}")
            try:
                status, _, body = http_request(
                    self.base_url + "/_seal-shadow/health"
                )
                if status == 200 and json.loads(body)["unlocked"]:
                    return
            except (URLError, ConnectionError, TimeoutError):
                time.sleep(0.05)
        self.fail("daemon did not become healthy")

    def assert_ingress_error(self, response, code, status):
        self.assertEqual(response[0], status)
        self.assertEqual(response[1].get("X-Seal-Shadow-Error"), code)
        self.assertEqual(json.loads(response[2]), {"error": code})

    def test_route_precedence_and_missing_or_invalid_tokens(self):
        response = http_request(self.base_url + "/wrong-path")
        self.assert_ingress_error(response, "route-mismatch", 404)

        response = http_request(self.base_url + "/api/v4/projects")
        self.assert_ingress_error(response, "missing-token", 401)

        response = http_request(
            self.base_url + "/api/v4/projects",
            headers={"PRIVATE-TOKEN": "shd_v1_not-a-valid-envelope"},
        )
        self.assert_ingress_error(response, "unseal-failed", 401)

    def test_substitutes_header_and_query_and_preserves_base_path(self):
        token_b = self.seal("query-secret")
        status, _, body = http_request(
            self.base_url
            + "/api/v4/projects/123?access_token="
            + token_b
            + "&state=opened",
            headers={"PRIVATE-TOKEN": self.token, "Accept": "application/json"},
        )
        self.assertEqual(status, 200)
        received = MockUpstreamHandler.received
        self.assertEqual(
            received["path"],
            "/api/v4/projects/123?access_token=query-secret&state=opened",
        )
        self.assertEqual(received["headers"]["private-token"], "upstream-secret")
        self.assertEqual(received["headers"]["accept"], "application/json")

    def test_forwards_bearer_and_token_authorization_schemes(self):
        for scheme in ("Bearer", "Token"):
            with self.subTest(scheme=scheme):
                status, _, body = http_request(
                    self.base_url + "/api/v4/projects",
                    headers={
                        "Authorization": f"{scheme} {self.token}",
                        "X-GitHub-Api-Version": "2022-11-28",
                    },
                )
                self.assertEqual(status, 200)
                received = MockUpstreamHandler.received
                self.assertEqual(
                    received["headers"]["authorization"],
                    f"{scheme} upstream-secret",
                )
                self.assertEqual(
                    received["headers"]["x-github-api-version"],
                    "2022-11-28",
                )

    def test_token_is_unsealed_only_in_its_credential_position(self):
        # Inside a search query the upstream may echo: never unsealed.
        response = http_request(
            self.base_url + f"/api/v4/search?q=repo:{self.token}"
        )
        self.assert_ingress_error(response, "token-misplaced", 400)

        bound = self.seal("bound-secret", header="PRIVATE-TOKEN")
        response = http_request(
            self.base_url + "/api/v4/projects",
            headers={"PRIVATE-TOKEN": bound, "X-Echo": bound},
        )
        self.assert_ingress_error(response, "token-misplaced", 400)

        status, _, _ = http_request(
            self.base_url + "/api/v4/projects", headers={"PRIVATE-TOKEN": bound}
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            MockUpstreamHandler.received["headers"]["private-token"], "bound-secret"
        )

    def test_token_limits_methods_and_paths(self):
        token = self.seal(
            "scoped-secret", methods=["get"], paths=["/projects/*/issues"]
        )
        headers = {"PRIVATE-TOKEN": token}
        status, _, _ = http_request(
            self.base_url + "/api/v4/projects/7/issues/1", headers=headers
        )
        self.assertEqual(status, 200)
        for method, path in [
            ("POST", "/projects/7/issues"),
            ("GET", "/projects/7/members"),
            ("GET", "/projects/7%2Fissues"),
        ]:
            with self.subTest(method=method, path=path):
                response = http_request(
                    self.base_url + "/api/v4" + path,
                    method=method,
                    headers=headers,
                    data=b"" if method == "POST" else None,
                )
                self.assert_ingress_error(response, "token-scope", 403)

    def test_path_cannot_leave_the_token_url(self):
        for path in ["/api/v4/../admin", "/api/v4/%2e%2e/admin"]:
            with self.subTest(path=path):
                connection = http.client.HTTPConnection(
                    "127.0.0.1", self.port, timeout=3
                )
                connection.request("GET", path, headers={"PRIVATE-TOKEN": self.token})
                response = connection.getresponse()
                result = (response.status, response.headers, response.read())
                connection.close()
                self.assert_ingress_error(result, "path-outside-base", 400)

    def test_secret_in_upstream_response_is_replaced_by_token(self):
        # The mock upstream echoes the headers it received, secret included.
        status, headers, body = http_request(
            self.base_url + "/api/v4/projects", headers={"PRIVATE-TOKEN": self.token}
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            MockUpstreamHandler.received["headers"]["private-token"],
            "upstream-secret",
        )
        self.assertNotIn(b"upstream-secret", body)
        self.assertIn(self.token.encode(), body)
        self.assertIsNone(headers.get("Content-Length"))

    def test_basic_auth_substitution_and_mismatch(self):
        # Created the way the web page's Jira template does it.
        status, _, created = self.api_call(
            self.ui_base,
            self.admin_token,
            "POST",
            "grants",
            {
                "public_key": self.public_key,
                "url": self.upstream_base,
                "headers": [{"name": "Authorization", "secret": "jira-secret"}],
                "basic_user": "dev@example.com",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(created["grant"]["basic_user"], "dev@example.com")
        basic_token = created["tokens"][0]["token"]
        credentials = base64.b64encode(
            f"dev@example.com:{basic_token}".encode()
        ).decode()
        status, _, body = http_request(
            self.base_url + "/api/v4/projects",
            headers={"Authorization": f"Basic {credentials}"},
        )
        self.assertEqual(status, 200)
        received = MockUpstreamHandler.received
        forwarded = base64.b64decode(received["headers"]["authorization"][6:])
        self.assertEqual(forwarded, b"dev@example.com:jira-secret")

        mismatch = base64.b64encode(
            f"other@example.com:{basic_token}".encode()
        ).decode()
        response = http_request(
            self.base_url + "/api/v4/projects",
            headers={"Authorization": f"Basic {mismatch}"},
        )
        self.assert_ingress_error(response, "basic-user-mismatch", 401)

    def test_expired_token_is_rejected(self):
        expired = self.seal("expired-secret", ttl=0)
        response = http_request(
            self.base_url + "/api/v4/projects",
            headers={"PRIVATE-TOKEN": expired},
        )
        self.assert_ingress_error(response, "token-expired", 401)

    def test_upstream_redirect_is_returned_without_following(self):
        status, headers, _ = http_request(
            self.base_url + "/api/v4/redirect",
            headers={"PRIVATE-TOKEN": self.token},
        )
        self.assertEqual(status, 302)
        self.assertEqual(headers.get("Location"), "/elsewhere")

    def test_absolute_form_target_is_rejected(self):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.putrequest(
            "GET", "http://example.invalid/api/v4/projects", skip_host=True
        )
        connection.endheaders()
        response = connection.getresponse()
        body = response.read()
        connection.close()
        self.assert_ingress_error(
            (response.status, response.headers, body), "absolute-form-rejected", 400
        )

    def test_graceful_lock_rejects_new_requests_but_keeps_streaming(self):
        request = Request(
            self.base_url + "/api/v4/events",
            headers={"PRIVATE-TOKEN": self.token},
        )
        response = build_opener(NoRedirect).open(request, timeout=3)
        self.assertIn(b"data: first", response.readline())

        os.kill(self.process.pid, signal.SIGUSR1)
        deadline = time.monotonic() + 3
        health = {}
        while time.monotonic() < deadline:
            try:
                _, _, body = http_request(
                    self.base_url + "/_seal-shadow/health"
                )
                health = json.loads(body)
                if health.get("locked"):
                    break
            except URLError:
                pass
            time.sleep(0.05)
        self.assertTrue(health.get("locked"))
        self.assert_ingress_error(
            http_request(
                self.base_url + "/api/v4/projects",
                headers={"PRIVATE-TOKEN": self.token},
            ),
            "locked",
            503,
        )
        self.assertEqual(response.readline(), b"\n")
        self.assertIn(b"data: second", response.readline())
        response.close()

    def test_forced_lock_cancels_active_stream(self):
        request = Request(
            self.base_url + "/api/v4/events",
            headers={"PRIVATE-TOKEN": self.token},
        )
        response = build_opener(NoRedirect).open(request, timeout=3)
        self.assertIn(b"data: first", response.readline())

        os.kill(self.process.pid, signal.SIGUSR2)
        deadline = time.monotonic() + 3
        health = {}
        while time.monotonic() < deadline:
            try:
                _, _, body = http_request(self.base_url + "/_seal-shadow/health")
                health = json.loads(body)
                if health.get("locked"):
                    break
            except URLError:
                pass
            time.sleep(0.05)
        self.assertTrue(health.get("locked"))
        self.assertEqual(response.readline(), b"\n")
        self.assertEqual(response.readline(), b"")
        response.close()

    def test_default_binary_still_rejects_loopback_upstreams(self):
        admin_token = "prod-ssrf-check-admin-token-0001"
        ui_port = free_port()
        relay_port = free_port()
        ui_base = f"http://127.0.0.1:{ui_port}"
        env = os.environ.copy()
        env["SEAL_SHADOW_ADMIN_TOKEN"] = admin_token
        proc = subprocess.Popen(
            [
                str(self.production_binary),
                "--listen",
                f"127.0.0.1:{ui_port}",
                "--relay-listen",
                f"127.0.0.1:{relay_port}",
                "--ephemeral",
            ],
            cwd=ROOT,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_for_http(ui_base + "/", proc)
            _, _, generated = self.api_call(ui_base, admin_token, "POST", "keygen", {})
            for upstream in [
                self.upstream_base,
                "http://[::ffff:127.0.0.1]:8080/api",
            ]:
                with self.subTest(upstream=upstream):
                    status, _, body = self.api_call(
                        ui_base,
                        admin_token,
                        "POST",
                        "seal",
                        {
                            "public_key": generated["public_key"],
                            "url": upstream,
                            "secret": "secret",
                        },
                    )
                    self.assertEqual(status, 400)
                    self.assertIn("destination is blocked", body.get("error", ""))
        finally:
            terminate_process(proc)

    def test_auto_generated_admin_token_and_auth_enforcement(self):
        ui_port = free_port()
        relay_port = free_port()
        ui_base = f"http://127.0.0.1:{ui_port}"
        env = os.environ.copy()
        env.pop("SEAL_SHADOW_ADMIN_TOKEN", None)
        proc = subprocess.Popen(
            [
                str(self.binary),
                "--listen",
                f"127.0.0.1:{ui_port}",
                "--relay-listen",
                f"127.0.0.1:{relay_port}",
                "--ephemeral",
            ],
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_for_http(ui_base + "/", proc)
            temp_token = None
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                line = proc.stdout.readline()
                if "seal-shadow temporary admin token:" in line:
                    temp_token = line.split(":", 1)[1].strip()
                    break
            self.assertIsNotNone(temp_token)
            self.assertGreaterEqual(len(temp_token), 32)

            unauth_status, _, _ = self.api_call(
                ui_base, temp_token, "POST", "keygen", {}, authorized=False
            )
            self.assertEqual(unauth_status, 401)

            ok_status, _, generated = self.api_call(
                ui_base, temp_token, "POST", "keygen", {}
            )
            self.assertEqual(ok_status, 200)
            self.assertRegex(generated["public_key"], r"^shd_pub_[A-Za-z0-9_-]+$")
        finally:
            terminate_process(proc)

    def test_encrypted_persistence_grants_revocation_and_proxy_only(self):
        admin_token = "test-admin-token-for-ui-tests-0002"
        data_dir = Path(self.temp.name) / "ui-data"
        ui_port = free_port()
        relay_port = free_port()
        ui_base = f"http://127.0.0.1:{ui_port}"
        relay_base = f"http://127.0.0.1:{relay_port}"
        env = os.environ.copy()
        env["SEAL_SHADOW_ADMIN_TOKEN"] = admin_token
        env["E2E_DB_KEY"] = "super-secret-db-passphrase-for-e2e"

        proc = subprocess.Popen(
            [
                str(self.binary),
                "--listen",
                f"127.0.0.1:{ui_port}",
                "--relay-listen",
                f"127.0.0.1:{relay_port}",
                "--data-dir",
                str(data_dir),
                "--key-env",
                "E2E_DB_KEY",
                "--tag",
                "apl",
            ],
            cwd=ROOT,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_for_http(ui_base + "/", proc)
            _, _, generated = self.api_call(ui_base, admin_token, "POST", "keygen", {})
            self.api_call(
                ui_base,
                admin_token,
                "POST",
                "setup/load-key",
                {"key": generated["public_key"], "name": "Central Relay"},
            )
            # Tokens are signed with the relay's private key: start it first.
            status, _, _ = self.api_call(
                ui_base,
                admin_token,
                "POST",
                "relay/start",
                {"local_base": relay_base, "private_key": generated["private_key"]},
            )
            self.assertEqual(status, 200)

            status, _, grant_res = self.api_call(
                ui_base,
                admin_token,
                "POST",
                "grants",
                {
                    "public_key": generated["public_key"],
                    "url": self.upstream_base,
                    "label": "alice-datadog",
                    "issued_to": ["alice@example.com"],
                    "headers": [
                        {"name": "DD-API-KEY", "secret": "persisted-api-key"},
                        {"name": "DD-APPLICATION-KEY", "secret": "persisted-app-key"},
                    ],
                },
            )
            self.assertEqual(status, 200)
            grant_id = grant_res["grant"]["grant_id"]
            tokens = grant_res["tokens"]
            self.assertTrue(tokens[0]["token"].startswith("shd_apl_"))
            self.assertTrue(tokens[1]["token"].startswith("shd_apl_"))


            status, _, shared = self.api_call(
                ui_base, admin_token, "GET", f"grants/{grant_id}/tokens"
            )
            self.assertEqual(status, 200)
            self.assertTrue(shared["available"])
            self.assertEqual(len(shared["tokens"]), 2)
        finally:
            terminate_process(proc)

        # Restart in --proxy-only mode on a new port without UI listener
        proxy_port = free_port()
        proxy_url = f"http://127.0.0.1:{proxy_port}"
        proxy_env = os.environ.copy()
        proxy_env["E2E_DB_KEY"] = "super-secret-db-passphrase-for-e2e"
        proxy_proc = subprocess.Popen(
            [
                str(self.binary),
                "--relay-listen",
                f"127.0.0.1:{proxy_port}",
                "--data-dir",
                str(data_dir),
                "--key-env",
                "E2E_DB_KEY",
                "--proxy-only",
            ],
            cwd=ROOT,
            env=proxy_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_for_http(proxy_url + "/_seal-shadow/health", proxy_proc)
            status, _, body = http_request(
                proxy_url + "/api/v1/validate",
                headers={
                    "DD-API-KEY": tokens[0]["token"],
                    "DD-APPLICATION-KEY": tokens[1]["token"],
                },
            )
            self.assertEqual(status, 200)
            received = MockUpstreamHandler.received
            self.assertEqual(received["headers"]["dd-api-key"], "persisted-api-key")
            self.assertEqual(
                received["headers"]["dd-application-key"], "persisted-app-key"
            )
        finally:
            terminate_process(proxy_proc)

        # Re-open UI + revoke grant and confirm proxy rejects revoked token
        ui_port2 = free_port()
        relay_port2 = free_port()
        ui_base2 = f"http://127.0.0.1:{ui_port2}"
        relay_base2 = f"http://127.0.0.1:{relay_port2}"
        proc2 = subprocess.Popen(
            [
                str(self.binary),
                "--listen",
                f"127.0.0.1:{ui_port2}",
                "--relay-listen",
                f"127.0.0.1:{relay_port2}",
                "--data-dir",
                str(data_dir),
                "--key-env",
                "E2E_DB_KEY",
            ],
            cwd=ROOT,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_for_http(ui_base2 + "/", proc2)
            status, _, _ = self.api_call(
                ui_base2,
                admin_token,
                "POST",
                f"grants/{grant_id}/revoke",
                {"reason": "done"},
            )
            self.assertEqual(status, 200)
            response = http_request(
                relay_base2 + "/api/v1/validate",
                headers={"DD-API-KEY": tokens[0]["token"]},
            )
            self.assert_ingress_error(response, "token-revoked", 401)
        finally:
            terminate_process(proc2)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Connects through seal-shadow with common PostgreSQL and Redis drivers in
Java, Go, Node.js, .NET and Python (see tests/db_drivers/README.md).

Uses the same real servers as tests/db_e2e.py. A language whose toolchain is
missing is skipped, unless SEAL_SHADOW_REQUIRE_DRIVERS is set (as in CI). Each
language is set up in a temporary directory; nothing is written to the
repository.
"""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.request

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from db_e2e import DatabaseServers  # noqa: E402

DRIVERS = Path(__file__).resolve().parent / "db_drivers"
REQUIRED = bool(os.environ.get("SEAL_SHADOW_REQUIRE_DRIVERS"))
PGJDBC = ("42.7.15", "b914f940d45e3a661e9faab38b0091f432b65c27")  # version, Maven Central SHA-1


class DriverChecks(DatabaseServers):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # TLS between seal-shadow and the database, as with a real server.
        pg_token, _ = cls.grant(cls.pg_url(sslmode="require"), "scram-secret", "app_scram")
        redis_token, _ = cls.grant(cls.redis_url(), "default-secret")
        cls.env = dict(
            os.environ,
            PG_HOST="127.0.0.1", PG_PORT=str(cls.pg_relay), PG_USER="app_scram", PG_DB="app",
            PG_TOKEN=pg_token, REDIS_URL=f"redis://:{redis_token}@127.0.0.1:{cls.redis_relay}",
        )

    def need(self, *tools):
        missing = [t for t in tools if not shutil.which(t)]
        if missing:
            if REQUIRED:
                self.fail(f"missing {', '.join(missing)}")
            self.skipTest(f"missing {', '.join(missing)}")

    def workdir(self, language):
        """A temporary copy of a language's sources."""
        temp = tempfile.TemporaryDirectory(prefix=f"seal-shadow-{language}-")
        self.addCleanup(temp.cleanup)
        target = Path(temp.name) / language
        shutil.copytree(DRIVERS / language, target)
        return target

    def run_step(self, command, cwd, timeout=600, env=None):
        result = subprocess.run(command, cwd=cwd, env=env or self.env, capture_output=True,
                                text=True, timeout=timeout)
        self.assertEqual(result.returncode, 0,
                         f"{' '.join(map(str, command))}\n{result.stdout}\n{result.stderr}")
        return result.stdout

    def check(self, command, cwd, steps):
        output = self.run_step(command, cwd, timeout=120)
        for step in steps:
            self.assertIn(f"ok: {step}", output)

    def test_java_jdbc(self):
        self.need("java")
        work = self.workdir("java")
        version, sha1 = PGJDBC
        jar = work / f"postgresql-{version}.jar"
        url = f"https://repo1.maven.org/maven2/org/postgresql/postgresql/{version}/{jar.name}"
        with urllib.request.urlopen(url, timeout=60) as response:
            jar.write_bytes(response.read())
        self.assertEqual(hashlib.sha1(jar.read_bytes()).hexdigest(), sha1)
        self.check(["java", "-cp", str(jar), "RelayCheck.java"], work,
                   ["login, statement timeout", "wrong token refused"])

    def test_go_pgx_and_go_redis(self):
        self.need("go")
        work = self.workdir("go")
        self.check(["go", "run", "."], work,
                   ["login, statement timeout", "wrong token refused", "redis"])

    def test_node_pg_and_ioredis(self):
        self.need("node", "npm")
        work = self.workdir("node")
        self.run_step(["npm", "ci", "--no-audit", "--no-fund"], work)
        self.check(["node", "check.js"], work, ["login", "wrong token refused", "redis"])

    def test_dotnet_npgsql_and_stackexchange_redis(self):
        self.need("dotnet")
        work = self.workdir("dotnet")
        env = dict(self.env, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1")
        self.run_step(["dotnet", "build", "-c", "Release", "-o", "out"], work, env=env)
        self.check(["dotnet", "out/RelayCheck.dll"], work,
                   ["login, statement timeout", "wrong token refused", "redis"])

    def test_python_asyncpg_and_redis_py(self):
        work = self.workdir("python")
        venv = work / "venv"
        self.run_step([sys.executable, "-m", "venv", str(venv)], work)
        python = venv / ("Scripts" if os.name == "nt" else "bin") / "python"
        self.run_step([str(python), "-m", "pip", "install", "-q", "-r", "requirements.txt"], work)
        self.check([str(python), "check.py"], work,
                   ["login, statement timeout", "wrong token refused", "redis"])


if __name__ == "__main__":
    unittest.main()

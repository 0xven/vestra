"""./nullexpert, the root control script, driven with stubs.

The script is copied into a scratch tree next to stub versions of
scripts/nullexpert.sh, scripts/dev_postgres.sh, and deploy/nullexpert-server.sh,
with a stub `docker` on PATH. Every stub records its argv, so the tests check
what would run without touching Docker, a database, or a deployment.
"""

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "nullexpert"
SECRET = "s3cr3t-never-print"

RECORDER = """#!/bin/sh
printf '%s %s\\n' "{label}" "$*" >> "$STUB_LOG"
exit "${{{exit_var}:-0}}"
"""
# Containers listed in STUB_RUNNING are running, those in STUB_STOPPED exist
# but are stopped; "docker start NAME" is recorded and succeeds.
DOCKER = """#!/bin/sh
printf 'docker %s\\n' "$*" >> "$STUB_LOG"
case "$1" in
  info) exit "${STUB_DOCKER_DOWN:-0}" ;;
  ps)
    case "$*" in
      *" -a "*|*"-a --format"*) printf '%b' "${STUB_RUNNING:-}${STUB_STOPPED:-}" ;;
      *) printf '%b' "${STUB_RUNNING:-}" ;;
    esac ;;
  port) echo "127.0.0.1:7777" ;;
esac
exit 0
"""


def make_exe(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


class RootScriptCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "repo"
        make_exe(self.root / "nullexpert", SCRIPT.read_text())
        for rel, label, var in (("scripts/nullexpert.sh", "local", "STUB_LOCAL_EXIT"),
                                ("scripts/dev_postgres.sh", "devpg", "STUB_DEVPG_EXIT"),
                                ("deploy/nullexpert-server.sh", "server", "STUB_SERVER_EXIT")):
            make_exe(self.root / rel, RECORDER.format(label=label, exit_var=var))
        bin_dir = Path(self.tmp.name) / "bin"
        make_exe(bin_dir / "docker", DOCKER)
        make_exe(bin_dir / "sleep", "#!/bin/sh\nexit 0\n")
        self.log = Path(self.tmp.name) / "stub.log"
        self.env = {"PATH": "%s:%s" % (bin_dir, os.environ["PATH"]),
                    "STUB_LOG": str(self.log), "NO_COLOR": "1", "HOME": self.tmp.name}

    def run_root(self, *args):
        return subprocess.run([str(self.root / "nullexpert"), *args], env=self.env, cwd="/",
                              capture_output=True, text=True, timeout=30)

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def index(self, line):
        return self.calls().index(line)


class DispatchTests(RootScriptCase):
    def test_help_lists_every_group(self):
        out = self.run_root("help").stdout
        for word in ("start", "stop", "status", "db start|stop|status", "server <command>",
                     "config", "verify", "demo"):
            self.assertIn(word, out)

    def test_unknown_command_exits_2(self):
        result = self.run_root("frobnicate")
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown command", result.stderr)

    def test_start_brings_up_the_dev_database_before_the_stack(self):
        self.env["STUB_STOPPED"] = "nullexpert-postgres-dev\\nnullexpert-postgres-test\\n"
        result = self.run_root("start", "dev")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLess(self.index("docker start nullexpert-postgres-dev"), self.index("local start dev"))
        self.assertNotIn("docker start nullexpert-postgres-test", self.calls())

    def test_start_creates_missing_containers_through_dev_postgres(self):
        result = self.run_root("start")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLess(self.index("devpg "), self.index("local start"))

    def test_start_refuses_without_docker_and_starts_nothing(self):
        self.env["STUB_DOCKER_DOWN"] = "1"
        result = self.run_root("start")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Docker is not running", result.stderr)
        self.assertFalse([c for c in self.calls() if c.startswith("local ")])

    def test_stop_stops_the_stack_then_both_running_databases(self):
        self.env["STUB_RUNNING"] = "nullexpert-postgres-dev\\nnullexpert-postgres-test\\n"
        result = self.run_root("stop")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLess(self.index("local stop"), self.index("docker stop nullexpert-postgres-dev"))
        self.assertIn("docker stop nullexpert-postgres-test", self.calls())
        self.assertFalse([c for c in self.calls() if " rm" in c or c.startswith("docker rm")])

    def test_stop_keep_db_leaves_the_databases_running(self):
        self.env["STUB_RUNNING"] = "nullexpert-postgres-dev\\n"
        self.run_root("stop", "--keep-db")
        self.assertIn("local stop", self.calls())
        self.assertFalse([c for c in self.calls() if c.startswith("docker stop")])

    def test_verify_starts_both_databases(self):
        self.env["STUB_STOPPED"] = "nullexpert-postgres-dev\\nnullexpert-postgres-test\\n"
        self.run_root("verify")
        self.assertLess(self.index("docker start nullexpert-postgres-test"), self.index("local verify"))
        self.assertIn("docker start nullexpert-postgres-dev", self.calls())

    def test_logs_passes_through_without_touching_docker(self):
        self.run_root("logs", "api", "-f")
        self.assertEqual(self.calls(), ["local logs api -f"])

    def test_server_commands_go_to_the_server_script(self):
        self.run_root("server", "status")
        self.assertEqual(self.calls(), ["server status"])
        self.log.unlink()
        self.run_root("server")
        self.assertEqual(self.calls(), ["server help"])

    def test_a_failing_stack_command_keeps_its_exit_code(self):
        self.env["STUB_LOCAL_EXIT"] = "3"
        self.assertEqual(self.run_root("logs").returncode, 3)
        self.env["STUB_RUNNING"] = "nullexpert-postgres-dev\\n"
        self.assertEqual(self.run_root("stop").returncode, 3)


class ConfigTests(RootScriptCase):
    def test_config_shows_targets_and_never_values(self):
        (self.root / "config").mkdir()
        (self.root / "config" / "config.yaml").write_text(
            'storage:\n  postgres_app_dsn: "postgresql://nullexpert_app:%s@127.0.0.1:7777/nullexpert"\n' % SECRET)
        (self.root / "deploy" / ".env").write_text("POSTGRES_PASSWORD=%s\n" % SECRET)
        result = self.run_root("config")
        out = result.stdout + result.stderr
        self.assertIn("app database: 127.0.0.1:7777/nullexpert", out)
        self.assertIn("deploy/.env present", out)
        self.assertNotIn(SECRET, out)
        self.assertNotIn("nullexpert_app:", out)

    def test_config_warns_when_demo_uses_its_own_file(self):
        (self.root / ".run").mkdir()
        (self.root / ".run" / "demo-config.yaml").write_text(
            'storage:\n  postgres_app_dsn: "postgresql://a:%s@127.0.0.1:5433/nx_demo"\n' % SECRET)
        out = self.run_root("config").stdout + self.run_root("config").stderr
        self.assertIn("127.0.0.1:5433/nx_demo", out)
        self.assertNotIn(SECRET, out)


if __name__ == "__main__":
    unittest.main()

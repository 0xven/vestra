"""deploy/nullexpert-server.sh, driven with a stub `docker` on PATH.

The script is copied into a scratch deploy/ folder with a fake compose file and
a fake .env, so nothing here touches Docker, a real deployment, or the
developer's own deploy/.env. The stub records its argv; no database is needed.
"""

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "nullexpert-server.sh"
COMMANDS = ["status", "start", "stop", "restart", "logs", "backup", "backups",
            "restore", "update", "check", "shell", "help"]
SECRET = "s3cr3t-value-that-must-never-print"

STUB = """#!/bin/sh
printf '%s\\n' "$*" >> "$STUB_LOG"
case "$*" in
  *"ps --all --format"*) printf '%b' "${STUB_PS:-}" ;;
  *" config --quiet"*)
    if [ -n "${STUB_CONFIG_FAIL:-}" ]; then
      echo "required variable POSTGRES_PASSWORD is missing a value" >&2
      exit 1
    fi ;;
esac
exit 0
"""
HEALTHY_PS = "app running healthy\\ndb running healthy\\nproxy running \\n"


class ServerScriptCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        deploy = root / "deploy"
        bin_dir = root / "bin"
        deploy.mkdir()
        bin_dir.mkdir()
        (deploy / "nullexpert-server.sh").write_text(SCRIPT.read_text())
        (deploy / "nullexpert-server.sh").chmod(0o755)
        (deploy / "compose.yaml").write_text("name: stub\nservices: {}\n")
        lines = ["%s=%s" % (name, SECRET) for name in (
            "POSTGRES_PASSWORD", "NULLEXPERT_APP_DB_PASSWORD",
            "NULLEXPERT_CONNECTOR_SECRET_KEY", "NULLEXPERT_DOMAIN", "ACME_EMAIL")]
        (deploy / ".env").write_text("\n".join(lines) + "\n")
        docker = bin_dir / "docker"
        docker.write_text(STUB)
        docker.chmod(docker.stat().st_mode | stat.S_IXUSR)
        self.log = root / "docker.log"
        self.script = deploy / "nullexpert-server.sh"
        self.scratch = root / "scratch"
        self.scratch.mkdir()
        self.env = {"PATH": "%s:%s" % (bin_dir, os.environ["PATH"]),
                    "STUB_LOG": str(self.log), "NO_COLOR": "1", "HOME": self.tmp.name,
                    "TMPDIR": str(self.scratch), "NULLEXPERT_HEALTH_TIMEOUT": "5"}
        self.env_file = deploy / ".env"

    def run_script(self, *args):
        # cwd is deliberately not the deploy folder: paths must not depend on it.
        return subprocess.run([str(self.script), *args], env=self.env, cwd="/",
                              capture_output=True, text=True, timeout=30)

    def recorded(self):
        return self.log.read_text() if self.log.exists() else ""

    def test_stop_never_removes_volumes(self):
        result = self.run_script("stop")
        self.assertEqual(result.returncode, 0, result.stderr)
        words = self.recorded().split()
        self.assertIn("stop", words)
        self.assertNotIn("-v", words)
        self.assertNotIn("down", words)
        self.assertNotIn("--volumes", words)

    def test_help_lists_every_command(self):
        result = self.run_script("help")
        self.assertEqual(result.returncode, 0)
        for command in COMMANDS:
            self.assertIn("nullexpert-server.sh %s" % command, result.stdout)

    def test_unknown_command_fails(self):
        result = self.run_script("frobnicate")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unknown command", result.stderr)

    def test_check_never_prints_env_contents(self):
        result = self.run_script("check")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(SECRET, result.stdout + result.stderr)
        self.assertIn("POSTGRES_PASSWORD is set", result.stdout)
        self.assertIn("config --quiet", self.recorded())

    def test_check_reports_a_missing_name(self):
        (self.script.parent / ".env").write_text("NULLEXPERT_DOMAIN=example.test\n")
        result = self.run_script("check")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("POSTGRES_PASSWORD is not set", result.stderr)

    def test_restart_passes_service_names(self):
        self.run_script("restart", "app", "proxy")
        self.assertIn("restart app proxy", self.recorded())

    # -- status

    def test_status_passes_when_every_service_is_healthy(self):
        self.env["STUB_PS"] = HEALTHY_PS
        result = self.run_script("status")
        # The stub has no job status files, so the summary still fails; only
        # the per-service lines are checked here (proxy has no healthcheck).
        for name in ("app", "db", "proxy"):
            self.assertNotIn("%s is " % name, result.stderr)

    def test_status_treats_a_starting_container_as_pending(self):
        # Right after an update the scheduler has not run its first 5 minute
        # healthcheck; that must not read as a failed upgrade.
        self.env["STUB_PS"] = HEALTHY_PS + "scheduler running starting\\n"
        result = self.run_script("status")
        self.assertIn("scheduler is starting", result.stdout)
        self.assertNotIn("scheduler is starting", result.stderr)

    def test_status_fails_on_an_unhealthy_container(self):
        self.env["STUB_PS"] = HEALTHY_PS + "scheduler running unhealthy\\n"
        result = self.run_script("status")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("scheduler is unhealthy", result.stderr)

    # -- update: the deploy/.env version rewrite

    def write_env(self, text):
        self.env_file.write_text(text)

    def test_update_keeps_the_last_setting_when_env_has_no_final_newline(self):
        self.write_env("export NULLEXPERT_IMAGE=ghcr.io/example/nullexpert\n"
                       "NULLEXPERT_CONNECTOR_SECRET_KEY=%s" % SECRET)
        result = self.run_script("update", "v2")
        lines = self.env_file.read_text().splitlines()
        self.assertIn("NULLEXPERT_CONNECTOR_SECRET_KEY=%s" % SECRET, lines)
        self.assertIn("NULLEXPERT_VERSION=v2", lines)
        self.assertNotIn(SECRET, result.stdout + result.stderr)
        # 'export NAME=' counts as set: the image path pulls instead of building.
        self.assertIn("pull app", self.recorded())
        self.assertNotIn("--build", self.recorded())

    def test_update_replaces_an_existing_version_line(self):
        self.write_env("NULLEXPERT_IMAGE=ghcr.io/example/nullexpert\n"
                       "export NULLEXPERT_VERSION=v1\nACME_EMAIL=ops@example.test\n")
        self.run_script("update", "v2")
        text = self.env_file.read_text()
        self.assertIn("export NULLEXPERT_VERSION=v2\n", text)
        self.assertNotIn("v1", text)
        self.assertIn("ACME_EMAIL=ops@example.test\n", text)

    def test_update_keeps_a_symlinked_env_file_and_its_mode(self):
        real = self.scratch.parent / "secrets.env"
        real.write_text("NULLEXPERT_IMAGE=ghcr.io/example/nullexpert\n")
        real.chmod(0o600)
        self.env_file.unlink()
        self.env_file.symlink_to(real)
        self.run_script("update", "v2")
        self.assertTrue(self.env_file.is_symlink())
        self.assertIn("NULLEXPERT_VERSION=v2", real.read_text())
        self.assertEqual(stat.S_IMODE(real.stat().st_mode), 0o600)

    def test_update_leaves_no_temp_copy_of_the_env_file(self):
        self.write_env("NULLEXPERT_IMAGE=ghcr.io/example/nullexpert\n")
        self.run_script("update", "v2")
        self.assertEqual(list(self.scratch.iterdir()), [])
        self.assertEqual(sorted(p.name for p in self.env_file.parent.iterdir()),
                         [".env", "compose.yaml", "nullexpert-server.sh"])

    def test_update_rejects_a_version_that_could_inject_into_env(self):
        self.write_env("NULLEXPERT_IMAGE=ghcr.io/example/nullexpert\n")
        result = self.run_script("update", "v2\nPOSTGRES_PASSWORD=x")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("POSTGRES_PASSWORD", self.env_file.read_text())
        self.assertEqual(self.recorded(), "")

    def test_failed_update_names_the_old_version_before_the_restore(self):
        # No services listed, so the closing health check fails.
        self.write_env("NULLEXPERT_IMAGE=ghcr.io/example/nullexpert\nNULLEXPERT_VERSION=v1\n")
        result = self.run_script("update", "v2")
        self.assertNotEqual(result.returncode, 0)
        reset = result.stderr.find("NULLEXPERT_VERSION back to 'v1'")
        restore = result.stderr.find("restore <stamp>")
        self.assertGreaterEqual(reset, 0, result.stderr)
        self.assertGreater(restore, reset)

    def test_failed_image_update_says_to_pull_the_old_tag(self):
        self.write_env("NULLEXPERT_IMAGE=ghcr.io/example/nullexpert # CI image\r\n"
                       "NULLEXPERT_VERSION=v1 # running\r\n")
        result = self.run_script("update", "v2")
        # The inline comment and CRLF are not part of the old tag.
        self.assertIn("NULLEXPERT_VERSION back to 'v1' in deploy/.env and pull it",
                      result.stderr)
        self.assertIn("pull app", self.recorded())

    def test_failed_rebuild_in_place_warns_the_old_image_is_gone(self):
        # No version argument on the build path rebuilds the running tag.
        self.write_env("NULLEXPERT_VERSION=v1\n")
        self.env["PATH"] = "%s:%s" % (self.fake_git(), self.env["PATH"])
        result = self.run_script("update")
        self.assertIn("rebuilt the 'v1' tag in place", result.stderr)
        self.assertIn("docker compose -f deploy/compose.yaml build", result.stderr)

    def fake_git(self):
        bin_dir = self.scratch.parent / "gitbin"
        bin_dir.mkdir()
        git = bin_dir / "git"
        git.write_text("#!/bin/sh\nexit 0\n")
        git.chmod(0o755)
        return bin_dir


    # -- preflight: no Compose command runs without a complete deploy/.env

    def compose_calls(self):
        return [line for line in self.recorded().splitlines()
                if not line.endswith(" version") and " config --quiet" not in line]

    def test_status_without_env_file_says_so_once(self):
        self.env_file.unlink()
        result = self.run_script("status")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("deploy/.env not found", result.stderr)
        self.assertIn("scripts/nullexpert.sh status", result.stderr)
        self.assertEqual(self.compose_calls(), [])

    def test_every_compose_command_refuses_without_env_file(self):
        self.env_file.unlink()
        for command in ("status", "start", "stop", "restart", "logs", "backup",
                        "backups", "update", "shell"):
            result = self.run_script(command)
            self.assertNotEqual(result.returncode, 0, command)
            self.assertIn("deploy/.env not found", result.stderr, command)
        # restore needs an argument; restore.sh is not in the scratch folder, so
        # without the preflight this would fail with a different message.
        result = self.run_script("restore", "latest")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("deploy/.env not found", result.stderr)
        self.assertEqual(self.compose_calls(), [])

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root reads any file")
    def test_unreadable_env_is_not_reported_as_incomplete(self):
        self.env_file.chmod(0)
        self.addCleanup(self.env_file.chmod, 0o600)
        for args in (("logs",), ("stop",), ("check",)):
            result = self.run_script(*args)
            self.assertNotEqual(result.returncode, 0, args)
            self.assertIn("cannot read it", result.stderr, args)
            self.assertNotIn("incomplete", result.stderr, args)
            self.assertNotIn("is not set", result.stdout + result.stderr, args)
        self.assertEqual(self.compose_calls(), [])

    def test_incomplete_env_points_to_check_without_compose_noise(self):
        self.env["STUB_CONFIG_FAIL"] = "1"
        result = self.run_script("status")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("deploy/.env is incomplete", result.stderr)
        self.assertIn("check", result.stderr)
        self.assertNotIn("POSTGRES_PASSWORD", result.stdout + result.stderr)
        self.assertEqual(self.compose_calls(), [])


if __name__ == "__main__":
    unittest.main()

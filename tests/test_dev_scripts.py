"""scripts/nullexpert.sh interpreter choice and scripts/dev_postgres.sh.

Both scripts are copied into a scratch tree and run with stub `docker`, `lsof`,
`rm`, and Python executables on PATH that record their argv. Nothing here
touches Docker, a real database, or the developer's own .venv.
"""

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"

DOCKER_STUB = """#!/bin/sh
printf '%s\\n' "$*" >> "$STUB_LOG"
case "$*" in
  "ps -a --format"*) printf '%b' "${STUB_ALL:-}" ;;
  "ps --format"*) printf '%b' "${STUB_RUNNING:-}" ;;
  "start "*) exit "${STUB_START_EXIT:-0}" ;;
esac
exit 0
"""
LSOF_STUB = """#!/bin/sh
printf 'lsof %s\\n' "$*" >> "$STUB_LOG"
[ -n "${STUB_BUSY_PORT:-}" ] && case "$*" in *":$STUB_BUSY_PORT"*) exit 0 ;; esac
exit 1
"""
RM_STUB = """#!/bin/sh
printf 'rm %s\\n' "$*" >> "$STUB_LOG"
exit 0
"""
PY_STUB = """#!/bin/sh
case "$*" in
  *"import psycopg"*) exit "${STUB_PSYCOPG_EXIT:-0}" ;;
  *version_info*) echo "3.12.0" ;;
esac
exit 0
"""


def make_exe(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


class DevScriptCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "repo"
        bin_dir = Path(self.tmp.name) / "bin"
        for name in ("nullexpert.sh", "dev_postgres.sh"):
            make_exe(self.root / "scripts" / name, (SCRIPTS / name).read_text())
        (self.root / "catalogs").mkdir()
        (self.root / "catalogs" / "index.json").write_text("{}")
        make_exe(bin_dir / "docker", DOCKER_STUB)
        make_exe(bin_dir / "lsof", LSOF_STUB)
        make_exe(bin_dir / "rm", RM_STUB)
        make_exe(bin_dir / "python3", PY_STUB)
        self.log = Path(self.tmp.name) / "stub.log"
        self.env = {"PATH": "%s:%s" % (bin_dir, os.environ["PATH"]),
                    "STUB_LOG": str(self.log), "NO_COLOR": "1",
                    "HOME": self.tmp.name, "NULLEXPERT_RUN_DIR": str(Path(self.tmp.name) / "run")}

    def run_script(self, name, *args):
        return subprocess.run([str(self.root / "scripts" / name), *args], env=self.env,
                              cwd="/", capture_output=True, text=True, timeout=30)

    def recorded(self):
        return self.log.read_text() if self.log.exists() else ""


class PythonSelectionTests(DevScriptCase):
    def test_falls_back_to_python3_without_venv(self):
        out = self.run_script("nullexpert.sh", "doctor").stdout
        self.assertIn("python3 3.12.0", out)
        self.assertNotIn(".venv", out)

    def test_prefers_venv_when_present(self):
        venv_python = self.root / ".venv" / "bin" / "python"
        make_exe(venv_python, PY_STUB)
        out = self.run_script("nullexpert.sh", "doctor").stdout
        self.assertIn(str(venv_python), out)

    def test_env_override_beats_venv(self):
        make_exe(self.root / ".venv" / "bin" / "python", PY_STUB)
        custom = Path(self.tmp.name) / "custom" / "py"
        make_exe(custom, PY_STUB)
        self.env["NULLEXPERT_PYTHON"] = str(custom)
        out = self.run_script("nullexpert.sh", "doctor").stdout
        self.assertIn(str(custom), out)
        self.assertNotIn(".venv", out)

    def test_doctor_points_to_install_when_psycopg_missing(self):
        self.env["STUB_PSYCOPG_EXIT"] = "1"
        result = self.run_script("nullexpert.sh", "doctor")
        self.assertIn("psycopg is not importable", result.stderr)
        self.assertIn("scripts/nullexpert.sh install", result.stderr)

    def test_doctor_reports_psycopg_ok(self):
        self.assertIn("psycopg importable", self.run_script("nullexpert.sh", "doctor").stdout)


class DevPostgresTests(DevScriptCase):
    def test_creates_both_containers_when_missing(self):
        result = self.run_script("dev_postgres.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        log = self.recorded()
        dev = [l for l in log.splitlines() if l.startswith("run") and "nullexpert-postgres-dev" in l][0]
        self.assertIn("-v nullexpert_dev_pgdata:/var/lib/postgresql/data", dev)
        self.assertIn("-p 127.0.0.1:7777:5432", dev)
        self.assertIn("--restart unless-stopped", dev)
        self.assertIn("postgres:16-alpine", dev)
        test = [l for l in log.splitlines() if l.startswith("run") and "nullexpert-postgres-test" in l][0]
        self.assertIn("-p 127.0.0.1:5433:5432", test)
        self.assertNotIn("-v ", test)
        self.assertIn("then run: scripts/nullexpert.sh migrate", result.stdout)
        self.assertIn("127.0.0.1:7777/nullexpert", result.stdout)

    def test_never_removes_anything(self):
        self.env["STUB_ALL"] = "nullexpert-postgres-dev\\nnullexpert-postgres-test\\n"
        self.run_script("dev_postgres.sh")
        self.run_script("dev_postgres.sh")
        log = self.recorded()
        self.assertNotIn("rm ", log)
        self.assertNotIn("run ", log)

    def test_starts_stopped_container_instead_of_recreating(self):
        self.env["STUB_ALL"] = "nullexpert-postgres-dev\\nnullexpert-postgres-test\\n"
        self.env["STUB_RUNNING"] = "nullexpert-postgres-test\\n"
        result = self.run_script("dev_postgres.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        log = self.recorded()
        self.assertIn("start nullexpert-postgres-dev", log)
        self.assertNotIn("start nullexpert-postgres-test", log)
        self.assertNotIn("run ", log)
        self.assertIn("nullexpert-postgres-test is already running", result.stdout)

    def test_refuses_when_port_is_busy(self):
        self.env["STUB_BUSY_PORT"] = "7777"
        result = self.run_script("dev_postgres.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Port 7777 is already in use", result.stderr)
        self.assertNotIn("nullexpert-postgres-dev ", "\n".join(
            l for l in self.recorded().splitlines() if l.startswith("run")))

    def test_dev_port_is_configurable(self):
        self.env["NULLEXPERT_DEV_PG_PORT"] = "7790"
        self.run_script("dev_postgres.sh")
        self.assertIn("127.0.0.1:7790:5432", self.recorded())


if __name__ == "__main__":
    unittest.main()


class DevPostgresFailureTests(DevScriptCase):
    def test_a_failed_start_of_an_existing_container_fails_the_script(self):
        self.env["STUB_ALL"] = "nullexpert-postgres-dev\\nnullexpert-postgres-test\\n"
        self.env["STUB_START_EXIT"] = "1"
        result = self.run_script("dev_postgres.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Could not start nullexpert-postgres-dev", result.stderr)


# A base interpreter stub: answers the version gate with $1's verdict and, for
# "-m venv [--clear] DIR", records the call and writes a working DIR/bin/python.
BASE_PY = """#!/bin/sh
printf '%s %s\\n' "$(basename "$0")" "$*" >> "$STUB_LOG"
case "$*" in
  *version_info*) exit {gate} ;;
  "-m venv"*)
    for last in "$@"; do :; done
    mkdir -p "$last/bin"
    cat > "$last/bin/python" <<'STUB'
#!/bin/sh
echo "venvpy $*" >> "$STUB_LOG"
exit 0
STUB
    chmod +x "$last/bin/python" ;;
esac
exit 0
"""


class InstallTests(DevScriptCase):
    def setUp(self):
        super().setUp()
        (self.root / "frontend").mkdir()
        self.bin = Path(self.env["PATH"].split(":")[0])
        make_exe(self.bin / "npm", "#!/bin/sh\nprintf 'npm %s\\n' \"$*\" >> \"$STUB_LOG\"\n")
        for name in ("python3.12", "python3.11", "python3.10", "python3.9"):
            make_exe(self.bin / name, "#!/bin/sh\nexit 127\n")
        self.venv = self.root / ".venv"

    def base(self, name, ok):
        make_exe(self.bin / name, BASE_PY.replace("{gate}", "0" if ok else "1"))

    def test_skips_an_interpreter_below_the_minimum(self):
        self.base("python3.13", ok=False)
        self.base("python3", ok=True)
        result = self.run_script("nullexpert.sh", "install")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("python3 -m venv", self.recorded())
        self.assertNotIn("python3.13 -m venv", self.recorded())
        self.assertIn("psycopg[binary]", self.recorded())

    def test_rebuilds_a_venv_whose_python_no_longer_runs(self):
        self.base("python3.13", ok=True)
        make_exe(self.venv / "bin" / "python", "#!/bin/sh\nexit 1\n")
        result = self.run_script("nullexpert.sh", "install")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("rebuilding", result.stdout + result.stderr)
        self.assertIn("python3.13 -m venv --clear %s" % self.venv, self.recorded())

    def test_keeps_a_working_venv(self):
        self.base("python3.13", ok=True)
        make_exe(self.venv / "bin" / "python", "#!/bin/sh\nprintf 'venvpy %s\\n' \"$*\" >> \"$STUB_LOG\"\nexit 0\n")
        result = self.run_script("nullexpert.sh", "install")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("-m venv", self.recorded())
        self.assertIn("venvpy -m pip install", self.recorded())


class ConfigDefaultsTests(unittest.TestCase):
    def test_example_config_matches_the_built_in_defaults(self):
        from src.config import DEFAULT_POSTGRES_APP_DSN, DEFAULT_POSTGRES_DSN, parse_simple_yaml
        example = Path(__file__).resolve().parent.parent / "config" / "config.example.yaml"
        storage = parse_simple_yaml(example.read_text())["storage"]
        self.assertEqual(storage["postgres_dsn"], DEFAULT_POSTGRES_DSN)
        self.assertEqual(storage["postgres_app_dsn"], DEFAULT_POSTGRES_APP_DSN)
        self.assertIn("127.0.0.1:7777", DEFAULT_POSTGRES_DSN)

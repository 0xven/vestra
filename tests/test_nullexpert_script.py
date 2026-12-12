import shlex
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "nullexpert.sh"


class LifecycleScriptTests(unittest.TestCase):
    def test_readiness_wait_does_not_require_an_immediate_command_marker_match(self):
        """A child may still look like its parent shell immediately after fork."""
        with tempfile.TemporaryDirectory() as run_dir:
            scenario = textwrap.dedent(
                """
                set -e
                source {script}
                RUN_DIR={run_dir}
                START_TIMEOUT=3
                mkdir -p "$RUN_DIR"

                sleep 10 &
                fake_pid=$!
                trap 'kill "$fake_pid" 2>/dev/null || true' EXIT
                printf '%s\n' "$fake_pid" > "$(pid_file api)"
                printf '%s\n' 'src.dashboard.app' > "$(marker_file api)"

                marker_checks=0
                http_ok() {{ return 0; }}
                pid_matches_service() {{
                  marker_checks=$((marker_checks + 1))
                  [ "$marker_checks" -ge 2 ]
                }}
                listener_owned_by_service() {{ return 0; }}

                wait_for_service api "$fake_pid"
                [ "$marker_checks" -eq 2 ]
                """
            ).format(
                script=shlex.quote(str(SCRIPT)),
                run_dir=shlex.quote(run_dir),
            )
            result = subprocess.run(
                ["bash", "-c", scenario],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_readiness_wait_distinguishes_an_early_child_exit(self):
        with tempfile.TemporaryDirectory() as run_dir:
            scenario = textwrap.dedent(
                """
                set -e
                source {script}
                RUN_DIR={run_dir}
                START_TIMEOUT=3
                mkdir -p "$RUN_DIR"

                sleep 0 &
                fake_pid=$!
                wait "$fake_pid"

                # A response from some other listener must not make a dead
                # launched child look ready.
                http_ok() {{ return 0; }}

                status=0
                wait_for_service api "$fake_pid" || status=$?
                [ "$status" -eq 2 ]
                """
            ).format(
                script=shlex.quote(str(SCRIPT)),
                run_dir=shlex.quote(run_dir),
            )
            result = subprocess.run(
                ["bash", "-c", scenario],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_readiness_rejects_health_from_a_different_process(self):
        with tempfile.TemporaryDirectory() as run_dir:
            scenario = textwrap.dedent(
                """
                set -e
                source {script}
                RUN_DIR={run_dir}
                START_TIMEOUT=1
                mkdir -p "$RUN_DIR"

                sleep 10 &
                fake_pid=$!
                trap 'kill "$fake_pid" 2>/dev/null || true' EXIT
                http_ok() {{ return 0; }}
                pid_matches_service() {{ return 0; }}
                listener_owned_by_service() {{ return 1; }}

                status=0
                wait_for_service api "$fake_pid" || status=$?
                [ "$status" -eq 1 ]
                """
            ).format(
                script=shlex.quote(str(SCRIPT)),
                run_dir=shlex.quote(run_dir),
            )
            result = subprocess.run(
                ["bash", "-c", scenario],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_stop_failure_is_reported_and_aborts_restart(self):
        with tempfile.TemporaryDirectory() as run_dir:
            scenario = textwrap.dedent(
                """
                set -e
                source {script}
                RUN_DIR={run_dir}
                LOG_DIR="$RUN_DIR/logs"
                MODE_FILE="$RUN_DIR/mode"
                stop_calls=0
                start_calls=0

                tracked_services() {{ printf '%s\n' api; }}
                stop_service() {{ stop_calls=$((stop_calls + 1)); return 1; }}
                cmd_start() {{ start_calls=$((start_calls + 1)); }}

                status=0
                cmd_stop >/dev/null 2>&1 || status=$?
                [ "$status" -eq 1 ]
                [ "$stop_calls" -eq 1 ]

                stop_calls=0
                status=0
                cmd_restart dev >/dev/null 2>&1 || status=$?
                [ "$status" -eq 1 ]
                [ "$stop_calls" -eq 1 ]
                [ "$start_calls" -eq 0 ]
                """
            ).format(
                script=shlex.quote(str(SCRIPT)),
                run_dir=shlex.quote(run_dir),
            )
            result = subprocess.run(
                ["bash", "-c", scenario],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_invalid_service_selection_cannot_partially_stop_the_stack(self):
        with tempfile.TemporaryDirectory() as run_dir:
            sentinel = Path(run_dir) / "stopped"
            scenario = textwrap.dedent(
                """
                source {script}
                RUN_DIR={run_dir}
                stop_service() {{ touch {sentinel}; }}
                cmd_stop api typo
                """
            ).format(
                script=shlex.quote(str(SCRIPT)),
                run_dir=shlex.quote(run_dir),
                sentinel=shlex.quote(str(sentinel)),
            )
            result = subprocess.run(
                ["bash", "-c", scenario],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(sentinel.exists(), result.stdout + result.stderr)

    def test_invalid_restart_mode_is_rejected_before_stop(self):
        with tempfile.TemporaryDirectory() as run_dir:
            sentinel = Path(run_dir) / "stopped"
            scenario = textwrap.dedent(
                """
                source {script}
                RUN_DIR={run_dir}
                tracked_services() {{ printf '%s\n' api; }}
                stop_service() {{ touch {sentinel}; }}
                cmd_restart typo
                """
            ).format(
                script=shlex.quote(str(SCRIPT)),
                run_dir=shlex.quote(run_dir),
                sentinel=shlex.quote(str(sentinel)),
            )
            result = subprocess.run(
                ["bash", "-c", scenario],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(sentinel.exists(), result.stdout + result.stderr)

    def test_sourcing_the_script_has_no_lifecycle_side_effects(self):
        result = subprocess.run(
            ["bash", "-c", f"source {shlex.quote(str(SCRIPT))}"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")

    def test_api_command_uses_unbuffered_python_output(self):
        scenario = textwrap.dedent(
            """
            set -e
            source {script}
            PYTHON=python3
            argv=()
            while IFS= read -r argument; do argv+=("$argument"); done < <(svc_argv api)
            [ "${{argv[0]}}" = python3 ]
            [ "${{argv[1]}}" = -u ]
            [ "${{argv[2]}}" = -m ]
            [ "${{argv[3]}}" = src.dashboard.app ]
            """
        ).format(script=shlex.quote(str(SCRIPT)))
        result = subprocess.run(
            ["bash", "-c", scenario],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_api_failure_prevents_web_start(self):
        with tempfile.TemporaryDirectory() as run_dir:
            scenario = textwrap.dedent(
                """
                set -e
                source {script}
                RUN_DIR={run_dir}
                LOG_DIR="$RUN_DIR/logs"
                MODE_FILE="$RUN_DIR/mode"
                calls=''

                svc_state() {{ printf stopped; }}
                start_service() {{
                  LAST_START_CREATED=0
                  calls="${{calls}}$1 "
                  [ "$1" != api ]
                }}

                status=0
                cmd_start dev >/dev/null 2>&1 || status=$?
                [ "$status" -eq 1 ]
                [ "$calls" = 'api ' ]
                [ ! -e "$MODE_FILE" ]
                """
            ).format(
                script=shlex.quote(str(SCRIPT)),
                run_dir=shlex.quote(run_dir),
            )
            result = subprocess.run(
                ["bash", "-c", scenario],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_later_failure_rolls_back_only_the_new_service(self):
        with tempfile.TemporaryDirectory() as run_dir:
            scenario = textwrap.dedent(
                """
                set -e
                source {script}
                RUN_DIR={run_dir}
                LOG_DIR="$RUN_DIR/logs"
                MODE_FILE="$RUN_DIR/mode"
                calls=''
                stopped=''

                svc_state() {{ printf stopped; }}
                start_service() {{
                  calls="${{calls}}$1 "
                  if [ "$1" = api ]; then
                    LAST_START_CREATED=1
                    return 0
                  fi
                  LAST_START_CREATED=0
                  return 1
                }}
                stop_service() {{ stopped="${{stopped}}$1 "; }}

                status=0
                cmd_start dev >/dev/null 2>&1 || status=$?
                [ "$status" -eq 1 ]
                [ "$calls" = 'api web ' ]
                [ "$stopped" = 'api ' ]
                [ ! -e "$MODE_FILE" ]
                """
            ).format(
                script=shlex.quote(str(SCRIPT)),
                run_dir=shlex.quote(run_dir),
            )
            result = subprocess.run(
                ["bash", "-c", scenario],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_failed_start_cleanup_stops_child_and_clears_its_pid_files(self):
        with tempfile.TemporaryDirectory() as run_dir:
            scenario = textwrap.dedent(
                """
                set -e
                source {script}
                RUN_DIR={run_dir}
                STOP_TIMEOUT=1
                mkdir -p "$RUN_DIR"

                fake_pid=''
                child_pid=''
                trap 'kill -KILL "$fake_pid" "$child_pid" 2>/dev/null || true' EXIT
                set -m
                (
                  trap 'exit 0' TERM
                  ( trap '' TERM; exec sleep 10 ) &
                  child_pid=$!
                  printf '%s\n' "$child_pid" > "$RUN_DIR/child.pid"
                  wait
                ) &
                fake_pid=$!
                set +m
                while [ ! -s "$RUN_DIR/child.pid" ]; do sleep 0.1; done
                child_pid=$(cat "$RUN_DIR/child.pid")
                fake_pgid=$(ps -o pgid= -p "$fake_pid" | tr -d ' ')
                child_pgid=$(ps -o pgid= -p "$child_pid" | tr -d ' ')
                [ "$fake_pgid" = "$fake_pid" ]
                [ "$child_pgid" = "$fake_pgid" ]
                printf '%s\n' "$fake_pid" > "$(pid_file api)"
                printf '%s\n' 'src.dashboard.app' > "$(marker_file api)"

                cleanup_failed_start api "$fake_pid" "$fake_pgid"
                ! kill -0 "$fake_pid" 2>/dev/null
                ! kill -0 "$child_pid" 2>/dev/null
                [ ! -e "$(pid_file api)" ]
                [ ! -e "$(marker_file api)" ]
                """
            ).format(
                script=shlex.quote(str(SCRIPT)),
                run_dir=shlex.quote(run_dir),
            )
            result = subprocess.run(
                ["bash", "-c", scenario],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def _run_verify(self, fail_on):
        """Run cmd_verify against stub tools; return the result and npm calls."""
        with tempfile.TemporaryDirectory() as root:
            root_path = Path(root)
            (root_path / "frontend").mkdir()
            (root_path / "scripts").mkdir()
            context_check = root_path / "scripts" / "check_ai_context.sh"
            context_check.write_text("#!/bin/sh\nexit 0\n")
            context_check.chmod(0o755)
            calls = root_path / "npm_calls"
            scenario = textwrap.dedent(
                """
                source {script}
                ROOT={root}
                PYTHON=fake_python
                NPM=fake_npm
                fake_python() {{ return 0; }}
                fake_npm() {{
                  printf '%s\\n' "$*" >> {calls}
                  [ "$*" != {fail_on} ]
                }}
                cmd_verify
                """
            ).format(
                script=shlex.quote(str(SCRIPT)),
                root=shlex.quote(root),
                calls=shlex.quote(str(calls)),
                fail_on=shlex.quote(fail_on),
            )
            result = subprocess.run(
                ["bash", "-c", scenario],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            recorded = calls.read_text().splitlines() if calls.exists() else []
        return result, recorded

    def test_verify_checks_the_bundle_budget_right_after_the_build(self):
        result, calls = self._run_verify(fail_on="run budget")

        output = result.stdout + result.stderr
        self.assertEqual(calls, ["run typecheck", "test", "run build", "run budget"], output)
        self.assertEqual(result.returncode, 1, output)
        self.assertIn("1 verification step(s) failed", output)

    def test_verify_skips_the_bundle_budget_when_the_build_fails(self):
        result, calls = self._run_verify(fail_on="run build")

        output = result.stdout + result.stderr
        self.assertEqual(calls, ["run typecheck", "test", "run build"], output)
        self.assertEqual(result.returncode, 1, output)
        self.assertIn("Skipping the bundle budget", output)
        self.assertIn("1 verification step(s) failed", output)


if __name__ == "__main__":
    unittest.main()

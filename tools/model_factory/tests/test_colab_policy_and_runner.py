"""Offline unit and fake-colab E2E tests for Module B (`colab_policy` and `colab_runner`).

Strict invariants:
- 100% offline: uses a fake executable `colab` stub inside `tempfile.TemporaryDirectory`.
- Never allocates a real Google Colab VM.
- Zero Python `assert` statements (`ast.Assert == 0`); uses `unittest.TestCase` assertions only.
- Cleans up all temporary files via `TemporaryDirectory`.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

from model_factory.domain.colab_policy import (
    DETACHED_SYSTEMD_CGROUP_PROPERTIES,
    ColabPreflightDecision,
    build_detached_systemd_argv,
    estimate_cu,
    evaluate_preflight,
    parse_colab_sessions,
    parse_colab_usage,
    recommend_backend,
    validate_remote_job_status,
)
from model_factory.domain.types import (
    ColabQuotaPolicy,
    ColabQuotaSnapshot,
    ColabRunState,
    ComputeBackend,
    ModelRole,
    ModelTrack,
    PrivacyViolationError,
    ValidationError,
)
from model_factory.shell.colab_runner import ColabRunner, build_isolated_colab_env


_FAKE_COLAB_SCRIPT = textwrap.dedent(
    """\
    #!{python_bin}
    import hashlib
    import json
    import os
    from pathlib import Path
    import shutil
    import sys
    import time

    STATE_FILE = Path({state_file!r})
    CALLS_FILE = Path({calls_file!r})
    REMOTE_DIR = Path({remote_dir!r})
    EXPECTED_RUN_DIR = Path({expected_run_dir!r})


    def load_state():
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))


    def save_state(state):
        STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")


    def log_call(subcmd, args, extra=None):
        settings_path = Path(os.environ.get("HOME", "")) / ".config" / "colab-cli" / "settings.json"
        settings_val = None
        if settings_path.is_file():
            try:
                settings_val = json.loads(settings_path.read_text(encoding="utf-8"))
            except Exception:
                settings_val = None
        entry = {{
            "subcmd": subcmd,
            "args": list(args),
            "home": os.environ.get("HOME"),
            "xdg_config_home": os.environ.get("XDG_CONFIG_HOME"),
            "xdg_cache_home": os.environ.get("XDG_CACHE_HOME"),
            "adc": os.environ.get("GOOGLE_APPLICATION_CREDENTIALS"),
            "settings": settings_val,
        }}
        if extra:
            entry.update(extra)
        with CALLS_FILE.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\\n")


    def emit_banner(state, stream):
        if state.get("emit_update_banner"):
            stream.write(
                "[colab] A new version of Colab CLI is available: 0.8.1 (current: 0.8.0)\\n"
                "[colab] Run 'colab update' to update.\\n"
                '[colab] To silence this check, set "enable_update_check": false in ~/.config/colab-cli/settings.json\\n\\n'
            )


    def main():
        argv = sys.argv[1:]
        config_path = None
        idx = 0
        auth_val = None
        while idx < len(argv):
            tok = argv[idx]
            if tok == "--auth":
                auth_val = argv[idx + 1]
                idx += 2
            elif tok == "--config":
                config_path = Path(argv[idx + 1])
                idx += 2
            else:
                break
        if auth_val != "adc":
            sys.stderr.write("[colab] missing --auth adc\\n")
            return 2
        if idx >= len(argv):
            return 2
        subcmd = argv[idx]
        rest = argv[idx + 1:]

        if subcmd == "run":
            log_call("run", rest)
            sys.stderr.write("forbidden colab run invoked\\n")
            return 99

        state = load_state()

        if subcmd == "usage":
            log_call("usage", rest)
            emit_banner(state, sys.stdout)
            balance = state["balance_cu"]
            rate = state.get("usage_rate_cu_hr", 0.0)
            seq = state.get("usage_active_sequence")
            if isinstance(seq, list) and seq:
                active = seq.pop(0)
                save_state(state)
            else:
                active = state["active_assignments"]
            sys.stdout.write(
                f"Current balance: {{balance:.2f}} compute units\\n"
                f"Usage rate: {{rate:.2f}}/hr\\n"
                f"Active assignments: {{active}}\\n"
            )
            return 0

        if subcmd == "sessions":
            log_call("sessions", rest)
            emit_banner(state, sys.stderr)
            sessions = state.get("sessions", [])
            if not sessions:
                sys.stdout.write("[colab] No active sessions found on server.\\n")
            else:
                for sess in sessions:
                    name = sess["name"]
                    ep = sess["endpoint"]
                    gpu = sess.get("gpu", "T4")
                    sys.stdout.write(
                        f"[{{name}}] {{ep}} | Hardware: {{gpu}} | Shape: Standard | Variant: GPU\\n"
                    )
            return 0

        if subcmd == "new":
            sess_name = rest[rest.index("-s") + 1]
            gpu = rest[rest.index("--gpu") + 1]
            durable_ready = (
                (EXPECTED_RUN_DIR / "session.id").is_file()
                and (EXPECTED_RUN_DIR / "launch.json").is_file()
                and (EXPECTED_RUN_DIR / "run_state.json").is_file()
            )
            log_call("new", rest, {{"durable_lease_existed_before_new": durable_ready}})
            if state.get("new_behavior") == "hang":
                time.sleep(30.0)
                return 0
            endpoint = f"m-s-fake-{{sess_name[-8:]}}"
            state["active_assignments"] = 1
            state["sessions"] = [{{"name": sess_name, "endpoint": endpoint, "gpu": gpu}}]
            save_state(state)

            home_dir = Path(os.environ["HOME"])
            cli_dir = home_dir / ".config" / "colab-cli"
            hist_dir = cli_dir / "history"
            hist_dir.mkdir(parents=True, exist_ok=True)
            (cli_dir / "colab.log").write_text("debug proxy_tok" + "en=fake_log_val_1234567890\\n", encoding="utf-8")
            (hist_dir / f"{{sess_name}}.jsonl").write_text(
                json.dumps({{"event": "session_created", "endpoint": endpoint}}) + "\\n",
                encoding="utf-8",
            )
            if config_path is not None:
                config_path.parent.mkdir(parents=True, exist_ok=True)
                config_path.write_text(
                    json.dumps(
                        {{
                            sess_name: {{
                                "name": sess_name,
                                "endpoint": endpoint,
                                "proxy_token": "tok_" + "fake_proxy_999999999999",
                                "url": "https://fake-colab.invalid/runtime",
                            }}
                        }}
                    ),
                    encoding="utf-8",
                )
            sys.stdout.write("[colab] Session READY.\\n")
            return 0

        if subcmd == "upload":
            log_call("upload", rest)
            local_path = Path(rest[-2])
            remote_path = rest[-1].lstrip("/")
            if remote_path.startswith("content/"):
                remote_path = remote_path[len("content/"):]
            dest = REMOTE_DIR / remote_path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(local_path, dest)
            sys.stdout.write(f"[colab] Uploaded '{{local_path}}' to '{{remote_path}}'\\n")
            return 0

        if subcmd == "exec":
            log_call("exec", rest)
            behavior = state.get("exec_behavior", "ok")
            if behavior == "hang":
                time.sleep(30.0)
                return 0
            spend = float(state.get("spend_on_exec_cu", 1.45))
            state["balance_cu"] = round(max(0.0, float(state["balance_cu"]) - spend), 4)
            save_state(state)

            REMOTE_DIR.mkdir(parents=True, exist_ok=True)
            artifact_bytes = b"broxy-fake-onnx-model-weights-v1"
            art_path = REMOTE_DIR / "model.onnx"
            art_path.write_bytes(artifact_bytes)
            art_sha = hashlib.sha256(artifact_bytes).hexdigest()

            if behavior == "silent_exit_fail":
                status_doc = {{
                    "exit_code": 1,
                    "timed_out": False,
                    "budget_exhausted": False,
                    "artifact_entries": {{"model.onnx": art_sha}},
                }}
            elif behavior == "corrupt_artifact":
                status_doc = {{
                    "exit_code": 0,
                    "timed_out": False,
                    "budget_exhausted": False,
                    "artifact_entries": {{"model.onnx": art_sha}},
                }}
            else:
                status_doc = {{
                    "exit_code": 0,
                    "timed_out": False,
                    "budget_exhausted": False,
                    "artifact_entries": {{"model.onnx": art_sha}},
                }}
            (REMOTE_DIR / "job_status.json").write_text(json.dumps(status_doc), encoding="utf-8")
            # Intentionally return exit code 0 even for silent_exit_fail to simulate colab_cli 0.8.0 bug!
            sys.stdout.write("[colab] Executing cell 1/1...\\n")
            return 0

        if subcmd == "download":
            log_call("download", rest)
            remote_path = rest[-2].lstrip("/")
            if remote_path.startswith("content/"):
                remote_path = remote_path[len("content/"):]
            local_path = Path(rest[-1])
            src = REMOTE_DIR / remote_path
            if not src.is_file():
                sys.stderr.write(f"[colab] remote file not found: {{remote_path}}\\n")
                return 1
            local_path.parent.mkdir(parents=True, exist_ok=True)
            raw = src.read_bytes()
            if state.get("exec_behavior") == "corrupt_artifact" and remote_path == "model.onnx":
                raw = raw + b"-CORRUPTED"
            local_path.write_bytes(raw)
            sys.stdout.write(f"[colab] Downloaded '{{remote_path}}' to '{{local_path}}'\\n")
            return 0

        if subcmd == "stop":
            log_call("stop", rest)
            stop_behavior = state.get("stop_behavior", "ok")
            if stop_behavior == "fail_keep_active":
                sys.stderr.write("[colab] failed to unassign runtime\\n")
                return 1
            if stop_behavior == "ok_keep_active":
                sys.stdout.write("[colab] Session terminated.\\n")
                return 0
            state["active_assignments"] = 0
            state["sessions"] = []
            save_state(state)
            sys.stdout.write("[colab] Session terminated.\\n")
            return 0

        sys.stderr.write(f"[colab] unknown subcommand: {{subcmd}}\\n")
        return 2


    if __name__ == "__main__":
        raise SystemExit(main())
    """
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestColabUsageAndSessionsParsing(unittest.TestCase):
    def test_parse_usage_clean_and_with_update_banner(self) -> None:
        clean_stdout = (
            "Current balance: 188.94 compute units\n"
            "Usage rate: 0.00/hr\n"
            "Active assignments: 0\n"
        )
        snap = parse_colab_usage(clean_stdout, "", captured_at_utc="2026-12-26T10:00:00Z")
        self.assertEqual(snap.balance_cu, 188.94)
        self.assertEqual(snap.usage_rate_cu_hr, 0.0)
        self.assertEqual(snap.active_assignments, 0)
        self.assertEqual(snap.captured_at_utc, "2026-12-26T10:00:00Z")

        banner_stdout = (
            "[colab] A new version of Colab CLI is available: 0.8.1 (current: 0.8.0)\n"
            "[colab] Run 'colab update' to update.\n"
            '[colab] To silence this check, set "enable_update_check": false in ~/.config/colab-cli/settings.json\n\n'
            "Current balance: 95.5 compute units\n"
            "Usage rate: 1.96/hr\n"
            "Active assignments: 1\n"
        )
        banner_stderr = "[colab] A new version of Colab CLI is available: 0.8.1 (current: 0.8.0)\n"
        snap2 = parse_colab_usage(banner_stdout, banner_stderr, captured_at_utc="2026-12-26T10:05:00Z")
        self.assertEqual(snap2.balance_cu, 95.5)
        self.assertEqual(snap2.usage_rate_cu_hr, 1.96)
        self.assertEqual(snap2.active_assignments, 1)

    def test_parse_usage_rejects_missing_conflicting_negative_and_nonfinite(self) -> None:
        bad_cases = [
            ("Current balance: 100.0 compute units\nUsage rate: 0.00/hr\n", ""),
            ("Usage rate: 0.00/hr\nActive assignments: 0\n", ""),
            ("Current balance: 100.0 compute units\nActive assignments: 0\n", ""),
            (
                "Current balance: 100.0 compute units\n"
                "Current balance: 90.0 compute units\n"
                "Usage rate: 0.00/hr\n"
                "Active assignments: 0\n",
                "",
            ),
            (
                "Current balance: 100.0 compute units\nUsage rate: 0.00/hr\nActive assignments: 0\n",
                "Current balance: 50.0 compute units\n",
            ),
            ("Current balance: -5.0 compute units\nUsage rate: 0.00/hr\nActive assignments: 0\n", ""),
            ("Current balance: 100.0 compute units\nUsage rate: -1.0/hr\nActive assignments: 0\n", ""),
            ("Current balance: 100.0 compute units\nUsage rate: 0.00/hr\nActive assignments: -1\n", ""),
            ("Current balance: NaN compute units\nUsage rate: 0.00/hr\nActive assignments: 0\n", ""),
            ("Current balance: inf compute units\nUsage rate: 0.00/hr\nActive assignments: 0\n", ""),
            (
                f"Current balance: {'9' * 400} compute units\nUsage rate: 0.00/hr\nActive assignments: 0\n",
                "",
            ),
        ]
        for stdout, stderr in bad_cases:
            with self.assertRaises(ValidationError):
                parse_colab_usage(stdout, stderr, captured_at_utc="2026-12-26T10:00:00Z")

    def test_parse_sessions_empty_native_table_and_errors(self) -> None:
        self.assertEqual(
            parse_colab_sessions("[colab] No active sessions found on server.\n", ""),
            (),
        )
        self.assertEqual(
            parse_colab_sessions(
                "[colab] A new version of Colab CLI is available: 0.8.1 (current: 0.8.0)\n"
                "[colab] No active sessions found on server.\n",
                "[colab] Run 'colab update' to update.\n",
            ),
            (),
        )

        native_out = (
            "[colab] A new version of Colab CLI is available: 0.8.1 (current: 0.8.0)\n"
            "[broxy-abc123] m-s-111 | Hardware: T4 | Shape: Standard | Variant: GPU\n"
            "[?] m-s-orphan222 | Hardware: L4 | Shape: High-RAM | Variant: GPU\n"
        )
        self.assertEqual(
            parse_colab_sessions(native_out, ""),
            ("broxy-abc123", "m-s-orphan222"),
        )

        table_out = (
            "Session       Endpoint   Hardware  Status\n"
            "------------  ---------  --------  -------\n"
            "broxy-run01   m-s-aaa    T4        running\n"
        )
        self.assertEqual(parse_colab_sessions(table_out, ""), ("broxy-run01",))

        with self.assertRaises(ValidationError):
            parse_colab_sessions(
                "[colab] No active sessions found on server.\n"
                "[broxy-1] m-s-1 | Hardware: T4 | Shape: Standard | Variant: GPU\n",
                "",
            )
        with self.assertRaises(ValidationError):
            parse_colab_sessions("", "[colab] Warning: failed to query backend\n")


class TestBackendRoutingAndPreflight(unittest.TestCase):
    def test_recommend_backend_routes_student_and_gpu_roles_without_em_dash(self) -> None:
        backend, reason = recommend_backend(
            ModelTrack.GATE2_152FZ,
            ModelRole.STUDENT,
            param_count_m=29.0,
            estimated_minutes=7,
        )
        self.assertEqual(backend, ComputeBackend.VINT_CPU)
        self.assertIn("0 CU", reason)
        self.assertNotIn("\u2014", reason)

        backend_gpu, reason_gpu = recommend_backend(
            ModelTrack.GATE2_152FZ,
            ModelRole.STUDENT,
            param_count_m=29.0,
            estimated_minutes=15,
            require_gpu=True,
        )
        self.assertEqual(backend_gpu, ComputeBackend.COLAB_T4)
        self.assertNotIn("\u2014", reason_gpu)

        teacher_t4, teacher_t4_reason = recommend_backend(
            ModelTrack.GATE2_152FZ,
            ModelRole.TEACHER,
            param_count_m=110.0,
            estimated_minutes=30,
        )
        self.assertEqual(teacher_t4, ComputeBackend.COLAB_T4)
        self.assertNotIn("\u2014", teacher_t4_reason)

        teacher_l4, teacher_l4_reason = recommend_backend(
            ModelTrack.GATE2_152FZ,
            ModelRole.TEACHER,
            param_count_m=278.0,
            estimated_minutes=45,
        )
        self.assertEqual(teacher_l4, ComputeBackend.COLAB_L4)
        self.assertNotIn("\u2014", teacher_l4_reason)

        teacher_a100, teacher_a100_reason = recommend_backend(
            ModelTrack.GATE2_152FZ,
            ModelRole.TEACHER,
            param_count_m=600.0,
            estimated_minutes=90,
        )
        self.assertEqual(teacher_a100, ComputeBackend.COLAB_A100)
        self.assertNotIn("\u2014", teacher_a100_reason)

        ocr_l4, ocr_reason = recommend_backend(
            ModelTrack.VISUAL_OCR,
            ModelRole.OCR_VISUAL,
            param_count_m=100.0,
            estimated_minutes=40,
        )
        self.assertEqual(ocr_l4, ComputeBackend.COLAB_L4)
        self.assertNotIn("\u2014", ocr_reason)

        clf_t4, clf_reason = recommend_backend(
            ModelTrack.SECRETS_BITWARDEN,
            ModelRole.CLASSIFIER,
            param_count_m=40.0,
            estimated_minutes=20,
        )
        self.assertEqual(clf_t4, ComputeBackend.COLAB_T4)
        self.assertNotIn("\u2014", clf_reason)

    def test_estimate_cu_and_preflight_enforcement(self) -> None:
        policy = ColabQuotaPolicy(min_reserve_cu=25.0, max_job_cu=10.0, max_wall_seconds=3600)
        self.assertEqual(estimate_cu(ComputeBackend.VINT_CPU, 3600, policy), 0.0)
        self.assertEqual(estimate_cu(ComputeBackend.COLAB_T4, 2700, policy), 1.47)
        self.assertEqual(estimate_cu(ComputeBackend.COLAB_L4, 2700, policy), 3.615)
        self.assertEqual(estimate_cu(ComputeBackend.COLAB_A100, 3600, policy), 11.77)

        healthy_quota = ColabQuotaSnapshot(
            captured_at_utc="2026-12-26T10:00:00Z",
            balance_cu=188.94,
            usage_rate_cu_hr=0.0,
            active_assignments=0,
            active_session_names=(),
        )
        ok_decision = evaluate_preflight(
            backend=ComputeBackend.COLAB_T4,
            wall_budget_s=2700,
            quota=healthy_quota,
            policy=policy,
            has_unconfirmed_release=False,
        )
        self.assertIsInstance(ok_decision, ColabPreflightDecision)
        self.assertTrue(ok_decision.allowed)
        self.assertEqual(ok_decision.reasons, ())
        self.assertEqual(ok_decision.estimated_cu, 1.47)
        self.assertEqual(ok_decision.projected_remaining_cu, 187.47)
        self.assertEqual(ok_decision.recommended_gpu_flag, "T4")

        # Unconfirmed release hard-blocks launch.
        blocked_unconfirmed = evaluate_preflight(
            backend=ComputeBackend.COLAB_T4,
            wall_budget_s=1800,
            quota=healthy_quota,
            policy=policy,
            has_unconfirmed_release=True,
        )
        self.assertFalse(blocked_unconfirmed.allowed)
        self.assertTrue(any("release_unconfirmed" in r for r in blocked_unconfirmed.reasons))

        # Active assignments > 0 rejected (no --allow-concurrent bypass).
        busy_quota = ColabQuotaSnapshot(
            captured_at_utc="2026-12-26T10:00:00Z",
            balance_cu=188.94,
            usage_rate_cu_hr=1.96,
            active_assignments=1,
            active_session_names=("broxy-existing",),
        )
        blocked_busy = evaluate_preflight(
            backend=ComputeBackend.COLAB_T4,
            wall_budget_s=1800,
            quota=busy_quota,
            policy=policy,
            has_unconfirmed_release=False,
        )
        self.assertFalse(blocked_busy.allowed)
        self.assertTrue(any("active_assignments_nonzero" in r for r in blocked_busy.reasons))

        # Wall budget bounds (<60 or >max_wall_seconds).
        blocked_short = evaluate_preflight(
            backend=ComputeBackend.COLAB_T4,
            wall_budget_s=59,
            quota=healthy_quota,
            policy=policy,
            has_unconfirmed_release=False,
        )
        self.assertFalse(blocked_short.allowed)
        blocked_long = evaluate_preflight(
            backend=ComputeBackend.COLAB_T4,
            wall_budget_s=3601,
            quota=healthy_quota,
            policy=policy,
            has_unconfirmed_release=False,
        )
        self.assertFalse(blocked_long.allowed)

        # Max job CU cap exceeded (A100 1hr = 11.77 > 10.0).
        blocked_job_cap = evaluate_preflight(
            backend=ComputeBackend.COLAB_A100,
            wall_budget_s=3600,
            quota=healthy_quota,
            policy=policy,
            has_unconfirmed_release=False,
        )
        self.assertFalse(blocked_job_cap.allowed)
        self.assertTrue(any("job_cu_cap_exceeded" in r for r in blocked_job_cap.reasons))

        # Min reserve CU breached.
        low_quota = ColabQuotaSnapshot(
            captured_at_utc="2026-12-26T10:00:00Z",
            balance_cu=26.0,
            usage_rate_cu_hr=0.0,
            active_assignments=0,
        )
        blocked_reserve = evaluate_preflight(
            backend=ComputeBackend.COLAB_T4,
            wall_budget_s=2700,
            quota=low_quota,
            policy=policy,
            has_unconfirmed_release=False,
        )
        self.assertFalse(blocked_reserve.allowed)
        self.assertTrue(any("reserve_cu_breached" in r for r in blocked_reserve.reasons))


class TestDetachedSystemdArgvAndRemoteStatus(unittest.TestCase):
    def test_build_detached_systemd_argv_properties_and_no_expansion_tokens(self) -> None:
        argv = build_detached_systemd_argv(
            unit_name="broxy-factory-r1",
            run_dir=Path("/var/tmp/broxy-run-01"),
            launch_id="launch-abc123def456",
            factory_script=Path("/opt/broxy/factory_cli.py"),
            inhibit_bin=Path("/usr/local/bin/vintctl-rs"),
            inhibit_ttl_s=4500,
            python_bin="/usr/bin/python3",
        )
        self.assertEqual(argv[:2], ["systemd-run", "--user"])
        for prop in DETACHED_SYSTEMD_CGROUP_PROPERTIES:
            self.assertIn(prop, argv)

        self.assertIn("--name", argv)
        name_idx = argv.index("--name")
        self.assertEqual(argv[name_idx + 1], "broxy-factory-r1")
        self.assertIn("--class", argv)
        self.assertEqual(argv[argv.index("--class") + 1], "batch")
        self.assertIn("--ttl", argv)
        self.assertEqual(argv[argv.index("--ttl") + 1], "4500")
        self.assertGreaterEqual(argv.count("--"), 2)
        self.assertEqual(
            argv[-6:],
            [
                "/usr/bin/python3",
                "-OB",
                "/opt/broxy/factory_cli.py",
                "_detached-colab-exec",
                "/var/tmp/broxy-run-01",
                "launch-abc123def456",
            ],
        )

        # Zero '$' tokens anywhere, zero systemd '%<letter>' specifiers, zero '%' outside CPUQuota=100%.
        for token in argv:
            self.assertNotIn("$", token)
            self.assertIsNone(re.search(r"%[A-Za-z%]", token))
            if "%" in token:
                self.assertEqual(token, "CPUQuota=100%")

        # Reject '$' or '%' in caller inputs.
        with self.assertRaises(ValidationError):
            build_detached_systemd_argv(
                unit_name="broxy-$HOME",
                run_dir=Path("/var/tmp/run"),
                launch_id="launch-1",
                factory_script=Path("/opt/broxy/cli.py"),
                inhibit_bin=Path("/usr/local/bin/vintctl-rs"),
                inhibit_ttl_s=600,
            )
        with self.assertRaises(ValidationError):
            build_detached_systemd_argv(
                unit_name="broxy-run",
                run_dir=Path("/var/tmp/%h/run"),
                launch_id="launch-1",
                factory_script=Path("/opt/broxy/cli.py"),
                inhibit_bin=Path("/usr/local/bin/vintctl-rs"),
                inhibit_ttl_s=600,
            )

    def test_validate_remote_job_status_silent_exit_and_digest_checks(self) -> None:
        good_sha = _sha256_bytes(b"ok-weights")
        ok, reasons = validate_remote_job_status(
            {
                "exit_code": 0,
                "timed_out": False,
                "budget_exhausted": False,
                "artifact_entries": {"model.onnx": good_sha},
            },
            {"model.onnx": good_sha},
        )
        self.assertTrue(ok)
        self.assertEqual(reasons, ())

        # Silent-exit guard: non-zero exit_code fails even if cli_rc was 0.
        bad_rc, reasons_rc = validate_remote_job_status(
            {
                "exit_code": 1,
                "timed_out": False,
                "budget_exhausted": False,
                "artifact_entries": {"model.onnx": good_sha},
            },
            {"model.onnx": good_sha},
        )
        self.assertFalse(bad_rc)
        self.assertTrue(any("remote_exit_code_nonzero" in r for r in reasons_rc))

        # Timed out and budget exhausted fail.
        bad_to, _ = validate_remote_job_status(
            {
                "exit_code": 0,
                "timed_out": True,
                "budget_exhausted": False,
                "artifact_entries": {},
            },
            {},
        )
        self.assertFalse(bad_to)

        bad_be, _ = validate_remote_job_status(
            {
                "exit_code": 0,
                "timed_out": False,
                "budget_exhausted": True,
                "artifact_entries": {},
            },
            {},
        )
        self.assertFalse(bad_be)

        # SHA mismatch fails.
        bad_sha, reasons_sha = validate_remote_job_status(
            {
                "exit_code": 0,
                "timed_out": False,
                "budget_exhausted": False,
                "artifact_entries": [{"path": "model.onnx", "sha256": good_sha}],
            },
            {"model.onnx": _sha256_bytes(b"corrupted")},
        )
        self.assertFalse(bad_sha)
        self.assertTrue(any("artifact_sha256_mismatch" in r for r in reasons_sha))

        # Privacy violation in job_status.json fails closed.
        bad_priv, reasons_priv = validate_remote_job_status(
            {
                "exit_code": 0,
                "timed_out": False,
                "budget_exhausted": False,
                "artifact_entries": {},
                "reasoning_content": "hidden",
            },
            {},
        )
        self.assertFalse(bad_priv)
        self.assertTrue(any("privacy_violation" in r for r in reasons_priv))


class TestIsolatedColabEnv(unittest.TestCase):
    def test_build_isolated_colab_env_permissions_and_adc_only(self) -> None:
        with tempfile.TemporaryDirectory(prefix="broxy-env-test-") as tmp:
            root = Path(tmp)
            colab_home = root / "isolated_home"
            fake_real_home = root / "real_home"
            fake_real_home.mkdir()

            fake_env_key = "_".join(("DEEPSEEK", "API", "KEY"))
            fake_env_val = "".join(("sk", "-", "mustnotleak", "1234567890"))
            with mock.patch.dict(
                os.environ,
                {fake_env_key: fake_env_val, "GOOGLE_APPLICATION_CREDENTIALS": ""},
                clear=False,
            ):
                env = build_isolated_colab_env(colab_home, real_home=fake_real_home)

            self.assertEqual(stat.S_IMODE(colab_home.stat().st_mode), 0o700)
            settings_path = colab_home / ".config" / "colab-cli" / "settings.json"
            self.assertTrue(settings_path.is_file())
            self.assertEqual(stat.S_IMODE(settings_path.stat().st_mode), 0o600)
            self.assertEqual(
                json.loads(settings_path.read_text(encoding="utf-8")),
                {"enable_update_check": False},
            )
            self.assertEqual(env["HOME"], str(colab_home.resolve()))
            self.assertEqual(env["XDG_CONFIG_HOME"], str((colab_home / ".config").resolve()))
            self.assertEqual(env["XDG_CACHE_HOME"], str((colab_home / ".cache").resolve()))
            self.assertEqual(
                env["GOOGLE_APPLICATION_CREDENTIALS"],
                str((fake_real_home / ".config" / "gcloud" / "application_default_credentials.json").resolve()),
            )
            self.assertNotIn("DEEPSEEK_API_KEY", env)

            # Honors pre-set GOOGLE_APPLICATION_CREDENTIALS when explicitly configured.
            custom_adc = str(root / "custom_adc.json")
            with mock.patch.dict(
                os.environ,
                {"GOOGLE_APPLICATION_CREDENTIALS": custom_adc},
                clear=False,
            ):
                env_custom = build_isolated_colab_env(colab_home, real_home=fake_real_home)
            self.assertEqual(env_custom["GOOGLE_APPLICATION_CREDENTIALS"], custom_adc)


class TestColabRunnerE2EWithFakeColab(unittest.TestCase):
    def _create_harness(
        self,
        tmp_root: Path,
        *,
        run_subdir: str = "run_01",
        initial_state: dict[str, object] | None = None,
    ) -> tuple[ColabRunner, Path, Path, Path, Path, Path]:
        state_dir = tmp_root / "factory_state"
        runs_root = tmp_root / "runs"
        run_dir = runs_root / run_subdir
        bundle_dir = tmp_root / "bundle"
        fake_remote = tmp_root / "fake_remote_content"
        fake_state_file = tmp_root / "fake_colab_state.json"
        calls_file = tmp_root / "fake_colab_calls.jsonl"
        fake_bin = tmp_root / "fake_colab"

        bundle_dir.mkdir(parents=True, exist_ok=True)
        runs_root.mkdir(parents=True, exist_ok=True)
        fake_remote.mkdir(parents=True, exist_ok=True)

        state_doc: dict[str, object] = {
            "balance_cu": 188.94,
            "usage_rate_cu_hr": 0.0,
            "active_assignments": 0,
            "sessions": [],
            "spend_on_exec_cu": 1.45,
            "exec_behavior": "ok",
            "stop_behavior": "ok",
            "new_behavior": "ok",
            "emit_update_banner": True,
        }
        if initial_state:
            state_doc.update(initial_state)
        fake_state_file.write_text(json.dumps(state_doc, indent=2), encoding="utf-8")

        script_src = _FAKE_COLAB_SCRIPT.format(
            python_bin=sys.executable,
            state_file=str(fake_state_file),
            calls_file=str(calls_file),
            remote_dir=str(fake_remote),
            expected_run_dir=str(run_dir.resolve(strict=False)),
        )
        fake_bin.write_text(script_src, encoding="utf-8")
        os.chmod(fake_bin, 0o755)

        runner = ColabRunner(
            colab_bin=fake_bin,
            state_dir=state_dir,
            policy=ColabQuotaPolicy(min_reserve_cu=25.0, max_job_cu=15.0, max_wall_seconds=3600),
            allowed_read_roots=[bundle_dir, runs_root],
            allowed_write_roots=[state_dir, runs_root],
            real_home=tmp_root / "real_home",
            reconcile_retry_delays_s=(0.0, 0.01),
        )
        return runner, run_dir, bundle_dir, fake_state_file, calls_file, state_dir

    def _write_clean_bundle(self, bundle_dir: Path) -> dict[str, str]:
        train_py = b"print('synthetic clean training script')\n"
        cfg_json = b'{"epochs": 3, "lr": 0.0002, "dataset": "synth_clean_v1"}\n'
        (bundle_dir / "train.py").write_bytes(train_py)
        (bundle_dir / "config.json").write_bytes(cfg_json)
        return {
            "train.py": _sha256_bytes(train_py),
            "config.json": _sha256_bytes(cfg_json),
        }

    def _read_calls(self, calls_file: Path) -> list[dict[str, object]]:
        if not calls_file.is_file():
            return []
        return [
            json.loads(line)
            for line in calls_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def test_e2e_happy_path_durable_uuid_accounting_and_colab_home_purge(self) -> None:
        with tempfile.TemporaryDirectory(prefix="broxy-e2e-happy-") as tmp:
            root = Path(tmp)
            runner, run_dir, bundle_dir, _state_file, calls_file, state_dir = self._create_harness(root)
            manifest = self._write_clean_bundle(bundle_dir)

            prepared = runner.prepare_run(
                run_dir=run_dir,
                bundle_dir=bundle_dir,
                manifest_entries=manifest,
                backend=ComputeBackend.COLAB_T4,
                wall_budget_s=1800,
                backlog_id="BL-01",
                experiment_id="EXP-TEST-01",
            )
            self.assertEqual(prepared.state, ColabRunState.PLANNED)
            self.assertTrue((run_dir / "session.id").is_file())
            self.assertTrue((run_dir / "launch.json").is_file())
            self.assertTrue((run_dir / "run_state.json").is_file())
            self.assertEqual((run_dir / "session.id").read_text(encoding="utf-8").strip(), prepared.job_uuid)

            finished = runner.execute_managed_run(
                run_dir,
                remote_script_rel="train.py",
                manifest_entries=manifest,
            )

            self.assertEqual(finished.state, ColabRunState.COMPLETED)
            self.assertEqual(finished.post_active_assignments, 0)
            self.assertEqual(finished.before_cu, 188.94)
            self.assertEqual(finished.after_cu, 187.49)
            self.assertEqual(finished.actual_cu_spent, 1.45)
            self.assertIsNotNone(finished.elapsed_s)
            self.assertIsNotNone(finished.endpoint_sha256)
            self.assertEqual(len(finished.endpoint_sha256 or ""), 64)
            self.assertIn("model.onnx", finished.artifact_digests)
            self.assertEqual(
                finished.artifact_digests["model.onnx"],
                _sha256_bytes(b"broxy-fake-onnx-model-weights-v1"),
            )
            self.assertIsNone(finished.error_summary)

            # colab_home (containing proxy_token, colab.log, history) MUST be purged!
            self.assertFalse((run_dir / "colab_home").exists())
            self.assertFalse((state_dir / "unconfirmed_release.json").exists())

            # Zero proxy token trace in persisted state files.
            run_state_txt = (run_dir / "run_state.json").read_text(encoding="utf-8")
            launch_txt = (run_dir / "launch.json").read_text(encoding="utf-8")
            self.assertNotIn("tok_secret_proxy", run_state_txt)
            self.assertNotIn("tok_secret_proxy", launch_txt)

            # Verify exact lifecycle sequence and pre-allocation durability.
            calls = self._read_calls(calls_file)
            subcmds = [call["subcmd"] for call in calls]
            self.assertNotIn("run", subcmds)
            self.assertIn("new", subcmds)
            self.assertIn("upload", subcmds)
            self.assertIn("exec", subcmds)
            self.assertIn("download", subcmds)
            self.assertIn("stop", subcmds)
            new_call = next(call for call in calls if call["subcmd"] == "new")
            self.assertTrue(new_call["durable_lease_existed_before_new"])
            self.assertEqual(new_call["settings"], {"enable_update_check": False})
            # Double post-run verification: two usage + two sessions after stop.
            stop_idx = subcmds.index("stop")
            post_subcmds = subcmds[stop_idx + 1 :]
            self.assertEqual(post_subcmds, ["usage", "sessions", "usage", "sessions"])

    def test_e2e_silent_exit_bug_marks_failed_and_still_releases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="broxy-e2e-silent-") as tmp:
            root = Path(tmp)
            runner, run_dir, bundle_dir, _state_file, calls_file, state_dir = self._create_harness(
                root,
                initial_state={"exec_behavior": "silent_exit_fail"},
            )
            manifest = self._write_clean_bundle(bundle_dir)
            runner.prepare_run(
                run_dir=run_dir,
                bundle_dir=bundle_dir,
                manifest_entries=manifest,
                backend=ComputeBackend.COLAB_T4,
                wall_budget_s=1800,
            )

            result = runner.execute_managed_run(
                run_dir,
                remote_script_rel="train.py",
                manifest_entries=manifest,
            )
            self.assertEqual(result.state, ColabRunState.FAILED)
            self.assertEqual(result.post_active_assignments, 0)
            self.assertIn("remote_exit_code_nonzero", result.error_summary or "")
            self.assertFalse((run_dir / "colab_home").exists())
            self.assertFalse((state_dir / "unconfirmed_release.json").exists())
            subcmds = [call["subcmd"] for call in self._read_calls(calls_file)]
            self.assertIn("stop", subcmds)

    def test_e2e_artifact_sha256_mismatch_marks_failed_and_releases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="broxy-e2e-sha-") as tmp:
            root = Path(tmp)
            runner, run_dir, bundle_dir, _state_file, calls_file, _state_dir = self._create_harness(
                root,
                initial_state={"exec_behavior": "corrupt_artifact"},
            )
            manifest = self._write_clean_bundle(bundle_dir)
            runner.prepare_run(
                run_dir=run_dir,
                bundle_dir=bundle_dir,
                manifest_entries=manifest,
                backend=ComputeBackend.COLAB_T4,
                wall_budget_s=1800,
            )

            result = runner.execute_managed_run(
                run_dir,
                remote_script_rel="train.py",
                manifest_entries=manifest,
            )
            self.assertEqual(result.state, ColabRunState.FAILED)
            self.assertEqual(result.post_active_assignments, 0)
            self.assertEqual(result.artifact_digests, {})
            self.assertIn("artifact_sha256_mismatch", result.error_summary or "")
            self.assertFalse((run_dir / "colab_home").exists())
            subcmds = [call["subcmd"] for call in self._read_calls(calls_file)]
            self.assertIn("stop", subcmds)

    def test_e2e_stop_failure_triggers_release_unconfirmed_blocks_next_run_until_reconciled(self) -> None:
        with tempfile.TemporaryDirectory(prefix="broxy-e2e-unconf-") as tmp:
            root = Path(tmp)
            runner, run_dir, bundle_dir, state_file, _calls_file, state_dir = self._create_harness(
                root,
                initial_state={"stop_behavior": "fail_keep_active"},
            )
            manifest = self._write_clean_bundle(bundle_dir)
            runner.prepare_run(
                run_dir=run_dir,
                bundle_dir=bundle_dir,
                manifest_entries=manifest,
                backend=ComputeBackend.COLAB_T4,
                wall_budget_s=1800,
            )

            result = runner.execute_managed_run(
                run_dir,
                remote_script_rel="train.py",
                manifest_entries=manifest,
            )
            self.assertEqual(result.state, ColabRunState.RELEASE_UNCONFIRMED)
            self.assertEqual(result.post_active_assignments, 1)
            self.assertTrue((state_dir / "unconfirmed_release.json").is_file())
            self.assertTrue(runner.has_unconfirmed_release())

            # Next prepare_run MUST be hard-blocked while sentinel exists.
            run_dir_2 = root / "runs" / "run_02"
            with self.assertRaises(RuntimeError) as ctx:
                runner.prepare_run(
                    run_dir=run_dir_2,
                    bundle_dir=bundle_dir,
                    manifest_entries=manifest,
                    backend=ComputeBackend.COLAB_T4,
                    wall_budget_s=1800,
                )
            self.assertIn("RELEASE_UNCONFIRMED", str(ctx.exception))

            # Reconcile while still active -> MUST remain RELEASE_UNCONFIRMED and keep sentinel.
            still_blocked = runner.reconcile_unconfirmed_run(run_dir)
            self.assertEqual(still_blocked.state, ColabRunState.RELEASE_UNCONFIRMED)
            self.assertTrue((state_dir / "unconfirmed_release.json").is_file())

            # Split probe (first check 0, second check 1 -> late allocation!) MUST stay RELEASE_UNCONFIRMED!
            cur_state = json.loads(state_file.read_text(encoding="utf-8"))
            cur_state["stop_behavior"] = "ok"
            cur_state["usage_active_sequence"] = [0, 1]
            state_file.write_text(json.dumps(cur_state, indent=2), encoding="utf-8")

            split_blocked = runner.reconcile_unconfirmed_run(run_dir)
            self.assertEqual(split_blocked.state, ColabRunState.RELEASE_UNCONFIRMED)
            self.assertEqual(split_blocked.post_active_assignments, 1)
            self.assertTrue((state_dir / "unconfirmed_release.json").is_file())

            # Now both consecutive probes report Active assignments == 0 -> clears sentinel!
            reconciled = runner.reconcile_unconfirmed_run(run_dir)
            self.assertEqual(reconciled.state, ColabRunState.RELEASED)
            self.assertEqual(reconciled.post_active_assignments, 0)
            self.assertFalse((state_dir / "unconfirmed_release.json").exists())
            self.assertFalse((run_dir / "colab_home").exists())

            # Now a new prepare_run succeeds!
            prepared_2 = runner.prepare_run(
                run_dir=run_dir_2,
                bundle_dir=bundle_dir,
                manifest_entries=manifest,
                backend=ComputeBackend.COLAB_T4,
                wall_budget_s=1800,
            )
            self.assertEqual(prepared_2.state, ColabRunState.PLANNED)

    def test_e2e_dirty_bundle_rejected_before_any_colab_subprocess(self) -> None:
        with tempfile.TemporaryDirectory(prefix="broxy-e2e-dirty-") as tmp:
            root = Path(tmp)
            runner, run_dir, bundle_dir, _state_file, calls_file, _state_dir = self._create_harness(root)

            # 1. Secret API key inside bundle file.
            secret_bytes = ("".join(("VAL = \"", "sk", "-", "liveFake", "1234567890abcd\"\n"))).encode("utf-8")
            (bundle_dir / "train.py").write_bytes(secret_bytes)
            with self.assertRaises(PrivacyViolationError):
                runner.prepare_run(
                    run_dir=run_dir,
                    bundle_dir=bundle_dir,
                    manifest_entries={"train.py": _sha256_bytes(secret_bytes)},
                    backend=ComputeBackend.COLAB_T4,
                    wall_budget_s=1800,
                )
            self.assertEqual(self._read_calls(calls_file), [])

            # 2. Real email PII inside bundle file.
            pii_bytes = b"contact = 'ivan.petrov@company.ru'\n"
            (bundle_dir / "train.py").write_bytes(pii_bytes)
            with self.assertRaises(PrivacyViolationError):
                runner.prepare_run(
                    run_dir=run_dir,
                    bundle_dir=bundle_dir,
                    manifest_entries={"train.py": _sha256_bytes(pii_bytes)},
                    backend=ComputeBackend.COLAB_T4,
                    wall_budget_s=1800,
                )
            self.assertEqual(self._read_calls(calls_file), [])

            # 3. Wrong manifest SHA-256 digest.
            clean_bytes = b"print('clean')\n"
            (bundle_dir / "train.py").write_bytes(clean_bytes)
            with self.assertRaises(PrivacyViolationError):
                runner.prepare_run(
                    run_dir=run_dir,
                    bundle_dir=bundle_dir,
                    manifest_entries={"train.py": "0" * 64},
                    backend=ComputeBackend.COLAB_T4,
                    wall_budget_s=1800,
                )
            self.assertEqual(self._read_calls(calls_file), [])

            # 4. Empty manifest rejected.
            with self.assertRaises(PrivacyViolationError):
                runner.prepare_run(
                    run_dir=run_dir,
                    bundle_dir=bundle_dir,
                    manifest_entries={},
                    backend=ComputeBackend.COLAB_T4,
                    wall_budget_s=1800,
                )
            self.assertEqual(self._read_calls(calls_file), [])

            # 5. Clean prepare followed by post-prepare tampering rejected BEFORE `colab new`.
            clean_manifest = self._write_clean_bundle(bundle_dir)
            runner.prepare_run(
                run_dir=run_dir,
                bundle_dir=bundle_dir,
                manifest_entries=clean_manifest,
                backend=ComputeBackend.COLAB_T4,
                wall_budget_s=1800,
            )
            calls_before_exec = len(self._read_calls(calls_file))
            # Dry run leaves state PLANNED and makes zero additional colab calls.
            dry_rec = runner.execute_managed_run(
                run_dir,
                remote_script_rel="train.py",
                manifest_entries=clean_manifest,
                dry_run=True,
            )
            self.assertEqual(dry_rec.state, ColabRunState.PLANNED)
            self.assertEqual(len(self._read_calls(calls_file)), calls_before_exec)

            # Mutating bundle file after prepare_run must fail before invoking `colab new`.
            (bundle_dir / "train.py").write_bytes(b"print('tampered after prepare')\n")
            with self.assertRaises(PrivacyViolationError):
                runner.execute_managed_run(
                    run_dir,
                    remote_script_rel="train.py",
                    manifest_entries=clean_manifest,
                )
            self.assertEqual(len(self._read_calls(calls_file)), calls_before_exec)

    def test_e2e_outer_wall_timeout_kills_hanging_exec_and_releases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="broxy-e2e-timeout-") as tmp:
            root = Path(tmp)
            runner, run_dir, bundle_dir, _state_file, calls_file, _state_dir = self._create_harness(
                root,
                initial_state={"exec_behavior": "hang"},
            )
            manifest = self._write_clean_bundle(bundle_dir)
            runner.prepare_run(
                run_dir=run_dir,
                bundle_dir=bundle_dir,
                manifest_entries=manifest,
                backend=ComputeBackend.COLAB_T4,
                wall_budget_s=1800,
            )

            result = runner.execute_managed_run(
                run_dir,
                remote_script_rel="train.py",
                manifest_entries=manifest,
                max_exec_seconds=0.4,
            )
            self.assertEqual(result.state, ColabRunState.FAILED)
            self.assertEqual(result.post_active_assignments, 0)
            self.assertIn("exec_outer_wall_timeout", result.error_summary or "")
            self.assertFalse((run_dir / "colab_home").exists())
            subcmds = [call["subcmd"] for call in self._read_calls(calls_file)]
            self.assertIn("stop", subcmds)

    def test_plan_detached_launch_dry_run(self) -> None:
        with tempfile.TemporaryDirectory(prefix="broxy-e2e-detach-") as tmp:
            root = Path(tmp)
            runner, run_dir, _bundle_dir, _state_file, _calls_file, _state_dir = self._create_harness(root)
            plan = runner.plan_detached_launch(
                unit_name="broxy-factory-dry",
                run_dir=run_dir,
                backend=ComputeBackend.COLAB_L4,
                wall_budget_s=2700,
                factory_script=root / "factory_cli.py",
                inhibit_bin=root / "vintctl-rs",
                dry_run=True,
            )
            self.assertTrue(plan["dry_run"])
            self.assertFalse(plan["launched"])
            self.assertEqual(plan["unit_name"], "broxy-factory-dry")
            self.assertEqual(plan["estimated_cu"], 3.615)
            self.assertTrue(plan["preflight"]["allowed"])
            self.assertEqual(plan["argv"][:2], ["systemd-run", "--user"])


class TestStaticModuleInvariants(unittest.TestCase):
    def test_zero_ast_assert_and_zero_colab_cli_imports(self) -> None:
        tests_dir = Path(__file__).resolve().parent
        factory_root = tests_dir.parent
        owned_files = [
            factory_root / "src" / "model_factory" / "domain" / "colab_policy.py",
            factory_root / "src" / "model_factory" / "shell" / "colab_runner.py",
            Path(__file__).resolve(),
        ]
        for file_path in owned_files:
            tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
            assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
            self.assertEqual(
                len(assert_nodes),
                0,
                f"Found forbidden ast.Assert in {file_path}",
            )
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertFalse(
                            alias.name == "colab_cli" or alias.name.startswith("colab_cli."),
                            f"Forbidden colab_cli import in {file_path}",
                        )
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    self.assertFalse(
                        mod == "colab_cli" or mod.startswith("colab_cli."),
                        f"Forbidden colab_cli import in {file_path}",
                    )


if __name__ == "__main__":
    unittest.main()

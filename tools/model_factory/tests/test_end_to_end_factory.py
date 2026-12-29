"""End-to-end integration tests wiring Store + Seeder + Interpreter + ColabRunner + WebDashboard + CLI + AST audit."""

from __future__ import annotations

import ast
import hashlib
import http.client
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import threading
import unittest

from model_factory.domain import privacy_guard
from model_factory.domain.types import (
    ColabQuotaPolicy,
    ColabQuotaSnapshot,
    ColabRunState,
    ComputeBackend,
    FailureRootCause,
    Verdict,
)
from model_factory.shell.colab_runner import ColabRunner
from model_factory.shell.seed_history import build_seeded_experiments, seed_store, sync_external_sources
from model_factory.shell.store import FactoryStore
from model_factory.shell.web_server import create_dashboard_server, render_static_snapshot_html


FACTORY_ROOT = Path(__file__).resolve().parents[1]
FACTORY_CLI = FACTORY_ROOT / "factory.py"


class EndToEndFactoryTests(unittest.TestCase):
    def test_global_zero_python_assert_ast_across_entire_factory(self) -> None:
        py_files = sorted(FACTORY_ROOT.rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 15)
        violations: list[str] = []
        for py_file in py_files:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Assert):
                    violations.append(f"{py_file.relative_to(FACTORY_ROOT)}:{node.lineno}")
        self.assertEqual(violations, [], f"Found forbidden Python assert AST nodes: {violations}")

    def test_cli_seed_status_eval_snapshot_and_live_dashboard_integration(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mf_e2e_") as tmp_str:
            tmp = Path(tmp_str)
            data_dir = tmp / "model-factory"
            data_dir.mkdir(mode=0o700)

            # 1. Seed SQLite store via CLI
            res_seed = subprocess.run(
                [
                    sys.executable,
                    "-OB",
                    str(FACTORY_CLI),
                    "--repo-root",
                    str(tmp),
                    "--data-dir",
                    str(data_dir),
                    "seed",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_seed.returncode, 0, res_seed.stderr)
            seed_json = json.loads(res_seed.stdout)
            self.assertEqual(seed_json["seeded"]["experiments"], 11)
            self.assertEqual(seed_json["seeded"]["backlog_items"], 15)
            self.assertEqual(seed_json["external_sync"]["model_experiments_ledger"]["status"], "unavailable")

            # 2. Seed a realistic quota snapshot and render live loopback HTTP dashboard
            store = FactoryStore(data_dir / "factory.db", allowed_write_roots=[data_dir])
            store.initialize()
            store.record_quota_snapshot(
                ColabQuotaSnapshot(
                    captured_at_utc="2026-12-26T09:20:00Z",
                    balance_cu=188.94,
                    usage_rate_cu_hr=0.0,
                    active_assignments=0,
                    active_session_names=(),
                    source="colab_cli",
                )
            )

            server = create_dashboard_server(
                store,
                host="127.0.0.1",
                port=0,
                on_sync_sources=lambda: sync_external_sources(store, tmp, synced_at_utc="2026-12-26T09:30:00Z"),
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                host_hdr = f"127.0.0.1:{server.bound_port}"

                conn = http.client.HTTPConnection("127.0.0.1", server.bound_port, timeout=5)
                conn.request("GET", "/", headers={"Host": host_hdr})
                resp = conn.getresponse()
                html_body = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200)
                self.assertEqual(privacy_guard.scan_text(html_body), ())
                match = re.search(r'<meta name="factory-csrf" content="([^"]+)"', html_body)
                self.assertIsNotNone(match)
                csrf_token = match.group(1) if match is not None else ""

                conn.request("GET", "/api/overview", headers={"Host": host_hdr})
                ov_resp = conn.getresponse()
                ov_data = json.loads(ov_resp.read().decode("utf-8"))
                self.assertEqual(ov_resp.status, 200)
                self.assertEqual(ov_data["counts"]["total_experiments"], 11)
                self.assertEqual(ov_data["counts"]["backlog_total"], 15)
                self.assertEqual(ov_data["champion"]["experiment_id"], "exp-r4-dual3-champion")
                self.assertAlmostEqual(ov_data["quota"]["balance_cu"], 188.94, places=2)
                self.assertEqual(ov_data["quota"]["active_assignments"], 0)
                self.assertEqual(ov_data["ladder"][2]["status"], "disabled_opt_in")

                conn.request("GET", "/api/experiments", headers={"Host": host_hdr})
                ex_resp = conn.getresponse()
                ex_data = json.loads(ex_resp.read().decode("utf-8"))
                self.assertEqual(ex_resp.status, 200)
                self.assertEqual(len(ex_data["experiments"]), 11)
                self.assertEqual(privacy_guard.scan_payload(ex_data), ())
                for exp in ex_data["experiments"]:
                    card = exp["plain_card"]
                    self.assertTrue(card["style_lint_passed"], exp["experiment_id"])
                    self.assertNotIn("—", json.dumps(card, ensure_ascii=False))

                conn.request(
                    "POST",
                    "/api/sync",
                    headers={
                        "Host": host_hdr,
                        "Origin": f"http://{host_hdr}",
                        "X-Factory-Token": csrf_token,
                    },
                )
                sync_resp = conn.getresponse()
                sync_data = json.loads(sync_resp.read().decode("utf-8"))
                self.assertEqual(sync_resp.status, 200)
                self.assertIn("model_experiments_ledger", sync_data["result"])
                conn.close()
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)

            # 3. Run CLI `eval` on a Wave 5 Test 1 candidate/baseline bundle
            seeded = {item.experiment_id: item for item in build_seeded_experiments()}
            test1 = seeded["exp-wave5-test1-globaltail-v7c"]
            bundle_path = tmp / "eval_bundle.json"
            bundle_path.write_text(
                json.dumps(
                    {
                        "experiment_id": "exp-e2e-test1-replay",
                        "candidate": test1.candidate_eval.to_dict(),
                        "baseline": test1.baseline_eval.to_dict() if test1.baseline_eval else None,
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            eval_out = data_dir / "eval_out"
            res_eval = subprocess.run(
                [
                    sys.executable,
                    "-OB",
                    str(FACTORY_CLI),
                    "--repo-root",
                    str(tmp),
                    "--data-dir",
                    str(data_dir),
                    "eval",
                    str(bundle_path),
                    str(eval_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_eval.returncode, 0, res_eval.stderr)
            eval_json = json.loads(res_eval.stdout)
            self.assertEqual(eval_json["verdict"], Verdict.HOLD.value)
            self.assertEqual(eval_json["primary_cause"], FailureRootCause.DATA_WALL.value)
            self.assertIsNotNone(eval_json["zerocot_spec_path"])
            self.assertTrue(Path(eval_json["zerocot_spec_path"]).is_file())

            # 4. Run CLI `snapshot` and verify clean Zero-Trace HTML with SVG charts
            snap_out = data_dir / "owner_snapshot.html"
            res_snap = subprocess.run(
                [
                    sys.executable,
                    "-OB",
                    str(FACTORY_CLI),
                    "--repo-root",
                    str(tmp),
                    "--data-dir",
                    str(data_dir),
                    "snapshot",
                    "--output",
                    str(snap_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_snap.returncode, 0, res_snap.stderr)
            snap_html = snap_out.read_text(encoding="utf-8")
            self.assertIn("<svg", snap_html)
            self.assertIn("188.94", snap_html)
            self.assertEqual(privacy_guard.scan_text(snap_html), ())

            # 5. Direct render_static_snapshot_html matches CLI output cleanly
            direct_html = render_static_snapshot_html(store)
            self.assertIn("exp-wave5-test1-globaltail-v7c", direct_html)
            self.assertIn("guard-a", direct_html)
            self.assertIn("48/50", direct_html)
            self.assertEqual(privacy_guard.scan_text(direct_html), ())

    def test_colab_runner_with_durable_lease_helper_hook(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mf_lease_e2e_") as tmp_str:
            tmp = Path(tmp_str)
            state_dir = tmp / "colab_state"
            run_dir = tmp / "run1"
            bundle_dir = tmp / "bundle"
            bundle_dir.mkdir(mode=0o700)
            script_bytes = b"print('ok')\n"
            (bundle_dir / "job.py").write_bytes(script_bytes)
            script_sha = hashlib.sha256(script_bytes).hexdigest()

            marker = tmp / "lease_ops.log"
            artifact_bytes = b"model-weights-synthetic\n"
            artifact_sha = hashlib.sha256(artifact_bytes).hexdigest()

            fake_colab = tmp / "fake_colab.py"
            fake_colab.write_text(
                f"""#!/usr/bin/env python3
import json, pathlib, sys
args = sys.argv[1:]
while args and args[0] in ("--auth", "--config"):
    args = args[2:]
cmd = args[0] if args else ""
if cmd == "usage":
    print("Current balance: 188.94 compute units")
    print("Usage rate: 0.00/hr")
    print("Active assignments: 0")
elif cmd == "sessions":
    print("[colab] No active sessions found on server.")
elif cmd in ("upload", "exec", "stop"):
    pass
elif cmd == "download":
    remote_p = args[-2]
    local_p = pathlib.Path(args[-1])
    if remote_p.endswith("job_status.json"):
        local_p.write_text(json.dumps({{
            "exit_code": 0,
            "timed_out": False,
            "budget_exhausted": False,
            "artifact_entries": [{{"path": "weights.bin", "sha256": "{artifact_sha}"}}],
        }}), encoding="utf-8")
    else:
        local_p.write_bytes({artifact_bytes!r})
""",
                encoding="utf-8",
            )
            fake_colab.chmod(stat.S_IRWXU)

            fake_lease = tmp / "fake_lease_helper.py"
            fake_lease.write_text(
                f"""#!/usr/bin/env python3
import hashlib, pathlib, sys
op = sys.argv[2]
rdir = pathlib.Path(sys.argv[3])
with open({str(marker)!r}, "a", encoding="utf-8") as fh:
    fh.write(op + "\\n")
if op == "new":
    sid = (rdir / "session.id").read_text(encoding="utf-8").strip()
    (rdir / "endpoint.sha256").write_text(hashlib.sha256(sid.encode()).hexdigest() + "\\n", encoding="utf-8")
elif op == "release":
    if not (rdir / "endpoint.sha256").is_file():
        sys.exit(7)
""",
                encoding="utf-8",
            )
            fake_lease.chmod(stat.S_IRWXU)

            runner = ColabRunner(
                colab_bin=fake_colab,
                state_dir=state_dir,
                policy=ColabQuotaPolicy(),
                allowed_read_roots=[tmp],
                allowed_write_roots=[tmp],
                reconcile_retry_delays_s=(0.0, 0.0),
                lease_python_bin=Path(sys.executable),
                lease_helper_script=fake_lease,
            )
            manifest = {"job.py": script_sha}
            prepared = runner.prepare_run(
                run_dir=run_dir,
                bundle_dir=bundle_dir,
                manifest_entries=manifest,
                backend=ComputeBackend.COLAB_T4,
                wall_budget_s=600,
            )
            self.assertEqual(prepared.state, ColabRunState.PLANNED)
            result = runner.execute_managed_run(
                run_dir,
                remote_script_rel="job.py",
                manifest_entries=manifest,
            )
            self.assertEqual(result.state, ColabRunState.COMPLETED)
            self.assertEqual(result.post_active_assignments, 0)
            self.assertIsNotNone(result.endpoint_sha256)
            self.assertEqual(result.artifact_digests, {"weights.bin": artifact_sha})
            self.assertEqual(marker.read_text(encoding="utf-8").splitlines(), ["new", "release"])
            self.assertFalse((run_dir / "colab_home").exists())


class AstraRegressionHardeningTests(unittest.TestCase):
    """Direct empirical regressions for all P0 and P1 findings from Astra 6.3 Max review."""

    def _full_passing_pair(self) -> tuple[dict[str, object], dict[str, object]]:
        from model_factory.domain.types import EvalSnapshot, ExportProof, ModelRole, SuiteMetric

        suites = (
            SuiteMetric(suite_id="e2", leaks=0, leaks_total=91),
            SuiteMetric(suite_id="bsl_sql", clean_fp=0, clean_total=37),
            SuiteMetric(suite_id="e3", leaks=0, leaks_total=340),
            SuiteMetric(suite_id="e4_152", leaks=0, leaks_total=160),
            SuiteMetric(suite_id="e5", leaks=5, leaks_total=60, clean_fp=3, clean_total=59),
            SuiteMetric(suite_id="e6", leaks=3, leaks_total=60, clean_fp=4, clean_total=58),
            SuiteMetric(suite_id="e7", leaks=0, leaks_total=78, clean_fp=7, clean_total=78),
            SuiteMetric(suite_id="public4", clean_fp=25, clean_total=519),
            SuiteMetric(suite_id="public88", clean_fp=6, clean_total=88),
            SuiteMetric(suite_id="diagonal", leaks=5, leaks_total=400, clean_fp=66, clean_total=400),
            SuiteMetric(suite_id="ood_cal", clean_fp=90, clean_total=580, fast_exit_rate=0.5586),
            SuiteMetric(suite_id="ood_cal_pairs", leaks=4, leaks_total=108),
        )
        base = EvalSnapshot(
            snapshot_id="r4-champ",
            role=ModelRole.STUDENT,
            calibration_mode="frozen",
            vmhwm_mib=476.6,
            model_size_mib=33.235,
            canary_recall_leaks=53,
            canary_fullspan_misses=22,
            canary_cascade_leaks=1,
            canary_clean_fp=4,
            canary_clean_fast_exit_rate=0.9453,
            refit_ood_cal_fp=90,
            suites=suites,
        )
        cand = EvalSnapshot(
            snapshot_id="cand-1",
            role=ModelRole.STUDENT,
            baseline_id="r4-champ",
            calibration_mode="frozen",
            vmhwm_mib=470.0,
            model_size_mib=34.68,
            canary_recall_leaks=15,
            canary_fullspan_misses=6,
            canary_cascade_leaks=0,
            canary_clean_fp=2,
            canary_clean_fast_exit_rate=0.96,
            fp32_canary_recall_leaks=14,
            fp32_canary_fullspan_misses=5,
            fp32_canary_cascade_leaks=0,
            fp32_canary_clean_fast_exit_rate=0.965,
            refit_ood_cal_fp=88,
            suites=suites,
            export_proof=ExportProof(
                method="smoothquant_v7c_l05_l07",
                model_size_mib=34.68,
                matmul_int_count=46,
                excluded_nodes=(
                    "/base/layers.5/mlp/Wo/MatMul",
                    "/base/layers.7/mlp/Wo/MatMul",
                    "/bio/MatMul",
                    "/risk/Gemm",
                    "/risk/Gemm_MatMul",
                ),
                excluded_nodes_quantized=0,
                per_channel=True,
                reduce_range=True,
                fp32_fold_max_diff=4.3e-6,
                val_risk_rmse=0.071,
                ort_1_32_parity_ok=True,
            ),
        )
        return cand.to_dict(), base.to_dict()

    def test_p0_4_verifier_blocks_uppercase_regression_partial_suites_missing_proofs_unknown_export(self) -> None:
        from model_factory.domain.interpreter import interpret_evaluation
        from model_factory.domain.types import EvalSnapshot, ExportProof, ValidationError

        cand_d, base_d = self._full_passing_pair()
        base = EvalSnapshot.from_dict(base_d)
        ok_rep = interpret_evaluation("ok", EvalSnapshot.from_dict(cand_d), base)
        self.assertEqual(ok_rep.verdict, Verdict.PROMOTE_CANDIDATE)

        # 1. Uppercase "E3" regression 0 -> 1 MUST HOLD (never PROMOTE)
        cand_e3 = json.loads(json.dumps(cand_d))
        for item in cand_e3["suites"]:
            if item["suite_id"] == "e3":
                item["suite_id"] = "E3"
                item["leaks"] = 1
        rep_e3 = interpret_evaluation("e3-reg", EvalSnapshot.from_dict(cand_e3), base)
        self.assertEqual(rep_e3.verdict, Verdict.HOLD)
        self.assertFalse(rep_e3.promotion_ready)

        # 2. Only 1 suite instead of required 11 MUST HOLD
        cand_one = json.loads(json.dumps(cand_d))
        cand_one["suites"] = [cand_one["suites"][0]]
        rep_one = interpret_evaluation("one-suite", EvalSnapshot.from_dict(cand_one), base)
        self.assertEqual(rep_one.verdict, Verdict.HOLD)
        self.assertTrue(any(m.startswith("suite:") for m in rep_one.missing_metrics))

        # 3. Missing baseline_id or missing refit_ood_cal_fp MUST HOLD
        cand_nobase = json.loads(json.dumps(cand_d))
        cand_nobase["baseline_id"] = None
        self.assertEqual(interpret_evaluation("nobase", EvalSnapshot.from_dict(cand_nobase), None).verdict, Verdict.HOLD)
        cand_norefit = json.loads(json.dumps(cand_d))
        cand_norefit["refit_ood_cal_fp"] = None
        self.assertEqual(interpret_evaluation("norefit", EvalSnapshot.from_dict(cand_norefit), base).verdict, Verdict.HOLD)

        # 4. Missing ExportProof safety fields fail closed in from_dict
        for missing_key in ("ort_1_32_parity_ok", "reduce_range", "excluded_nodes_quantized"):
            bad_proof = dict(cand_d["export_proof"])  # type: ignore[arg-type]
            bad_proof.pop(missing_key)
            with self.assertRaises(ValidationError):
                ExportProof.from_dict(bad_proof)

        # 5. Unknown export method with MatMulInteger=0 MUST HOLD
        cand_unk = json.loads(json.dumps(cand_d))
        cand_unk["export_proof"]["method"] = "mystery_quant_v99"
        cand_unk["export_proof"]["matmul_int_count"] = 0
        rep_unk = interpret_evaluation("unk-exp", EvalSnapshot.from_dict(cand_unk), base)
        self.assertEqual(rep_unk.verdict, Verdict.HOLD)

        # 6. P1-4: Missing ONNX canary metric with valid FP32 MUST NOT falsely claim QUANTIZATION_WALL
        cand_miss_onnx = json.loads(json.dumps(cand_d))
        cand_miss_onnx["canary_clean_fast_exit_rate"] = None
        rep_miss = interpret_evaluation("miss-onnx", EvalSnapshot.from_dict(cand_miss_onnx), base)
        self.assertEqual(rep_miss.verdict, Verdict.HOLD)
        self.assertNotEqual(rep_miss.primary_cause, FailureRootCause.QUANTIZATION_WALL)
        self.assertNotIn(FailureRootCause.QUANTIZATION_WALL, rep_miss.contributing_causes)

    def test_p0_1_p0_2_p1_2_p1_3_colab_active_lease_owner_check_and_wall_budget(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mf_astra_colab_") as tmp_str:
            tmp = Path(tmp_str)
            state_dir = tmp / "colab_state"
            bundle = tmp / "bundle"
            bundle.mkdir(mode=0o700)
            sb = b"print('ok')\n"
            (bundle / "job.py").write_bytes(sb)
            manifest = {"job.py": hashlib.sha256(sb).hexdigest()}

            fake_colab = tmp / "fake_colab.py"
            fake_colab.write_text(
                """#!/usr/bin/env python3
import sys
args = sys.argv[1:]
while args and args[0] in ("--auth", "--config"):
    args = args[2:]
cmd = args[0] if args else ""
if cmd == "usage":
    print("Current balance: 188.94 compute units")
    print("Usage rate: 0.00/hr")
    print("Active assignments: 0")
elif cmd == "sessions":
    print("[colab] No active sessions found on server.")
""",
                encoding="utf-8",
            )
            fake_colab.chmod(stat.S_IRWXU)

            # P1-2: require_lease_helper=True blocks fallback when helper absent
            strict_runner = ColabRunner(
                colab_bin=fake_colab,
                state_dir=state_dir,
                policy=ColabQuotaPolicy(),
                allowed_read_roots=[tmp],
                allowed_write_roots=[tmp],
                reconcile_retry_delays_s=(0.0, 0.0),
                require_lease_helper=True,
            )
            run_strict = tmp / "run_strict"
            strict_runner.prepare_run(
                run_dir=run_strict,
                bundle_dir=bundle,
                manifest_entries=manifest,
                backend=ComputeBackend.COLAB_T4,
                wall_budget_s=120,
            )
            with self.assertRaises(RuntimeError):
                strict_runner.execute_managed_run(run_strict, remote_script_rel="job.py", manifest_entries=manifest)

            # P0-1 & P0-2: Active lease blocks concurrent runs and unrelated run B cannot clear run A's sentinel
            runner = ColabRunner(
                colab_bin=fake_colab,
                state_dir=state_dir,
                policy=ColabQuotaPolicy(),
                allowed_read_roots=[tmp],
                allowed_write_roots=[tmp],
                reconcile_retry_delays_s=(0.0, 0.0),
                require_lease_helper=False,
            )
            run_a = tmp / "run_a"
            run_b = tmp / "run_b"
            rec_a = runner.prepare_run(
                run_dir=run_a,
                bundle_dir=bundle,
                manifest_entries=manifest,
                backend=ComputeBackend.COLAB_T4,
                wall_budget_s=120,
            )
            rec_b = runner.prepare_run(
                run_dir=run_b,
                bundle_dir=bundle,
                manifest_entries=manifest,
                backend=ComputeBackend.COLAB_T4,
                wall_budget_s=120,
            )
            # Simulate crash leaving active_lease.json owned by A
            runner._persist_active_lease(record=rec_a, run_dir=run_a)
            self.assertTrue(runner.has_unconfirmed_release())
            with self.assertRaises(RuntimeError):
                runner.prepare_run(
                    run_dir=tmp / "run_c",
                    bundle_dir=bundle,
                    manifest_entries=manifest,
                    backend=ComputeBackend.COLAB_T4,
                    wall_budget_s=120,
                )
            # Unrelated run B MUST NOT clear A's sentinel!
            with self.assertRaises(RuntimeError):
                runner.reconcile_unconfirmed_run(run_b)
            self.assertTrue(runner.has_unconfirmed_release())
            # Reconciling owning run A clears sentinel cleanly
            rec_a_done = runner.reconcile_unconfirmed_run(run_a)
            self.assertEqual(rec_a_done.state, ColabRunState.RELEASED)
            self.assertFalse(runner.has_unconfirmed_release())

            # P0-1 concurrent-thread contention: two threads enter execute_managed_run; only 1 allocates!
            from unittest import mock
            from model_factory.shell import colab_runner as cr_mod

            run_t1 = tmp / "run_t1"
            run_t2 = tmp / "run_t2"
            runner.prepare_run(
                run_dir=run_t1,
                bundle_dir=bundle,
                manifest_entries=manifest,
                backend=ComputeBackend.COLAB_T4,
                wall_budget_s=120,
            )
            runner.prepare_run(
                run_dir=run_t2,
                bundle_dir=bundle,
                manifest_entries=manifest,
                backend=ComputeBackend.COLAB_T4,
                wall_budget_s=120,
            )
            gate = threading.Event()
            entered_new = threading.Event()
            new_calls: list[str] = []
            real_sub = cr_mod._run_subprocess_bounded

            def _slow_new(argv, *, env, timeout_s, cwd=None):
                if "new" in argv:
                    new_calls.append("new")
                    entered_new.set()
                    gate.wait(timeout=3.0)
                return real_sub(argv, env=env, timeout_s=timeout_s, cwd=cwd)

            errors_t2: list[Exception] = []

            def _worker1() -> None:
                runner.execute_managed_run(run_t1, remote_script_rel="job.py", manifest_entries=manifest)

            def _worker2() -> None:
                entered_new.wait(timeout=3.0)
                try:
                    runner.execute_managed_run(run_t2, remote_script_rel="job.py", manifest_entries=manifest)
                except Exception as exc:
                    errors_t2.append(exc)
                finally:
                    gate.set()

            with mock.patch.object(cr_mod, "_run_subprocess_bounded", side_effect=_slow_new):
                th1 = threading.Thread(target=_worker1)
                th2 = threading.Thread(target=_worker2)
                th1.start()
                th2.start()
                th1.join(timeout=10.0)
                th2.join(timeout=10.0)
            self.assertEqual(len(new_calls), 1, "Second concurrent thread must never invoke `new`")
            self.assertEqual(len(errors_t2), 1)
            self.assertIsInstance(errors_t2[0], RuntimeError)

            # P1-3 expired monotonic wall deadline: NEVER launches exec past hard deadline!
            run_exp = tmp / "run_exp"
            runner.prepare_run(
                run_dir=run_exp,
                bundle_dir=bundle,
                manifest_entries=manifest,
                backend=ComputeBackend.COLAB_T4,
                wall_budget_s=60,
            )
            clock_vals = iter([100.0, 101.0, 160.1, 160.2, 160.3, 160.4, 160.5])
            exec_invoked: list[bool] = []

            def _track_exec(argv, *, env, timeout_s, cwd=None):
                if "exec" in argv:
                    exec_invoked.append(True)
                return real_sub(argv, env=env, timeout_s=timeout_s, cwd=cwd)

            with (
                mock.patch.object(cr_mod.time, "monotonic", side_effect=lambda: next(clock_vals, 200.0)),
                mock.patch.object(cr_mod, "_run_subprocess_bounded", side_effect=_track_exec),
            ):
                exp_rec = runner.execute_managed_run(
                    run_exp,
                    remote_script_rel="job.py",
                    manifest_entries=manifest,
                )
            self.assertEqual(exec_invoked, [], "exec MUST NOT launch after outer wall deadline expires")
            self.assertEqual(exp_rec.state, ColabRunState.FAILED)
            self.assertIn("wall_budget_exceeded", exp_rec.error_summary or "")

    def test_p0_3_detached_plan_to_worker_e2e_and_p1_5_stale_zerocot_cleanup(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory(prefix="mf_astra_det_") as tmp_str:
            tmp = Path(tmp_str)
            data_dir = tmp / "data"
            data_dir.mkdir(mode=0o700)
            bundle_dir = data_dir / "bundle"
            bundle_dir.mkdir(mode=0o700)
            script_bytes = b"print('detached ok')\n"
            (bundle_dir / "job.py").write_bytes(script_bytes)
            manifest = {"job.py": hashlib.sha256(script_bytes).hexdigest()}

            art_bytes = b"synthetic-artifact\n"
            art_sha = hashlib.sha256(art_bytes).hexdigest()
            fake_colab = tmp / "fake_colab.py"
            fake_colab.write_text(
                f"""#!/usr/bin/env python3
import json, pathlib, sys
args = sys.argv[1:]
while args and args[0] in ("--auth", "--config"):
    args = args[2:]
cmd = args[0] if args else ""
if cmd == "usage":
    print("Current balance: 188.94 compute units")
    print("Usage rate: 0.00/hr")
    print("Active assignments: 0")
elif cmd == "sessions":
    print("[colab] No active sessions found on server.")
elif cmd == "download":
    remote_p, local_p = args[-2], pathlib.Path(args[-1])
    if remote_p.endswith("job_status.json"):
        local_p.write_text(json.dumps({{
            "exit_code": 0, "timed_out": False, "budget_exhausted": False,
            "artifact_entries": [{{"path": "out.bin", "sha256": "{art_sha}"}}]
        }}), encoding="utf-8")
    else:
        local_p.write_bytes({art_bytes!r})
""",
                encoding="utf-8",
            )
            fake_colab.chmod(stat.S_IRWXU)

            runner = ColabRunner(
                colab_bin=fake_colab,
                state_dir=data_dir / "colab",
                policy=ColabQuotaPolicy(),
                allowed_read_roots=[data_dir, tmp],
                allowed_write_roots=[data_dir],
                repo_root=tmp,
                reconcile_retry_delays_s=(0.0, 0.0),
                require_lease_helper=False,
            )
            run_dir = data_dir / "runs" / "broxy-mf-det-test"
            captured_argv: list[str] = []

            from model_factory.shell import colab_runner as cr_mod

            real_run_sub = cr_mod._run_subprocess_bounded

            def _capture_systemd(argv, *, env, timeout_s, cwd=None):
                if argv and argv[0] == "systemd-run":
                    captured_argv.extend(argv)
                    return cr_mod._CommandResult(returncode=0, stdout="", stderr="", timed_out=False)
                return real_run_sub(argv, env=env, timeout_s=timeout_s, cwd=cwd)

            with mock.patch.object(cr_mod, "_run_subprocess_bounded", side_effect=_capture_systemd):
                plan = runner.plan_detached_launch(
                    unit_name="broxy-mf-det-test",
                    run_dir=run_dir,
                    backend=ComputeBackend.COLAB_T4,
                    wall_budget_s=600,
                    factory_script=FACTORY_CLI,
                    inhibit_bin=Path("/usr/bin/true"),
                    python_bin=sys.executable,
                    dry_run=False,
                    bundle_dir=bundle_dir,
                    manifest_entries=manifest,
                    remote_script_rel="job.py",
                    data_dir=data_dir,
                )
            self.assertTrue(plan["launched"])
            self.assertTrue(plan["prepared"])
            self.assertTrue((run_dir / "launch.json").is_file())
            self.assertIn("--repo-root", captured_argv)
            self.assertIn("--data-dir", captured_argv)
            self.assertIn("--colab-bin", captured_argv)
            self.assertIn(plan["launch_id"], captured_argv)

            # P1-5: Stale zerocot_spec.json removed when re-evaluating HOLD -> PROMOTE_CANDIDATE
            from model_factory.shell.verifier import verify_and_write_report

            out_dir = data_dir / "eval_stale"
            out_dir.mkdir(mode=0o700)
            cand_d, base_d = self._full_passing_pair()
            hold_cand = json.loads(json.dumps(cand_d))
            hold_cand["canary_recall_leaks"] = 30
            hold_cand["slice_deficits"] = [
                {
                    "slice_id": "regional_clean",
                    "suite_id": "ood_cal",
                    "description_ru": "Тестовый срез",
                    "missed_count": 10,
                    "total_count": 30,
                    "kind": "missed_fast_exit",
                }
            ]
            b_hold = data_dir / "b_hold.json"
            b_hold.write_text(
                json.dumps({"experiment_id": "e1", "candidate": hold_cand, "baseline": base_d}),
                encoding="utf-8",
            )
            rep1, _, spec1 = verify_and_write_report(
                b_hold, out_dir, allowed_read_roots=[data_dir], allowed_write_roots=[data_dir], now_utc="2026-12-26T00:00:00Z"
            )
            self.assertEqual(rep1.verdict, Verdict.HOLD)
            self.assertIsNotNone(spec1)
            self.assertTrue((out_dir / "zerocot_spec.json").is_file())

            b_ok = data_dir / "b_ok.json"
            b_ok.write_text(
                json.dumps({"experiment_id": "e2", "candidate": cand_d, "baseline": base_d}),
                encoding="utf-8",
            )
            rep2, _, spec2 = verify_and_write_report(
                b_ok, out_dir, allowed_read_roots=[data_dir], allowed_write_roots=[data_dir], now_utc="2026-12-26T00:01:00Z"
            )
            self.assertEqual(rep2.verdict, Verdict.PROMOTE_CANDIDATE)
            self.assertIsNone(spec2)
            self.assertFalse((out_dir / "zerocot_spec.json").exists())

    def test_p1_1_sqlite_restore_failure_preserves_wal_and_p1_6_7_8_seed_honesty(self) -> None:
        import os
        from unittest import mock

        with tempfile.TemporaryDirectory(prefix="mf_astra_wal_") as tmp_str:
            tmp = Path(tmp_str)
            db_path = tmp / "factory.db"
            store = FactoryStore(db_path, allowed_write_roots=[tmp])
            store.initialize()
            store.record_quota_snapshot(
                ColabQuotaSnapshot(
                    captured_at_utc="2026-12-26T09:00:00Z",
                    balance_cu=188.94,
                    usage_rate_cu_hr=0.0,
                    active_assignments=0,
                )
            )
            backup_path = tmp / "backup.db"
            store.backup_to(backup_path)
            # Write newer balance (lives in WAL)
            store.record_quota_snapshot(
                ColabQuotaSnapshot(
                    captured_at_utc="2026-12-26T10:00:00Z",
                    balance_cu=177.50,
                    usage_rate_cu_hr=0.0,
                    active_assignments=0,
                )
            )
            with mock.patch.object(os, "replace", side_effect=OSError("simulated replace fail")):
                with self.assertRaises(OSError):
                    FactoryStore.restore_from_backup(backup_path, db_path, allowed_write_roots=[tmp])
            # Original WAL MUST remain intact -> latest balance is still 177.50!
            after = FactoryStore(db_path, allowed_write_roots=[tmp]).get_latest_quota()
            self.assertIsNotNone(after)
            self.assertAlmostEqual(after.balance_cu if after else 0.0, 177.50, places=2)

    def test_reinterpret_all_seeded_experiments_against_their_own_baselines(self) -> None:
        from model_factory.domain.interpreter import interpret_evaluation

        exps = {e.experiment_id: e for e in build_seeded_experiments()}
        for exp in exps.values():
            with self.subTest(experiment=exp.experiment_id):
                baseline_id = exp.baseline_eval.snapshot_id if exp.baseline_eval else None
                self.assertEqual(exp.candidate_eval.baseline_id, baseline_id)
                self.assertEqual(exp.verification.baseline_id, baseline_id)
                self.assertEqual(exp.verification.experiment_id, exp.experiment_id)
                self.assertEqual(exp.verification.verdict, exp.verdict)
                report = interpret_evaluation(exp.experiment_id, exp.candidate_eval, exp.baseline_eval)
                self.assertEqual(report.baseline_id, baseline_id)
                for gate in report.failed_gates:
                    self.assertNotRegex(gate, r"baseline|denominator|duplicate_suite|export_unknown_method")
                if exp.experiment_id.startswith("exp-wave6c"):
                    self.assertEqual(report.verdict, Verdict.HOLD)
                    self.assertTrue(report.checkpoint_feasible)
                    self.assertFalse(report.promotion_ready)
                    self.assertNotIn("export_", " ".join(report.failed_gates))
        test2_diag = exps["exp-wave5-test2-canonview-guards"].candidate_eval.suite_map()["diagonal"]
        self.assertEqual(test2_diag.clean_fp, 72)

    def test_wave6c_reports_separate_student_dev_from_same_daemon_cascade(self) -> None:
        original, guarded = build_seeded_experiments()[-2:]
        self.assertEqual(original.distillation.cost_usd, 0.269674290)
        self.assertEqual(guarded.distillation.cost_usd, 0.0)
        self.assertFalse(guarded.distillation.used)
        self.assertEqual(original.dataset.row_count, 10974)
        self.assertEqual(guarded.dataset.row_count, 15464)
        self.assertEqual(original.training.duration_seconds, 635.5)
        self.assertEqual(guarded.training.duration_seconds, 475.55)
        for record, daemon, kib, student, full, clean, rate, flips, rmse, refit in (
            (original, "a0c0680c", 495664, 12, 7, 1, 0.9688, 43, 0.0966, 108),
            (guarded, "3b8057af", 503372, 9, 5, 2, 0.9531, 40, 0.13076, None),
        ):
            with self.subTest(daemon=daemon):
                base, cand = record.baseline_eval, record.candidate_eval
                if base is None or cand.export_proof is None:
                    self.fail("Frozen R4 reference and export proof are required")
                self.assertEqual(record.verdict, Verdict.HOLD)
                self.assertFalse(record.verification.promotion_ready)
                self.assertEqual(cand.custom_metrics["daemon_commit"], daemon)
                self.assertEqual(base.custom_metrics["daemon_commit"], daemon)
                self.assertEqual(cand.custom_metrics["blind_exam_uses"], 0)
                self.assertFalse(cand.blind_exam_touched)
                self.assertEqual(cand.vmhwm_mib, kib / 1024)
                self.assertLessEqual(cand.vmhwm_mib, 512)
                self.assertEqual(cand.canary_recall_leaks, student)
                self.assertEqual(cand.canary_fullspan_misses, full)
                self.assertEqual(cand.canary_cascade_leaks, 0)
                self.assertEqual(cand.canary_clean_fp, clean)
                self.assertEqual(cand.canary_clean_fast_exit_rate, rate)
                self.assertEqual(cand.refit_ood_cal_fp, refit)
                self.assertEqual(cand.export_proof.matmul_int_count, 46)
                self.assertEqual(cand.export_proof.val_token_flips, flips)
                self.assertEqual(cand.export_proof.val_risk_rmse, rmse)
                self.assertRegex(record.artifact_sha256, r"^[a-f0-9]{64}$")
        self.assertEqual(guarded.candidate_eval.custom_metrics["cascade_vmhwm_kib"], 488684)
        self.assertEqual(guarded.candidate_eval.suite_map()["diagonal"].extra["cfr"], 0.7125)
        self.assertEqual(guarded.baseline_eval.suite_map()["diagonal"].extra["cfr"], 0.8325)
        for exp, suite, field, before, after, total in (
            (original, "canary_dev_r7_v2", "leaks", 36, 23, 128),
            (original, "e4_152", "leaks", 52, 34, 160),
            (original, "public4", "clean_fp", 25, 50, 519),
            (original, "ood_cal", "clean_fp", 90, 94, 580),
            (original, "diagonal", "clean_fp", 66, 120, 400),
            (guarded, "canary_dev_r7_v2", "leaks", 28, 9, 128),
            (guarded, "e3", "leaks", 2, 1, 340),
            (guarded, "ood_cal_pairs", "leaks", 4, 1, 108),
            (guarded, "lowercase_non_slavic", "leaks", 49, 25, 60),
            (guarded, "native_republic_clean", "clean_fp", 9, 9, 10),
            (guarded, "e2", "leaks", 0, 1, 91),
            (guarded, "public4", "clean_fp", 50, 61, 519),
            (guarded, "ood_cal", "clean_fp", 7, 11, 580),
            (guarded, "diagonal", "clean_fp", 62, 112, 400),
            (guarded, "public_medical_codes", "clean_fp", 0, 33, 80),
            (guarded, "public_commercial_amounts", "clean_fp", 61, 76, 80),
        ):
            with self.subTest(experiment=exp.experiment_id, suite=suite):
                for snapshot, expected in ((exp.baseline_eval, before), (exp.candidate_eval, after)):
                    metric = snapshot.suite_map()[suite]
                    self.assertEqual(getattr(metric, field), expected)
                    self.assertEqual(metric.leaks_total if field == "leaks" else metric.clean_total, total)

    def test_recheck_edge_cases_owner_clear_empty_suites_toctou_and_exact_timeout(self) -> None:
        from unittest import mock
        from model_factory.domain.interpreter import REQUIRED_GATE2_PROMOTION_SUITES, interpret_evaluation
        from model_factory.domain.types import EvalSnapshot, SuiteMetric
        from model_factory.shell import colab_runner as cr_mod

        # 1. P0-4 edge cases: 11 empty suites, missing baseline suites, and `none`/`fp32` student export
        cand_d, base_d = self._full_passing_pair()
        empty_suites = [SuiteMetric(suite_id=sid).to_dict() for sid in REQUIRED_GATE2_PROMOTION_SUITES]
        cand_empty = json.loads(json.dumps(cand_d))
        cand_empty["suites"] = empty_suites
        base_empty = json.loads(json.dumps(base_d))
        base_empty["suites"] = []
        rep_empty = interpret_evaluation("empty-suites", EvalSnapshot.from_dict(cand_empty), EvalSnapshot.from_dict(base_empty))
        self.assertEqual(rep_empty.verdict, Verdict.HOLD)
        self.assertFalse(rep_empty.promotion_ready)

        base_no_e3 = json.loads(json.dumps(base_d))
        base_no_e3["suites"] = [s for s in base_no_e3["suites"] if s["suite_id"] != "e3"]
        cand_e3_leak = json.loads(json.dumps(cand_d))
        for s in cand_e3_leak["suites"]:
            if s["suite_id"] == "e3":
                s["leaks"] = 1
        rep_no_e3 = interpret_evaluation("base-no-e3", EvalSnapshot.from_dict(cand_e3_leak), EvalSnapshot.from_dict(base_no_e3))
        self.assertEqual(rep_no_e3.verdict, Verdict.HOLD)

        for bad_method in ("none", "fp32"):
            cand_m = json.loads(json.dumps(cand_d))
            cand_m["export_proof"]["method"] = bad_method
            cand_m["export_proof"]["matmul_int_count"] = 0
            rep_m = interpret_evaluation(f"student-{bad_method}", EvalSnapshot.from_dict(cand_m), EvalSnapshot.from_dict(base_d))
            self.assertEqual(rep_m.verdict, Verdict.HOLD)

        # 2. P0-1 owner-checked _clear_active_lease never deletes run B's lock when run A exits
        with tempfile.TemporaryDirectory(prefix="mf_recheck_") as tmp_str:
            tmp = Path(tmp_str)
            state_dir = tmp / "colab_state"
            bundle = tmp / "bundle"
            bundle.mkdir(mode=0o700)
            sb = b"print('ok')\n"
            (bundle / "job.py").write_bytes(sb)
            manifest = {"job.py": hashlib.sha256(sb).hexdigest()}
            colab_calls: list[str] = []
            fake_colab = tmp / "fake_colab.py"
            fake_colab.write_text(
                f"""#!/usr/bin/env python3
import pathlib, sys
args = sys.argv[1:]
while args and args[0] in ("--auth", "--config"):
    args = args[2:]
cmd = args[0] if args else ""
with open({str(tmp / 'calls.log')!r}, "a", encoding="utf-8") as fh:
    fh.write(cmd + "\\n")
if cmd == "usage":
    print("Current balance: 188.94 compute units")
    print("Usage rate: 0.00/hr")
    print("Active assignments: 0")
elif cmd == "sessions":
    print("[colab] No active sessions found on server.")
""",
                encoding="utf-8",
            )
            fake_colab.chmod(stat.S_IRWXU)

            runner = ColabRunner(
                colab_bin=fake_colab,
                state_dir=state_dir,
                policy=ColabQuotaPolicy(),
                allowed_read_roots=[tmp],
                allowed_write_roots=[tmp],
                reconcile_retry_delays_s=(0.0, 0.0),
                require_lease_helper=False,
            )
            ra = runner.prepare_run(run_dir=tmp / "ra", bundle_dir=bundle, manifest_entries=manifest, backend=ComputeBackend.COLAB_T4, wall_budget_s=120)
            rb = runner.prepare_run(run_dir=tmp / "rb", bundle_dir=bundle, manifest_entries=manifest, backend=ComputeBackend.COLAB_T4, wall_budget_s=120)
            runner._persist_active_lease(record=rb, run_dir=tmp / "rb")
            # Run A trying to clear active_lease MUST NOT delete B's lock!
            self.assertFalse(runner._clear_active_lease(expected_job_uuid=ra.job_uuid))
            self.assertEqual((runner.read_active_lease() or {}).get("job_uuid"), rb.job_uuid)
            # Only B can clear B's lock
            self.assertTrue(runner._clear_active_lease(expected_job_uuid=rb.job_uuid))
            self.assertIsNone(runner.read_active_lease())

            # Multi-owner unconfirmed_release.json: A and B both fail release -> NEITHER overwrites the other!
            rc_run = runner.prepare_run(run_dir=tmp / "rc_run", bundle_dir=bundle, manifest_entries=manifest, backend=ComputeBackend.COLAB_T4, wall_budget_s=120)
            runner._persist_unconfirmed_release(record=rb, run_dir=tmp / "rb", reason="b_unconfirmed")
            runner._persist_unconfirmed_release(record=ra, run_dir=tmp / "ra", reason="a_unconfirmed")
            self.assertEqual(len(runner._read_unconfirmed_entries()), 2)
            # Unrelated C is still blocked from reconciling
            with self.assertRaises(RuntimeError):
                runner.reconcile_unconfirmed_run(tmp / "rc_run")
            # Reconciling B succeeds and removes ONLY B, keeping A locked!
            rec_b_done = runner.reconcile_unconfirmed_run(tmp / "rb")
            self.assertEqual(rec_b_done.state, ColabRunState.RELEASED)
            self.assertTrue(runner.has_unconfirmed_release())
            self.assertIn(ra.job_uuid, runner._read_unconfirmed_entries())
            # Reconciling A removes the final entry and unlocks!
            rec_a_final = runner.reconcile_unconfirmed_run(tmp / "ra")
            self.assertEqual(rec_a_final.state, ColabRunState.RELEASED)
            self.assertFalse(runner.has_unconfirmed_release())

            # 3. P1-2 TOCTOU: helper vanishes right after precheck -> MUST NOT fall back to plain `colab new`!
            vanishing_helper = tmp / "vanishing_lease.py"
            vanishing_helper.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            strict_runner = ColabRunner(
                colab_bin=fake_colab,
                state_dir=state_dir,
                policy=ColabQuotaPolicy(),
                allowed_read_roots=[tmp],
                allowed_write_roots=[tmp],
                reconcile_retry_delays_s=(0.0, 0.0),
                lease_python_bin=Path(sys.executable),
                lease_helper_script=vanishing_helper,
                require_lease_helper=True,
            )
            rt = tmp / "rt"
            strict_runner.prepare_run(run_dir=rt, bundle_dir=bundle, manifest_entries=manifest, backend=ComputeBackend.COLAB_T4, wall_budget_s=120)
            (tmp / "calls.log").unlink(missing_ok=True)
            real_persist_active = strict_runner._persist_active_lease

            def _vanish_after_precheck(*, record, run_dir):
                real_persist_active(record=record, run_dir=run_dir)
                vanishing_helper.unlink(missing_ok=True)

            with mock.patch.object(strict_runner, "_persist_active_lease", side_effect=_vanish_after_precheck):
                res_toctou = strict_runner.execute_managed_run(rt, remote_script_rel="job.py", manifest_entries=manifest)
            self.assertEqual(res_toctou.state, ColabRunState.FAILED)
            logged = (tmp / "calls.log").read_text(encoding="utf-8").splitlines() if (tmp / "calls.log").exists() else []
            self.assertNotIn("new", logged, "Strict runner MUST NEVER fall back to plain `colab new`")

            # 4. P1-3 exact communicate timeout (0.01s stays 0.01s, NOT clamped up to 0.2s)
            seen_timeouts: list[float] = []
            real_popen = cr_mod.subprocess.Popen

            class _SpyPopen:
                def __init__(self, *args, **kwargs):
                    self.pid = 999999
                    self.returncode = 0

                def communicate(self, timeout=None):
                    seen_timeouts.append(float(timeout))
                    return ("", "")

            with mock.patch.object(cr_mod.subprocess, "Popen", _SpyPopen):
                cr_mod._run_subprocess_bounded(["/usr/bin/true"], env={}, timeout_s=0.01)
            self.assertEqual(seen_timeouts, [0.01])


if __name__ == "__main__":
    unittest.main()

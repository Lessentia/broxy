"""Offline Step 2B contract tests. Every external effect is replaced by a local fixture."""

from __future__ import annotations

import ast
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from model_factory.domain.colab_policy import validate_remote_job_status
from model_factory.domain.cycle_planner import (
    CyclePlan, CycleRecord, CycleState, derive_followup_backlog_item, plan_closed_loop_cycle,
)
from model_factory.domain.explainer import lint_plain_card
from model_factory.domain.interpreter import interpret_evaluation
from model_factory.domain.privacy_guard import assert_clean_payload, verify_approved_bundle_manifest
from model_factory.domain.types import (
    BacklogStatus, ColabQuotaPolicy, ColabQuotaSnapshot, ColabRunRecord, ColabRunState,
    ComputeBackend, EvalSnapshot, ExportProof, FailureRootCause, ModelRole, PrivacyViolationError,
    SliceDeficit, SuiteMetric, ValidationError, Verdict, ZeroCotDatasetSpec,
)
from model_factory.shell import cycle_runner
from model_factory.shell.colab_runner import ColabRunner
from model_factory.shell.cycle_runner import (
    ClosedLoopCycleRunner, ColabTrainAdapter, EvaluationBundle, ZeroCotSynthAdapter,
    build_colab_training_bundle, list_cycle_records, load_cycle_record,
)
from model_factory.shell.seed_history import build_seeded_backlog, build_seeded_experiments
from model_factory.shell.store import FactoryStore


NOW = "2026-12-29T13:00:00Z"
DEFICIT = SliceDeficit("regional_clean", "public88", "Региональные тексты", 7, 88, "clean_fp")
TRIPLET = {"positive": "synthetic a", "negative": "synthetic b", "control": "synthetic c"}


def _baseline_student_snapshot() -> EvalSnapshot:
    """Fixed synthetic observations with the official suite sizes and V7c graph proof."""
    return EvalSnapshot(
        snapshot_id="baseline", role=ModelRole.STUDENT, vmhwm_mib=418.0, model_size_mib=184.5,
        canary_recall_leaks=20, canary_fullspan_misses=9, canary_cascade_leaks=0,
        canary_clean_fp=4, canary_clean_fast_exit_rate=0.89, refit_ood_cal_fp=6,
        fp32_canary_recall_leaks=19, fp32_canary_fullspan_misses=8,
        fp32_canary_cascade_leaks=0, fp32_canary_clean_fast_exit_rate=0.90,
        suites=(
            SuiteMetric("e2", leaks=0, leaks_total=91),
            SuiteMetric("bsl_sql", clean_fp=0, clean_total=37),
            SuiteMetric("e3", leaks=4, leaks_total=340),
            SuiteMetric("e4_152", leaks=2, leaks_total=160),
            SuiteMetric("e5", leaks=1, leaks_total=60, clean_fp=1, clean_total=59),
            SuiteMetric("e6", leaks=1, leaks_total=60, clean_fp=1, clean_total=58),
            SuiteMetric("e7", leaks=0, leaks_total=78, clean_fp=2, clean_total=78),
            SuiteMetric("public4", clean_fp=3, clean_total=519, fast_exit_rate=0.90),
            SuiteMetric("public88", clean_fp=2, clean_total=88),
            SuiteMetric("diagonal", leaks=3, leaks_total=400, clean_fp=4, clean_total=400),
            SuiteMetric("ood_cal", clean_fp=5, clean_total=580),
            SuiteMetric("ood_cal_pairs", leaks=1, leaks_total=108),
        ),
        export_proof=ExportProof(
            method="smoothquant_v7c_l05_l07", model_size_mib=184.5, matmul_int_count=46,
            excluded_nodes=("/risk/Gemm", "/risk/Gemm_MatMul", "/bio/MatMul",
                            "/encoder/layers.5/mlp/Wo/MatMul", "/encoder/layers.7/mlp/Wo/MatMul"),
            excluded_nodes_quantized=0, per_channel=True, reduce_range=True, fp32_fold_max_diff=3.2e-5,
            val_token_flips=14, val_tokens_total=48000, val_risk_rmse=0.0412, ort_1_32_parity_ok=True,
        ),
    )


class ClosedLoopTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.baseline = _baseline_student_snapshot()
        cls.candidate = replace(cls.baseline, snapshot_id="trial", baseline_id=cls.baseline.snapshot_id)
        cls.weak = replace(cls.candidate, snapshot_id="weak", canary_recall_leaks=29,
                           fp32_canary_recall_leaks=29, slice_deficits=(DEFICIT,))
        report = interpret_evaluation("source", cls.weak, cls.baseline, now_utc=NOW)
        cls.backlog = replace(
            next(item for item in build_seeded_backlog() if item.backlog_id == "bl-p0-student-globaltail-v7c-wave6"),
            recommended_backend=ComputeBackend.COLAB_T4, status=BacklogStatus.READY,
        )
        cls.source = replace(
            build_seeded_experiments()[0], experiment_id="source", track=cls.backlog.track,
            role=cls.backlog.role, candidate_eval=cls.weak, baseline_eval=cls.baseline,
            verification=report, verdict=report.verdict, primary_cause=report.primary_cause, plain_card=None,
        )
        cls.quota = ColabQuotaSnapshot(NOW, 100.0, 0.0, 0)
        cls.policy = ColabQuotaPolicy()
        cls.colab = ColabRunRecord(
            run_id="run-trial", job_uuid="job-trial", session_name="test", backlog_id=cls.backlog.backlog_id,
            experiment_id=None, backend=ComputeBackend.COLAB_T4, state=ColabRunState.COMPLETED,
            started_at_utc=NOW, finished_at_utc=NOW, actual_cu_spent=0.12, post_active_assignments=0,
        )

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="mf_cycle_")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = FactoryStore(self.root / "registry" / "factory.db", allowed_write_roots=[self.root])
        self.store.initialize()
        self.store.seed_atomic([self.source], [self.backlog])
        self.cycles = self.root / "cycles"
        self.directory = self.cycles / "trial"
        self.synth = Mock(side_effect=self._synth)
        self.train = Mock(side_effect=self._train)
        self.evaluate = Mock(side_effect=self._evaluate)
        self.runner = ClosedLoopCycleRunner(
            self.store, self.cycles, allowed_write_roots=[self.root], synth_executor=self.synth,
            train_executor=self.train, eval_executor=self.evaluate,
        )

    def _plan(self, **overrides):
        params = dict(
            cycle_id="trial", backlog_item=self.backlog, source_experiment=self.source,
            quota=self.quota, policy=self.policy, has_unconfirmed_release=False,
            max_usd_budget=0.25, max_cu_budget=1.0, wall_budget_s=1200, created_at_utc=NOW,
        )
        return plan_closed_loop_cycle(**(params | overrides))

    def _run(self, **overrides):
        return self.runner.run_cycle(self._plan(**overrides), self.backlog, self.source)

    def _synth(self, spec, synth_dir, max_budget_usd, dry_run):
        self.assertEqual(load_cycle_record(self.directory).state, CycleState.SYNTHESIZING)
        self.assertEqual(spec.hard_usd_cap, max_budget_usd)
        path = synth_dir / "accepted.jsonl"
        path.write_text(json.dumps(TRIPLET) + "\n", encoding="utf-8")
        return {"synth_jsonl_path": path, "accepted_triplets": 1, "actual_usd_spent": 0.0003}

    def _train(self, plan, bundle_dir, manifest, run_dir):
        self.assertEqual(load_cycle_record(self.directory).state, CycleState.TRAINING)
        self.assertEqual(verify_approved_bundle_manifest(bundle_dir, manifest, [self.directory]), manifest)
        self.assertEqual(set(manifest), {p.name for p in bundle_dir.iterdir()})
        self.assertEqual(CyclePlan.from_dict(json.loads((bundle_dir / "cycle_plan.json").read_text())), plan)
        artifacts = run_dir / "artifacts"
        artifacts.mkdir()
        (artifacts / "model.onnx").write_bytes(b"test export")
        result = {
            "artifacts_dir": artifacts, "model_sha256": hashlib.sha256(b"test export").hexdigest(),
            "actual_cu_spent": 0.0, "train_wall_secs": 14.5, "key_params": {"epochs": 2},
        }
        if plan.backend is not ComputeBackend.VINT_CPU:
            result.update(colab_run_record=self.colab.to_dict(), actual_cu_spent=self.colab.actual_cu_spent)
        return result

    def _evaluate(self, plan, source, training, eval_dir):
        self.assertEqual(load_cycle_record(self.directory).state, CycleState.EVALUATING)
        model = training["artifacts_dir"] / "model.onnx"
        self.assertEqual(hashlib.sha256(model.read_bytes()).hexdigest(), training["model_sha256"])
        return EvaluationBundle("exp-trial", self.candidate, self.baseline)

    def _check_isolation(self, state):
        record = load_cycle_record(self.directory)
        self.assertEqual(record.state, state)
        self.assertIsNone(record.produced_experiment_id)
        self.assertIsNone(record.verdict)
        self.assertIsNotNone(record.finished_at_utc)
        self.assertEqual(self.store.list_experiments(), [self.source])
        self.assertEqual(self.store.list_backlog(), [self.backlog])
        assert_clean_payload(record.to_dict())

    def test_plan_measured_only_serialization_and_budget_guards(self):
        self.assertEqual(self.source.verdict, Verdict.HOLD)
        self.assertEqual(self.source.primary_cause, FailureRootCause.DATA_WALL)
        plan = self._plan()
        self.assertEqual(plan, CyclePlan.from_dict(json.loads(json.dumps(plan.to_dict()))))
        self.assertEqual(plan.target_slices, (DEFICIT,))
        self.assertEqual(plan.zerocot_spec.targets[0].source_slice_id, DEFICIT.slice_id)
        self.assertLessEqual(plan.zerocot_spec.estimated_total_usd, plan.max_usd_budget)
        self.assertEqual(plan.estimated_cu, 0.6533)
        self.assertIsNone(self._plan(max_usd_budget=0).zerocot_spec)
        self.assertIsNone(self._plan(override_deficits=[]).zerocot_spec)
        self.assertIsNone(self._plan(override_deficits=[replace(DEFICIT, missed_count=0)]).zerocot_spec)
        for options in (
            dict(has_unconfirmed_release=True), dict(quota=replace(self.quota, active_assignments=1)),
            dict(quota=replace(self.quota, balance_cu=25.5)), dict(max_cu_budget=0.65),
            dict(max_usd_budget=float("nan")), dict(wall_budget_s=3601), dict(cycle_id="../bad"),
            dict(has_unconfirmed_release=True, backend_override=ComputeBackend.VINT_CPU),
        ):
            with self.subTest(options=options), self.assertRaises(ValidationError):
                self._run(**options)
        self.assertFalse(self.cycles.exists())
        self.synth.assert_not_called()
        self.train.assert_not_called()
        self.evaluate.assert_not_called()

    def test_promote_full_cycle_card_and_manual_followup_once(self):
        record = self._run()
        self.assertEqual(record.state, CycleState.RECORDED, record)
        self.assertEqual(record.verdict.value, "PROMOTE_CANDIDATE")
        self.assertEqual(record.actual_usd_spent, 0.0003)
        self.assertEqual(record.actual_cu_spent, 0.12)
        self.assertEqual(record, load_cycle_record(self.directory))
        self.assertEqual(record, CycleRecord.from_dict(record.to_dict()))
        self.assertEqual(list_cycle_records(self.cycles), [record])
        self.assertEqual([s["state"] for s in record.stage_history],
                         ["planned", "synthesizing", "bundle_ready", "training", "evaluating", "recorded"])
        self.assertEqual(stat.S_IMODE(self.directory.stat().st_mode), 0o700)
        state = self.directory / "cycle_state.json"
        self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)
        self.assertEqual(json.loads(state.read_text())["state"], CycleState.RECORDED.value)
        manifest_bytes = (self.directory / "bundle_manifest.json").read_bytes()
        self.assertEqual(hashlib.sha256(manifest_bytes).hexdigest(), record.bundle_manifest_sha256)
        self.assertEqual(self.store.get_colab_run(record.colab_run_id), self.colab)
        experiment = self.store.get_experiment(record.produced_experiment_id)
        self.assertEqual(experiment.verdict, record.verdict)
        self.assertEqual(experiment.candidate_eval.export_proof, self.candidate.export_proof)
        self.assertEqual(experiment.artifact_sha256, hashlib.sha256(b"test export").hexdigest())
        self.assertEqual(experiment.dataset.row_count, 1)
        self.assertEqual(experiment.dataset.sha256, json.loads(manifest_bytes)["synth_triplets.jsonl"])
        self.assertEqual(experiment.training.duration_seconds, 14.5)
        self.assertEqual(experiment.training.cu_spent, record.actual_cu_spent)
        self.assertEqual(experiment.distillation.cost_usd, record.actual_usd_spent)
        self.assertTrue(experiment.plain_card.style_lint_passed)
        self.assertEqual(lint_plain_card(experiment.plain_card), (True, ()))
        self.assertIn("staging", self.store.list_backlog(status=BacklogStatus.READY)[0].title_ru)
        self.assertEqual(self.store.list_backlog(status=BacklogStatus.DONE), [replace(self.backlog, status=BacklogStatus.DONE)])
        task, = self.store.list_backlog(status=BacklogStatus.READY)
        self.assertEqual((task.priority, task.backlog_id), ("P0", record.followup_backlog_id))
        self.assertEqual((task.recommended_backend, task.estimated_cu, task.estimated_usd), (ComputeBackend.VINT_CPU, 0, 0))
        self.assertEqual(self._run(), record)
        self.synth.assert_called_once()
        self.train.assert_called_once()
        self.evaluate.assert_called_once()

    def test_hold_uses_new_measured_slices_and_proposes_next_spec(self):
        deficits = (replace(DEFICIT, slice_id="icd10_plus_ref"), replace(DEFICIT, slice_id="business_numeric_clean"))
        self.evaluate.side_effect = None
        self.evaluate.return_value = EvaluationBundle("exp-trial", replace(self.weak, slice_deficits=deficits), self.baseline)
        record = self._run()
        self.assertEqual(record.state, CycleState.RECORDED)
        self.assertEqual(record.verdict, Verdict.HOLD)
        experiment = self.store.get_experiment(record.produced_experiment_id)
        self.assertEqual(experiment.primary_cause, FailureRootCause.DATA_WALL)
        spec_path = self.directory / "eval" / "zerocot_spec.json"
        spec = ZeroCotDatasetSpec.from_dict(json.loads(spec_path.read_text()))
        self.assertEqual(spec, experiment.verification.zerocot_spec)
        self.assertEqual(spec.source_experiment_id, experiment.experiment_id)
        task, = self.store.list_backlog(status=BacklogStatus.READY)
        self.assertEqual(task.priority, "P0")
        self.assertEqual(task.backlog_id, record.followup_backlog_id)
        self.assertEqual(task.estimated_usd, spec.estimated_total_usd)
        self.assertIn("Zero-CoT", task.title_ru)
        for item in deficits:
            self.assertIn(item.slice_id, task.title_ru)
        self.assertNotIn(DEFICIT.slice_id, task.title_ru)
        self.assertNotIn("\u2014", json.dumps(task.to_dict(), ensure_ascii=False))

    def test_cpu_without_synthesis_needs_no_colab_balance(self):
        record = self._run(backend_override=ComputeBackend.VINT_CPU, max_cu_budget=0, max_usd_budget=0,
                           quota=replace(self.quota, balance_cu=0, active_assignments=1))
        self.assertEqual(record.state, CycleState.RECORDED)
        self.synth.assert_not_called()
        self.assertFalse((self.directory / "bundle" / "synth_triplets.jsonl").exists())
        self.assertEqual(record.actual_cu_spent, 0)
        self.assertFalse(self.store.get_experiment(record.produced_experiment_id).distillation.used)

    def test_refine_and_archive_from_report(self):
        for cause, word in (("QUANTIZATION_WALL", "SmoothQuant"), ("CALIBRATION_WALL", "calibration")):
            report = replace(self.source.verification, primary_cause=FailureRootCause(cause), zerocot_spec=None)
            task = derive_followup_backlog_item(self.backlog, self.source, report, "refine")
            self.assertEqual(task.priority, "P1")
            self.assertIn(word, task.title_ru)
        report = interpret_evaluation("source", replace(self.weak, vmhwm_mib=2048, model_size_mib=1500), self.baseline)
        self.assertEqual(report.verdict, Verdict.DROP)
        task = derive_followup_backlog_item(self.backlog, self.source, report, "archive")
        self.assertEqual((task.status, task.priority), (BacklogStatus.DROPPED, "ARCHIVED"))
        self.assertEqual((task.drop_reason_ru, task.return_trigger_ru), (report.summary_ru, report.return_trigger_ru))

    def test_synthesis_failure_stops_training_and_sanitizes_error(self):
        self.synth.side_effect = RuntimeError("private prompt " + "".join(("sk", "-", "x" * 28)))
        self._run()
        self.train.assert_not_called()
        self.evaluate.assert_not_called()
        self._check_isolation(CycleState.FAILED)
        self.assertNotIn("private prompt", (self.directory / "cycle_state.json").read_text())

    def test_train_failure_stops_evaluation(self):
        self.train.side_effect = RuntimeError("private executor state")
        record = self._run()
        self.evaluate.assert_not_called()
        self.assertEqual(record.actual_usd_spent, 0.0003)
        self._check_isolation(CycleState.FAILED)

    def test_train_nonzero_exit_without_exception_never_reaches_eval(self):
        self.train.side_effect = lambda *args: self._train(*args) | {"exit_code": 17}
        record = self._run()
        self.assertEqual(record.actual_cu_spent, 0.12)
        self.evaluate.assert_not_called()
        self._check_isolation(CycleState.FAILED)

    def test_train_overrun_preserves_spending_but_aborts_before_eval(self):
        self.colab = replace(self.colab, actual_cu_spent=1.1)
        record = self._run()
        self.assertEqual(record.actual_cu_spent, 1.1)
        self.evaluate.assert_not_called()
        self._check_isolation(CycleState.ABORTED)

    def test_pilot_without_evaluated_model_cannot_promote(self):
        self.train.side_effect = lambda *args: self._train(*args) | {"pilot_only": True}
        self._run()
        self.evaluate.assert_not_called()
        self._check_isolation(CycleState.ABORTED)

    def test_bad_graph_proof_cannot_promote(self):
        proof = replace(self.candidate.export_proof, excluded_nodes_quantized=1)
        self.evaluate.side_effect = None
        self.evaluate.return_value = EvaluationBundle("exp-trial", replace(self.candidate, export_proof=proof), self.baseline)
        record = self._run()
        self.assertEqual(record.verdict, Verdict.HOLD)
        self.assertFalse(self.store.get_experiment(record.produced_experiment_id).verification.promotion_ready)

    def test_evaluation_failure_leaves_no_experiment(self):
        self.evaluate.side_effect = ValueError("private evaluation")
        self._run()
        self._check_isolation(CycleState.FAILED)

    def test_mismatched_evaluated_export_never_enters_registry(self):
        self.evaluate.side_effect = None
        self.evaluate.return_value = EvaluationBundle("exp-trial", self.candidate, self.baseline, "a" * 64)
        self._run()
        self._check_isolation(CycleState.ABORTED)
        self.assertFalse((self.directory / "eval" / "verification_report.json").exists())

    def test_dirty_synthesis_is_rejected_before_train_even_above_text_scan_limit(self):
        def dirty(*args):
            result = self._synth(*args)
            fake = "".join(("sk", "-", "q" * 32))
            with result["synth_jsonl_path"].open("a", encoding="utf-8") as stream:
                stream.write(" " * 2_097_153 + json.dumps({"text": fake}) + "\n")
            return result
        self.synth.side_effect = dirty
        self._run()
        self._check_isolation(CycleState.ABORTED)
        self.assertFalse((self.directory / "bundle").exists())
        self.train.assert_not_called()
        self.evaluate.assert_not_called()

    def test_bundle_rejects_symlink_and_escaped_private_fields(self):
        path = self.root / "input.jsonl"
        path.write_text('{"reasoning\\u005fcontent":"hidden"}\n', encoding="utf-8")
        link = self.root / "link.jsonl"
        link.symlink_to(path)
        for source in (path, link):
            with self.assertRaises(PrivacyViolationError):
                build_colab_training_bundle(self._plan(), self.root / "bundle", synth_jsonl_path=source,
                                            allowed_write_roots=[self.root])

    def test_cost_overrun_stops_before_training(self):
        self.synth.side_effect = lambda *args: self._synth(*args) | {"actual_usd_spent": 0.251}
        record = self._run()
        self.assertEqual(record.actual_usd_spent, 0.251)
        self.train.assert_not_called()
        self._check_isolation(CycleState.ABORTED)

    def test_unconfirmed_release_prevents_evaluation_and_next_cycle(self):
        unconfirmed = replace(self.colab, state=ColabRunState("release_unconfirmed"))
        self.train.side_effect = lambda *args: self._train(*args) | {"colab_run_record": unconfirmed}
        self._run()
        self._check_isolation(CycleState.ABORTED)
        self.assertEqual(self.store.has_unconfirmed_release(), unconfirmed)
        self.assertEqual(self._run(cycle_id="second").state, CycleState.ABORTED)
        self.synth.assert_called_once()
        self.train.assert_called_once()
        self.evaluate.assert_not_called()

    def test_followup_insert_failure_rolls_back_both_earlier_writes(self):
        db = sqlite3.connect(self.store.db_path)
        try:
            db.execute("""
                CREATE TRIGGER fail_followup BEFORE INSERT ON backlog_items
                WHEN NEW.backlog_id LIKE '%-followup'
                BEGIN SELECT RAISE(ABORT, 'injected failure'); END
            """)
        finally:
            db.close()
        self._run()
        self._check_isolation(CycleState.FAILED)

    def test_interrupt_after_sqlite_commit_repairs_checkpoint_without_replay(self):
        save = cycle_runner._save

        def interrupt(directory, record):
            if record.state == CycleState.RECORDED:
                raise OSError("interrupted checkpoint")
            return save(directory, record)

        with patch.object(cycle_runner, "_save", side_effect=interrupt), self.assertRaises(OSError):
            self._run()
        self.assertEqual(load_cycle_record(self.directory).state, CycleState.EVALUATING)
        self.assertIsNotNone(self.store.get_experiment("exp-trial"))
        recovered = self._run()
        self.assertEqual(recovered.state, CycleState.RECORDED)
        self.assertEqual(recovered, load_cycle_record(self.directory))
        self.assertEqual(len(self.store.list_backlog()), 2)
        self.synth.assert_called_once()
        self.train.assert_called_once()
        self.evaluate.assert_called_once()

    def test_interruption_during_training_cannot_repeat_paid_work(self):
        self.train.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self._run()
        self.assertEqual(self._run().state, CycleState.TRAINING)
        self.synth.assert_called_once()
        self.train.assert_called_once()
        self.evaluate.assert_not_called()
        with self.assertRaises(ValidationError):
            self._run(max_usd_budget=0)

    def test_pilot_executes_locally_and_status_verifies_real_artifact_bytes(self):
        bundle = self.root / "pilot"
        source = self.root / "synth.jsonl"
        source.write_text(json.dumps(TRIPLET) + "\n", encoding="utf-8")
        plan = self._plan(dry_run=True)
        manifest = build_colab_training_bundle(plan, bundle, synth_jsonl_path=source, allowed_write_roots=[self.root])
        self.assertEqual(set(manifest), {"cycle_plan.json", "bundle_meta.json", "run_colab_job.py", "synth_triplets.jsonl"})
        self.assertFalse(any(isinstance(n, ast.Assert) for n in ast.walk(ast.parse((bundle / "run_colab_job.py").read_text()))))
        subprocess.run([sys.executable, "-OB", str(bundle / "run_colab_job.py")], cwd=bundle,
                       check=True, capture_output=True, timeout=10)
        status = json.loads((bundle / "outputs" / "status.json").read_text())
        self.assertEqual(status, json.loads((bundle / "job_status.json").read_text()))
        self.assertEqual(status["status"], "completed")
        self.assertEqual(status["artifacts"], status["artifact_entries"])
        self.assertEqual(json.loads((bundle / "outputs" / "pilot.json").read_text())["rows"], 1)
        digests = {name: hashlib.sha256((bundle / name).read_bytes()).hexdigest() for name in status["artifacts"]}
        self.assertEqual(validate_remote_job_status(status, digests), (True, ()))
        self.assertFalse(validate_remote_job_status(status, {})[0])

    def test_colab_adapter_uses_real_preparation_and_dry_run_without_allocation(self):
        plan = self._plan(dry_run=True, max_usd_budget=0)
        bundle = self.root / "pilot"
        manifest = build_colab_training_bundle(plan, bundle, allowed_write_roots=[self.root])
        runner = ColabRunner(
            colab_bin=self.root / "no-real-cli", state_dir=self.root / "state", policy=self.policy,
            allowed_read_roots=[self.root], allowed_write_roots=[self.root],
        )
        with patch.object(runner, "probe_usage", return_value=self.quota) as probe, \
                patch.object(runner, "_run_colab_cli", side_effect=AssertionError("unexpected CLI")) as cli:
            result = ColabTrainAdapter(runner)(plan, bundle, manifest, self.root / "run")
        self.assertEqual(result["colab_run_record"].state, ColabRunState.PLANNED)
        probe.assert_called_once()
        cli.assert_not_called()

    def test_zerocot_synth_adapter_live_and_dry_run_integration(self):
        plan = self._plan(cycle_id="cycle-zc-live", max_usd_budget=0.50, dry_run=False)
        calls = []

        stratum_id = plan.zerocot_spec.targets[0].stratum_id

        def fake_transport(payload):
            calls.append(payload)
            batch = [
                {
                    "stratum_id": stratum_id,
                    "private_text": f"Пациент из группы {len(calls)}-{i} сдал карту ID-90{i} и МКБ-10 J06.{i}",
                    "clean_text": f"Справочник МКБ-10 J06.{i} раздел {len(calls)} без персональных данных.",
                    "counterfactual_text": f"Аналитическая сводка по коду J06.{i} и шаблону ref-{len(calls)}-{i} без ФИО.",
                }
                for i in range(8)
            ]
            return {
                "choices": [{"message": {"content": json.dumps({"triplets": batch}, ensure_ascii=False)}}],
                "usage": {
                    "prompt_tokens": 200,
                    "prompt_cache_hit_tokens": 100,
                    "prompt_cache_miss_tokens": 100,
                    "completion_tokens": 400,
                },
            }

        def train_live(plan_arg, bundle_dir, manifest, run_dir):
            artifacts = run_dir / "artifacts"
            artifacts.mkdir()
            (artifacts / "model.onnx").write_bytes(b"test export zc")
            return {
                "artifacts_dir": artifacts,
                "model_sha256": hashlib.sha256(b"test export zc").hexdigest(),
                "actual_cu_spent": self.colab.actual_cu_spent,
                "colab_run_record": self.colab.to_dict(),
                "train_wall_secs": 12.0,
            }

        def eval_live(plan_arg, source, training, eval_dir):
            return EvaluationBundle("exp-zc-live", self.candidate, self.baseline)

        adapter = ZeroCotSynthAdapter(transport_fn=fake_transport)
        live_runner = ClosedLoopCycleRunner(
            self.store, self.cycles, allowed_write_roots=[self.root],
            train_executor=train_live, eval_executor=eval_live, synth_executor=adapter,
        )
        record = live_runner.run_cycle(plan, self.backlog, self.source)
        self.assertEqual(record.state, CycleState.RECORDED)
        self.assertGreater(len(calls), 0)
        self.assertGreater(record.actual_usd_spent, 0.0)
        self.assertLessEqual(record.actual_usd_spent, 0.50)
        self.assertEqual(record.produced_experiment_id, "exp-zc-live")

        dry_plan = self._plan(cycle_id="cycle-zc-dry", max_usd_budget=0.50, dry_run=True)
        dry_calls = []

        def forbidden_transport(payload):
            dry_calls.append(payload)
            raise RuntimeError("dry run must not invoke transport")

        def train_dry(plan_arg, bundle_dir, manifest, run_dir):
            artifacts = run_dir / "artifacts"
            artifacts.mkdir()
            return {
                "artifacts_dir": artifacts,
                "actual_cu_spent": 0.0,
                "colab_run_record": replace(self.colab, state=ColabRunState.PLANNED, actual_cu_spent=0.0).to_dict(),
            }

        dry_runner = ClosedLoopCycleRunner(
            self.store, self.cycles, allowed_write_roots=[self.root],
            train_executor=train_dry, eval_executor=eval_live,
            synth_executor=ZeroCotSynthAdapter(transport_fn=forbidden_transport),
        )
        dry_record = dry_runner.run_cycle(dry_plan, self.backlog, self.source)
        self.assertEqual(dry_calls, [])
        self.assertEqual(dry_record.actual_usd_spent, 0.0)
        self.assertEqual(dry_record.state, CycleState.ABORTED)

    def test_pilot_only_refuses_even_with_external_artifact_sha256(self):
        self.train.side_effect = lambda *args: self._train(*args) | {"pilot_only": True}
        self.evaluate.side_effect = RuntimeError("evaluator must never be called for pilot_only")
        record = self._run()
        self.assertEqual(record.state, CycleState.ABORTED)
        self.evaluate.assert_not_called()
        self._check_isolation(CycleState.ABORTED)

    def test_synthesis_digest_mismatch_aborts_before_training(self):
        def synth_with_tampered_digest(spec, synth_dir, max_budget_usd, dry_run):
            path = synth_dir / "accepted.jsonl"
            path.write_text(json.dumps(TRIPLET) + "\n", encoding="utf-8")
            return {
                "synth_jsonl_path": path,
                "accepted_triplets": 1,
                "actual_usd_spent": 0.0003,
                "output_jsonl_sha256": "b" * 64,
            }

        self.synth.side_effect = synth_with_tampered_digest
        record = self._run()
        self.assertEqual(record.state, CycleState.ABORTED)
        self.train.assert_not_called()
        self._check_isolation(CycleState.ABORTED)

    def test_missing_colab_record_or_unconfirmed_post_assignments_aborts(self):
        def train_no_colab(plan, bundle_dir, manifest, run_dir):
            res = self._train(plan, bundle_dir, manifest, run_dir)
            res.pop("colab_run_record", None)
            return res

        self.directory = self.cycles / "missing-colab-rec"
        self.train.side_effect = train_no_colab
        record_missing = self._run(cycle_id="missing-colab-rec")
        self.assertEqual(record_missing.state, CycleState.ABORTED)
        self.evaluate.assert_not_called()

        self.directory = self.cycles / "none-post-assign"
        self.colab = replace(self.colab, post_active_assignments=None)
        self.train.side_effect = self._train
        record_none = self._run(cycle_id="none-post-assign")
        self.assertEqual(record_none.state, CycleState.ABORTED)
        self.evaluate.assert_not_called()

    def test_crash_repair_tolerates_different_plan_created_timestamp(self):
        plan_t1 = self._plan(cycle_id="repair-ts", created_at_utc="2026-12-29T12:00:00Z")
        plan_t2 = self._plan(cycle_id="repair-ts", created_at_utc="2026-12-29T12:00:05Z")
        self.directory = self.cycles / "repair-ts"
        real_save = cycle_runner._save
        calls = {"n": 0}

        def fail_final_save(directory, record):
            calls["n"] += 1
            if record.state is CycleState.RECORDED:
                raise OSError("simulated crash after sqlite commit")
            return real_save(directory, record)

        with patch.object(cycle_runner, "_save", side_effect=fail_final_save):
            with self.assertRaises(OSError):
                self.runner.run_cycle(plan_t1, self.backlog, self.source)

        self.assertEqual(load_cycle_record(self.directory).state, CycleState.EVALUATING)
        repaired = self.runner.run_cycle(plan_t2, self.backlog, self.source)
        self.assertEqual(repaired.state, CycleState.RECORDED)
        self.assertEqual(self.synth.call_count, 1)
        self.assertEqual(self.train.call_count, 1)

    def test_cli_zerocot_synth_and_run_cycle_fail_closed(self):
        factory_script = Path(__file__).resolve().parents[1] / "factory.py"
        data_dir = self.root / "cli_data"
        data_dir.mkdir()
        spec_path = data_dir / "spec.json"
        spec_path.write_text(json.dumps(self._plan().zerocot_spec.to_dict()), encoding="utf-8")
        out_dir = data_dir / "zc_out"
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))

        # 1. zerocot-synth dry-run must succeed cleanly (no repo_root TypeError).
        proc = subprocess.run(
            [
                sys.executable, "-OB", str(factory_script),
                "--data-dir", str(data_dir),
                "zerocot-synth", "--spec-json", str(spec_path), "--out-dir", str(out_dir), "--max-usd", "0.25",
            ],
            capture_output=True, text=True, env=env, timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        receipt = json.loads(proc.stdout)
        self.assertEqual(receipt["status"], "dry_run")
        self.assertEqual(receipt["calls_attempted"], 0)

        # 2. Abbreviated --ex must be rejected (allow_abbrev=False).
        abbr = subprocess.run(
            [
                sys.executable, "-OB", str(factory_script),
                "--data-dir", str(data_dir),
                "zerocot-synth", "--spec-json", str(spec_path), "--out-dir", str(out_dir), "--ex",
            ],
            capture_output=True, text=True, env=env, timeout=20,
        )
        self.assertNotEqual(abbr.returncode, 0)

        # 3. run-cycle --execute without --eval-bundle-json fails upfront before any spend.
        seed_proc = subprocess.run(
            [sys.executable, "-OB", str(factory_script), "--data-dir", str(data_dir), "seed"],
            capture_output=True, text=True, env=env, timeout=20,
        )
        self.assertEqual(seed_proc.returncode, 0, seed_proc.stderr)
        no_eval = subprocess.run(
            [
                sys.executable, "-OB", str(factory_script), "--data-dir", str(data_dir),
                "run-cycle",
                "--backlog-id", "bl-p0-student-globaltail-v7c-wave6",
                "--source-experiment-id", "exp-wave5-test1-globaltail-v7c",
                "--execute",
            ],
            capture_output=True, text=True, env=env, timeout=20,
        )
        self.assertEqual(no_eval.returncode, 2)
        self.assertIn("eval-bundle-json", no_eval.stderr)

        # 4. Upfront eval-bundle validation rejects empty ID, wrong role, reasoning_content, bad SHA BEFORE any spend.
        bad_payloads = [
            {"experiment_id": "   ", "candidate": self.candidate.to_dict()},
            {
                "experiment_id": "exp-wrong-role",
                "candidate": replace(self.candidate, role=ModelRole.TEACHER).to_dict(),
            },
            {
                "experiment_id": "exp-bad-sha",
                "candidate": self.candidate.to_dict(),
                "artifact_sha256": "not-a-sha256",
            },
            {
                "experiment_id": "exp-reasoning",
                "candidate": self.candidate.to_dict(),
                "reasoning_content": "hidden chain",
            },
        ]
        for idx, payload in enumerate(bad_payloads):
            bad_file = data_dir / f"bad_eval_{idx}.json"
            bad_file.write_text(json.dumps(payload), encoding="utf-8")
            bad_proc = subprocess.run(
                [
                    sys.executable, "-OB", str(factory_script), "--data-dir", str(data_dir),
                    "run-cycle",
                    "--backlog-id", "bl-p0-student-globaltail-v7c-wave6",
                    "--source-experiment-id", "exp-wave5-test1-globaltail-v7c",
                    "--backend", "vint_cpu",
                    "--eval-bundle-json", str(bad_file),
                    "--execute",
                ],
                capture_output=True, text=True, env=env, timeout=20,
            )
            self.assertEqual(bad_proc.returncode, 2, f"Expected exit 2 for bad_payloads[{idx}]: {bad_proc.stdout}")
            self.assertFalse((data_dir / "cycles").exists(), "Bad eval bundle must fail before creating cycles dir")

    def test_zero_ast_assert_in_all_three_files(self):
        root = Path(__file__).resolve().parents[1] / "src" / "model_factory"
        for path in (Path(__file__), root / "domain/cycle_planner.py", root / "shell/cycle_runner.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            self.assertEqual([n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)], [])


if __name__ == "__main__":
    unittest.main()

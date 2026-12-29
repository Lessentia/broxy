"""Durable execution of a single cycle. Never retry a paid effect on restart.

The cycle directory reserves its ID. A repeated run only reads the checkpoint or
repairs the final SQLite-to-file handoff. An interrupted external stage stays
visible for manual reconciliation against the executor's own durable records.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
from typing import Any, Mapping, Protocol, Sequence

from model_factory.domain.colab_policy import estimate_cu, validate_sha256_hex
from model_factory.domain.cycle_planner import (
    CyclePlan, CycleRecord, CycleState, derive_followup_backlog_item,
)
from model_factory.domain.explainer import build_plain_card
from model_factory.domain.privacy_guard import (
    assert_clean_payload, assert_clean_text, assert_path_allowed_for_read,
    assert_path_allowed_for_write, fsync_directory, verify_approved_bundle_manifest,
)
from model_factory.domain.types import (
    BacklogItem, BacklogStatus, ColabRunRecord, ColabRunState, ComputeBackend,
    DatasetProvenance, DistillationInfo, EvalSnapshot, ExperimentRecord,
    PrivacyViolationError, TrainingRunSpec, ValidationError, VerificationReport,
    ZeroCotDatasetSpec, require_dict, require_float, require_int, require_mapping, require_str,
)
from model_factory.shell.colab_runner import ColabRunner
from model_factory.shell.store import FactoryStore
from model_factory.shell.verifier import verify_and_write_report
from model_factory.shell.zerocot_synth import NUSD_PER_USD, run_zerocot_synthesis


@dataclass(frozen=True)
class EvaluationBundle:
    """Offline measurements including the candidate's graph/export proof, never a verdict."""

    experiment_id: str
    candidate: EvalSnapshot
    baseline: EvalSnapshot | None = None
    artifact_sha256: str | None = None


class SynthExecutor(Protocol):
    """Return synth_jsonl_path inside synth_dir and actual_usd_spent, including rejected calls."""

    def __call__(self, spec: ZeroCotDatasetSpec, synth_dir: Path, max_budget_usd: float,
                 dry_run: bool) -> Mapping[str, Any]: ...


class TrainExecutor(Protocol):
    """Return artifacts_dir, actual_cu_spent, optional colab_run_record and training metadata."""

    def __call__(self, plan: CyclePlan, bundle_dir: Path, manifest: Mapping[str, str],
                 run_dir: Path) -> Mapping[str, Any]: ...


class EvalExecutor(Protocol):
    def __call__(self, plan: CyclePlan, source_experiment: ExperimentRecord,
                 train_result: Mapping[str, Any], eval_dir: Path) -> EvaluationBundle: ...


class _Refusal(ValidationError):
    """A policy, budget or release guard stopped this cycle."""


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _json_bytes(value: Mapping[str, Any]) -> bytes:
    assert_clean_payload(value)
    text = json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"
    assert_clean_text(text)
    return text.encode("utf-8")


def _atomic_write(target: Path, content: bytes) -> None:
    path = assert_path_allowed_for_write(target, [target.parent])
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".cycle-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        fsync_directory(path.parent)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _private_dir(path: Path, *, exist_ok: bool = False) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=exist_ok)
    if path.is_symlink() or any(path.iterdir()):
        raise PrivacyViolationError("Expected an empty private directory")
    path.chmod(0o700)
    fsync_directory(path.parent)
    return path


# Colab exec -f can run inside a notebook with no __file__. Only aggregate
# measurements leave the pilot. They cannot stand in for offline model scores.
_PILOT = r'''import hashlib
import json
import os
from pathlib import Path
import tempfile
import time

root = Path(__file__).resolve().parent if "__file__" in globals() else Path("/content")
out = root / "outputs"
out.mkdir(mode=0o700, exist_ok=True)


def save(path, value):
    data = (json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode()
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temp).unlink(missing_ok=True)
    return hashlib.sha256(data).hexdigest()


start = time.monotonic()
entries = {}
status = dict(exit_code=1, status="failed", timed_out=False, budget_exhausted=False,
              artifacts=entries, artifact_entries=entries,
              gpu={"device_visible": Path("/dev/nvidia0").exists(), "used": False})
try:
    plan = json.loads((root / "cycle_plan.json").read_text(encoding="utf-8"))
    deadline = start + min(30, plan["wall_budget_s"])
    meta = json.loads((root / "bundle_meta.json").read_text(encoding="utf-8"))
    # Fit a byte-frequency model in one bounded pass and emit only aggregate
    # statistics. The no-data mode probes the same code on a fixed test input.
    counts = [0] * 256
    rows = 0
    if meta["has_synth"]:
        with (root / "synth_triplets.jsonl").open("rb") as stream:
            for line in stream:
                if time.monotonic() >= deadline:
                    raise TimeoutError
                if not line.strip():
                    continue
                if not isinstance(json.loads(line), dict):
                    raise ValueError
                for byte in line:
                    counts[byte] += 1
                rows += 1
                if rows >= 4096:
                    break
        if not rows:
            raise ValueError
    else:
        for byte in b"synthetic probe" * 1024:
            counts[byte] += 1
    if time.monotonic() >= deadline:
        raise TimeoutError
    result = dict(workload="byte_frequency_pilot", rows=rows, bytes_seen=sum(counts),
                  peak_frequency=round(max(counts) / sum(counts), 6), dry_run=plan["dry_run"])
    entries["outputs/pilot.json"] = save(out / "pilot.json", result)
    status.update(status="completed", exit_code=0)
except TimeoutError:
    status.update(status="timeout", timed_out=True, budget_exhausted=True)
except Exception:
    status["error"] = "pilot_failed"
status["elapsed_s"] = round(time.monotonic() - start, 6)
save(out / "status.json", status)
save(root / "job_status.json", status)
if status["exit_code"]:
    raise SystemExit(status["exit_code"])
'''


def _validated_triplets(path: Path, roots: Sequence[Path]) -> tuple[bytes, int]:
    source = assert_path_allowed_for_read(path, roots)
    if not source.is_file():
        raise ValidationError("Missing synthesis output")
    raw = source.read_bytes()
    # Scan the exact bytes staged, even above the manifest guard's text limit.
    # Parse as well to catch escaped private fields and escaped PII.
    text = raw.decode("utf-8")
    assert_clean_text(text, location="synth_triplets")
    count = 0
    for line in text.splitlines():
        if line.strip():
            row = require_mapping(json.loads(line), "triplet")
            assert_clean_payload(row, location="triplet")
            count += 1
    if not count:
        raise ValidationError("Empty synthesis output")
    return raw, count


def build_colab_training_bundle(
    plan: CyclePlan,
    bundle_dir: Path,
    *,
    synth_jsonl_path: Path | None = None,
    allowed_write_roots: Sequence[Path],
    repo_root: Path | None = None,
) -> dict[str, str]:
    """Stage a new allowlisted bundle. Reject unrelated files and unscanned input."""
    dest = assert_path_allowed_for_write(bundle_dir, allowed_write_roots, repo_root=repo_root)
    files = {"cycle_plan.json": _json_bytes(plan.to_dict()), "run_colab_job.py": _PILOT.encode()}
    rows = 0
    if synth_jsonl_path is not None:
        files["synth_triplets.jsonl"], rows = _validated_triplets(synth_jsonl_path, allowed_write_roots)
    files["bundle_meta.json"] = _json_bytes({
        "schema_version": 1, "cycle_id": plan.cycle_id, "workload": "byte_frequency_pilot",
        "has_synth": synth_jsonl_path is not None, "triplets": rows,
    })
    _private_dir(dest, exist_ok=True)
    manifest = {}
    for name, content in files.items():
        _atomic_write(dest / name, content)
        manifest[name] = hashlib.sha256(content).hexdigest()
    return verify_approved_bundle_manifest(dest, manifest, allowed_write_roots)


@dataclass(frozen=True)
class ZeroCotSynthAdapter:
    """Connect ZeroCotSynthesizer to ClosedLoopCycleRunner with fail-closed accounting."""

    forbidden_hashes: tuple[str, ...] = ()
    known_eval_hashes: tuple[str, ...] = ()
    transport_fn: Any = None
    now_fn: Any = None

    def __call__(
        self,
        spec: ZeroCotDatasetSpec,
        synth_dir: Path,
        max_budget_usd: float,
        dry_run: bool,
    ) -> Mapping[str, Any]:
        receipt = run_zerocot_synthesis(
            spec,
            synth_dir,
            max_budget_usd=max_budget_usd,
            allowed_write_roots=[synth_dir.parent],
            dry_run=dry_run,
            transport_fn=self.transport_fn,
            forbidden_hashes=self.forbidden_hashes,
            known_eval_hashes=self.known_eval_hashes,
            now_fn=self.now_fn,
        )
        committed_usd = receipt.committed_nusd / NUSD_PER_USD
        accounted_usd = max(receipt.actual_usd, committed_usd)
        if dry_run:
            return {
                "status": "dry_run",
                "synth_status": receipt.status,
                "actual_usd_spent": 0.0,
                "committed_usd": 0.0,
                "accepted_triplets": 0,
                "rejected_triplets": 0,
                "calls": 0,
                "synth_jsonl_path": Path(receipt.output_jsonl_path).name,
            }
        ok = receipt.status in ("completed", "budget_capped", "partial") and receipt.accepted_triplets > 0
        return {
            "status": "completed" if ok else "failed",
            "synth_status": receipt.status,
            "synth_jsonl_path": Path(receipt.output_jsonl_path).name,
            "actual_usd_spent": accounted_usd,
            "committed_usd": committed_usd,
            "accepted_triplets": receipt.accepted_triplets,
            "rejected_triplets": receipt.rejected_triplets,
            "calls": receipt.calls_attempted,
            "output_jsonl_sha256": receipt.output_jsonl_sha256,
            "budget_exhausted": receipt.status == "budget_capped" and receipt.accepted_triplets == 0,
        }


@dataclass(frozen=True)
class ColabTrainAdapter:
    """ColabRunner owns the serialized usage probe, preflight, lease and release checks."""

    runner: ColabRunner

    def __call__(self, plan: CyclePlan, bundle_dir: Path, manifest: Mapping[str, str],
                 run_dir: Path) -> Mapping[str, Any]:
        if plan.backend is ComputeBackend.VINT_CPU or self.runner.has_unconfirmed_release():
            raise _Refusal("Colab launch refused")
        if estimate_cu(plan.backend, plan.wall_budget_s, self.runner.policy) > plan.max_cu_budget:
            raise _Refusal("Current Colab rate exceeds the cycle budget")
        script = "run_colab_job.py"
        try:
            # prepare_run calls probe_usage under the shared Colab lock.
            self.runner.prepare_run(
                run_dir=run_dir, bundle_dir=bundle_dir, manifest_entries=manifest,
                backend=plan.backend, wall_budget_s=plan.wall_budget_s, backlog_id=plan.backlog_id,
                run_id=f"run-{plan.cycle_id}", remote_script_rel=script,
            )
        except RuntimeError as exc:
            raise _Refusal("Colab preflight refused") from exc
        # This checkout calls execution of a prepared lease execute_managed_run.
        run = self.runner.execute_managed_run(
            run_dir, remote_script_rel=script, manifest_entries=manifest, dry_run=plan.dry_run,
        )
        return {
            "colab_run_record": run, "artifacts_dir": run_dir / "artifacts",
            "actual_cu_spent": run.actual_cu_spent, "duration_seconds": run.elapsed_s,
            "method_ru": "Пробный подсчёт частот байтов / byte frequency pilot",
            "hardware_label": plan.backend.value, "pilot_only": True,
        }


def load_cycle_record(cycle_dir: Path) -> CycleRecord:
    """Read one private checkpoint without following a symlink or accepting a renamed cycle."""
    root = assert_path_allowed_for_read(cycle_dir, [cycle_dir.parent])
    path = assert_path_allowed_for_read(root / "cycle_state.json", [root])
    record = CycleRecord.from_dict(json.loads(path.read_text(encoding="utf-8")))
    if record.cycle_id != root.name:
        raise ValidationError("Cycle directory and checkpoint do not match")
    return record


def list_cycle_records(cycles_dir: Path) -> list[CycleRecord]:
    root = assert_path_allowed_for_read(cycles_dir, [cycles_dir.parent])
    if not root.exists():
        return []
    records = []
    for path in root.iterdir():
        if path.is_symlink():
            continue
        child = assert_path_allowed_for_read(path, [root])
        if child.is_dir() and (child / "cycle_state.json").is_file():
            records.append(load_cycle_record(child))
    return sorted(records, key=lambda r: (r.updated_at_utc, r.cycle_id), reverse=True)


def _transition(record: CycleRecord, state: CycleState, **changes: Any) -> CycleRecord:
    now = _now()
    terminal = state in (CycleState.FAILED, CycleState.ABORTED, CycleState.RECORDED)
    return replace(
        record, state=state, updated_at_utc=now, finished_at_utc=now if terminal else None,
        stage_history=(*record.stage_history, {"state": state.value, "at_utc": now}), **changes,
    )


def _save(directory: Path, record: CycleRecord) -> CycleRecord:
    _atomic_write(directory / "cycle_state.json", _json_bytes(record.to_dict()))
    return record


def _model_digest(training: Mapping[str, Any], bundle: EvaluationBundle) -> str | None:
    """Keep the ONNX export separate from the FP32 checkpoint and pilot statistics."""
    declared = training.get("model_sha256", training.get("artifact_sha256"))
    digests = {validate_sha256_hex(d) for d in (declared, bundle.artifact_sha256) if d is not None}
    artifacts = Path(training["artifacts_dir"])
    model = assert_path_allowed_for_read(artifacts / "model.onnx", [artifacts])
    if model.is_file():
        with model.open("rb") as handle:
            digests.add(hashlib.file_digest(handle, "sha256").hexdigest())
    if len(digests) > 1:
        raise _Refusal("Evaluated export digest mismatch")
    return next(iter(digests), None)


def _experiment(
    record: CycleRecord, backlog: BacklogItem, source: ExperimentRecord,
    training: Mapping[str, Any], duration: float, bundle: EvaluationBundle,
    report: VerificationReport, report_path: Path, manifest: Mapping[str, str], rows: int,
) -> ExperimentRecord:
    plan = record.plan
    spec = plan.zerocot_spec
    params = require_dict(training.get("key_params", {}), "key_params")
    if "ckpt_sha256" in training:
        params["ckpt_sha256"] = validate_sha256_hex(training["ckpt_sha256"])
    if spec:
        dataset = DatasetProvenance(
            name=spec.spec_id, sources=(spec.model,), licenses=spec.green_licenses,
            row_count=rows, sha256=manifest["synth_triplets.jsonl"],
            dedup_summary_ru="Принятые тройки / triplets. Отдельной оценки повторов нет.",
            leak_overlaps=bundle.candidate.leak_overlaps, real_pii_count=0,
        )
    elif "dataset" in training:
        dataset = DatasetProvenance.from_dict(training["dataset"])
    else:
        dataset = DatasetProvenance(
            name="Без нового синтеза", sources=(), licenses=(), row_count=0,
            dedup_summary_ru="Исполнитель не передал статистику набора.",
            leak_overlaps=bundle.candidate.leak_overlaps, real_pii_count=0,
        )
    run = TrainingRunSpec(
        backend=plan.backend, hardware_label=require_str(training.get("hardware_label", plan.backend.value), "hardware"),
        duration_seconds=require_float(training.get("duration_seconds", training.get("train_wall_secs", duration)),
                                       "duration_seconds", minimum=0),
        cu_spent=record.actual_cu_spent,
        method_ru=require_str(training.get("method_ru", "Обучение / training по плану цикла"), "method_ru"),
        key_params=params,
        review_sha256=validate_sha256_hex(training["review_sha256"]) if training.get("review_sha256") else None,
    )
    distillation = DistillationInfo(
        used=spec is not None, provider=spec.model if spec else "none",
        mode="Zero-CoT" if spec else "none", why_ru=plan.plan_rationale_ru,
        cost_usd=record.actual_usd_spent, reasoning_tokens_saved=0,
        gain_before_after_ru=f"{source.verdict.value} -> {report.verdict.value}. Вклад синтеза отдельно не измерялся.",
    )
    experiment = ExperimentRecord(
        experiment_id=report.experiment_id, name_ru=plan.title_ru, track=plan.track, role=plan.role,
        date_utc=_now(), verdict=report.verdict, primary_cause=report.primary_cause,
        contributing_causes=report.contributing_causes,
        artifact_sha256=bundle.artifact_sha256,
        source_report_ref=str(report_path), user_value_ru=backlog.user_benefit_ru,
        before_summary_ru=source.verification.summary_ru, after_summary_ru=report.summary_ru,
        dataset=dataset, training=run, distillation=distillation, baseline_eval=bundle.baseline,
        candidate_eval=bundle.candidate, verification=report,
    )
    card = build_plain_card(experiment)
    if not card.style_lint_passed:
        raise _Refusal("Plain card did not pass lint")
    return ExperimentRecord.from_dict(replace(experiment, plain_card=card).to_dict())


def _check_executor_status(result: Mapping[str, Any]) -> None:
    """A returned failure is just as final as an exception from an executor."""
    if result.get("timed_out") or result.get("budget_exhausted"):
        raise _Refusal("Executor budget exhausted")
    if require_int(result.get("exit_code", 0), "exit_code") != 0 or result.get("error"):
        raise RuntimeError("Executor reported failure")
    if result.get("status", "completed") not in ("completed", "success", "ok", "succeeded"):
        raise RuntimeError("Executor did not complete")


def _colab_record(result: Mapping[str, Any]) -> ColabRunRecord | None:
    raw = result.get("colab_run_record")
    if raw is None:
        return None
    if isinstance(raw, ColabRunRecord):
        raw = raw.to_dict()
    run = ColabRunRecord.from_dict(raw)
    # The executor owns diagnostic text. Never copy free-form errors to SQLite or the UI.
    if run.error_summary is not None:
        run = replace(run, error_summary="Colab job did not complete cleanly")
    assert_clean_payload(run.to_dict(), location="colab_run")
    return run


def _recorded(record: CycleRecord, experiment: ExperimentRecord) -> CycleRecord:
    return _transition(
        record, CycleState.RECORDED, produced_experiment_id=experiment.experiment_id,
        verdict=experiment.verdict, followup_backlog_id=record.stage_history[-1]["followup_backlog_id"],
    )


class ClosedLoopCycleRunner:
    """Execute a validated plan once. The caller supplies an initialized FactoryStore."""

    def __init__(
        self, store: FactoryStore, cycles_dir: Path, *,
        allowed_write_roots: Sequence[Path], train_executor: TrainExecutor, eval_executor: EvalExecutor,
        synth_executor: SynthExecutor | None = None, repo_root: Path | None = None,
    ) -> None:
        self.store = store
        self.cycles_dir = assert_path_allowed_for_write(cycles_dir, allowed_write_roots, repo_root=repo_root)
        self.repo_root = repo_root
        self.train_executor = train_executor
        self.eval_executor = eval_executor
        self.synth_executor = synth_executor

    def _existing(self, directory: Path, plan: CyclePlan) -> CycleRecord:
        record = load_cycle_record(directory)

        def _plan_identity(item: CyclePlan) -> CyclePlan:
            norm_spec = (
                replace(item.zerocot_spec, created_at_utc="")
                if item.zerocot_spec is not None
                else None
            )
            return replace(item, created_at_utc="", zerocot_spec=norm_spec)

        if _plan_identity(record.plan) != _plan_identity(plan):
            raise ValidationError("Cycle ID is already reserved for another plan")
        if record.state is CycleState.EVALUATING and record.stage_history:
            intent = record.stage_history[-1]
            if "pending_experiment_id" in intent:
                experiment = self.store.get_experiment(intent["pending_experiment_id"])
                if experiment is not None:
                    digest = hashlib.sha256(_json_bytes(experiment.to_dict())).hexdigest()
                    if digest != intent["experiment_sha256"]:
                        raise ValidationError("Committed experiment disagrees with checkpoint")
                    return _save(directory, _recorded(record, experiment))
        return record

    def _synthesize(self, directory: Path, record: CycleRecord) -> tuple[CycleRecord, Path | None]:
        plan = record.plan
        if plan.zerocot_spec is None:
            return record, None
        record = _save(directory, _transition(record, CycleState.SYNTHESIZING))
        if self.synth_executor is None:
            raise _Refusal("No synthesis executor")
        synth_dir = _private_dir(directory / "synth")
        result = self.synth_executor(plan.zerocot_spec, synth_dir, plan.max_usd_budget, plan.dry_run)
        usd = require_float(result.get("actual_usd_spent"), "actual_usd_spent", minimum=0)
        record = _save(directory, replace(record, actual_usd_spent=usd))
        if usd > plan.max_usd_budget or (plan.dry_run and usd):
            raise _Refusal("USD budget exceeded")
        if plan.dry_run and result.get("status") == "dry_run":
            summary = {"actual_usd_spent": 0.0, "accepted_triplets": 0, "calls": 0, "dry_run": True}
            record = _save(directory, replace(record, synth_summary=summary))
            return record, None
        _check_executor_status(result)
        assert_path_allowed_for_read(synth_dir, [directory])
        path = Path(result["synth_jsonl_path"])
        triplets = assert_path_allowed_for_read(synth_dir / path, [synth_dir])
        summary = {"actual_usd_spent": usd}
        for key in ("accepted_triplets", "rejected_triplets", "calls"):
            if key in result:
                summary[key] = require_int(result[key], key, minimum=0)
        if result.get("output_jsonl_sha256") is not None:
            summary["output_jsonl_sha256"] = validate_sha256_hex(result["output_jsonl_sha256"])
        record = _save(directory, replace(record, synth_summary=summary))
        return record, triplets

    def _bundle(
        self, directory: Path, record: CycleRecord, triplets: Path | None,
    ) -> tuple[CycleRecord, dict[str, str], int]:
        plan = record.plan
        bundle_dir = directory / "bundle"
        manifest = build_colab_training_bundle(
            plan, bundle_dir, synth_jsonl_path=triplets, allowed_write_roots=[directory], repo_root=self.repo_root,
        )
        rows = json.loads((bundle_dir / "bundle_meta.json").read_text(encoding="utf-8"))["triplets"]
        if record.synth_summary and rows != record.synth_summary.get("accepted_triplets", rows):
            raise _Refusal("Synthesis count mismatch")
        if (
            record.synth_summary
            and "output_jsonl_sha256" in record.synth_summary
            and triplets is not None
            and manifest.get("synth_triplets.jsonl") != record.synth_summary["output_jsonl_sha256"]
        ):
            raise _Refusal("Synthesis digest mismatch")
        manifest_bytes = _json_bytes(manifest)
        _atomic_write(directory / "bundle_manifest.json", manifest_bytes)
        record = _save(directory, _transition(
            record, CycleState.BUNDLE_READY, bundle_manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        ))
        return record, manifest, rows

    def _train(
        self, directory: Path, record: CycleRecord, manifest: Mapping[str, str],
    ) -> tuple[CycleRecord, Mapping[str, Any], float]:
        plan = record.plan
        bundle_dir = directory / "bundle"
        record = _save(directory, _transition(record, CycleState.TRAINING))
        run_dir = _private_dir(directory / "run")
        started = time.monotonic()
        training = self.train_executor(plan, bundle_dir, dict(manifest), run_dir)
        duration = time.monotonic() - started
        run = _colab_record(training)
        if plan.backend is not ComputeBackend.VINT_CPU and run is None:
            raise _Refusal("Missing Colab run record for non-CPU backend")
        if run is not None:
            record = replace(record, colab_run_id=run.run_id)
            if run.actual_cu_spent is not None:
                record = replace(record, actual_cu_spent=run.actual_cu_spent)
            _save(directory, record)
            self.store.upsert_colab_run(run)
            if run.state is ColabRunState("release_unconfirmed") or run.post_active_assignments:
                raise _Refusal("RELEASE_UNCONFIRMED")
            if plan.dry_run and run.state is ColabRunState.PLANNED:
                raise _Refusal("Dry run stopped after preparation")
            if not plan.dry_run and run.post_active_assignments != 0:
                raise _Refusal("RELEASE_UNCONFIRMED")
            if run.state is not ColabRunState.COMPLETED or run.backend != plan.backend or run.error_summary:
                raise RuntimeError("Training did not complete")
        default_cu = run.actual_cu_spent if run else (0.0 if plan.backend is ComputeBackend.VINT_CPU else None)
        cu = require_float(training.get("actual_cu_spent", default_cu), "actual_cu_spent", minimum=0)
        if run and run.actual_cu_spent is not None and run.actual_cu_spent != cu:
            raise _Refusal("Conflicting Colab usage")
        record = _save(directory, replace(record, actual_cu_spent=cu))
        if cu > plan.max_cu_budget or (plan.dry_run and cu):
            raise _Refusal("CU budget exceeded")
        _check_executor_status(training)
        assert_path_allowed_for_read(run_dir, [directory])
        artifacts = assert_path_allowed_for_read(Path(training["artifacts_dir"]), [run_dir])
        if not artifacts.is_dir():
            raise ValidationError("Missing training artifacts directory")
        if training.get("pilot_only"):
            raise _Refusal("Pilot statistics cannot establish model quality")
        return record, training, duration

    def _evaluate(
        self, directory: Path, plan: CyclePlan, source_experiment: ExperimentRecord,
        training: Mapping[str, Any],
    ) -> tuple[EvaluationBundle, VerificationReport, Path]:
        eval_dir = _private_dir(directory / "eval")
        bundle = self.eval_executor(plan, source_experiment, training, eval_dir)
        assert_path_allowed_for_read(Path(training["artifacts_dir"]), [directory / "run"])
        if bundle.candidate.role != plan.role or bundle.candidate.infra_error is not None:
            raise ValidationError("Offline evaluation did not produce a matching candidate")
        if self.store.get_experiment(bundle.experiment_id) is not None:
            raise _Refusal("Experiment ID is already in use")
        if training.get("pilot_only"):
            raise _Refusal("Pilot statistics cannot establish model quality")
        bundle = replace(bundle, artifact_sha256=_model_digest(training, bundle))
        eval_dir = assert_path_allowed_for_write(eval_dir, [directory], repo_root=self.repo_root)
        eval_path = eval_dir / "evaluation.json"
        _atomic_write(eval_path, _json_bytes({
            "experiment_id": bundle.experiment_id, "candidate": bundle.candidate.to_dict(),
            "baseline": bundle.baseline.to_dict() if bundle.baseline else None,
        }))
        # A follow-up specification is a proposal only. A zero API allowance
        # for this cycle must not suppress diagnosis of the next data wall.
        report, report_path, _ = verify_and_write_report(
            eval_path, eval_dir, allowed_read_roots=[directory], allowed_write_roots=[directory],
            now_utc=_now(), hard_zerocot_cap_usd=plan.max_usd_budget or 0.50, repo_root=self.repo_root,
        )
        return bundle, report, report_path

    def _register(
        self, directory: Path, record: CycleRecord, backlog_item: BacklogItem, experiment: ExperimentRecord,
    ) -> CycleRecord:
        plan = record.plan
        followup = derive_followup_backlog_item(backlog_item, experiment, experiment.verification, plan.cycle_id)
        updates = [replace(backlog_item, status=BacklogStatus.DONE)]
        if followup:
            if followup.backlog_id == plan.backlog_id or any(
                item.backlog_id == followup.backlog_id for item in self.store.list_backlog()
            ):
                raise _Refusal("Follow-up ID is already in use")
            updates.append(followup)

        # Persist commit intent without claiming success. A crash after COMMIT
        # can be repaired from the exact experiment in the atomic registry.
        intent = {
            **record.stage_history[-1], "pending_experiment_id": experiment.experiment_id,
            "experiment_sha256": hashlib.sha256(_json_bytes(experiment.to_dict())).hexdigest(),
            "followup_backlog_id": followup.backlog_id if followup else None,
        }
        record = _save(directory, replace(record, stage_history=(*record.stage_history[:-1], intent)))
        self.store.seed_atomic([experiment], updates)
        return record

    def run_cycle(
        self, plan: CyclePlan, backlog_item: BacklogItem, source_experiment: ExperimentRecord,
    ) -> CycleRecord:
        plan = CyclePlan.from_dict(plan.to_dict())
        self.cycles_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory = assert_path_allowed_for_write(
            self.cycles_dir / plan.cycle_id, [self.cycles_dir], repo_root=self.repo_root,
        )
        try:
            _private_dir(directory)
        except FileExistsError:
            return self._existing(directory, plan)

        start = _now()
        record = CycleRecord(plan.cycle_id, plan, CycleState.PLANNED, start, start)
        record = _save(directory, _transition(record, CycleState.PLANNED))
        try:
            if (plan.backlog_id != backlog_item.backlog_id or plan.source_experiment_id != source_experiment.experiment_id
                    or plan.track != backlog_item.track or plan.role != backlog_item.role):
                raise _Refusal("Cycle inputs do not match the plan")
            if self.store.has_unconfirmed_release() is not None:
                raise _Refusal("RELEASE_UNCONFIRMED")
            if isinstance(self.train_executor, ColabTrainAdapter) and self.train_executor.runner.has_unconfirmed_release():
                raise _Refusal("RELEASE_UNCONFIRMED")

            record, triplets = self._synthesize(directory, record)
            record, manifest, rows = self._bundle(directory, record, triplets)
            record, training, duration = self._train(directory, record, manifest)
            record = _save(directory, _transition(record, CycleState.EVALUATING))
            bundle, report, report_path = self._evaluate(directory, plan, source_experiment, training)
            experiment = _experiment(
                record, backlog_item, source_experiment, training, duration, bundle,
                report, report_path, manifest, rows,
            )
            record = self._register(directory, record, backlog_item, experiment)
        except Exception as exc:
            record = load_cycle_record(directory)
            refused = isinstance(exc, (_Refusal, PrivacyViolationError))
            state = CycleState.ABORTED if refused else CycleState.FAILED
            # Arbitrary exception messages may contain credentials, prompts or paths.
            reason = "privacy_guard" if refused else "execution_failed"
            if isinstance(exc, _Refusal):
                reason = "policy_refused"
            return _save(directory, _transition(record, state, error_summary=f"{record.state.value}/{reason}"))

        # A filesystem error after SQLite commit must never relabel a real experiment FAILED.
        return _save(directory, _recorded(record, experiment))

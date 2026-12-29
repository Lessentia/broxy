"""Pure decisions for one measured Model Factory cycle. All time and quotas are inputs."""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
import re
from typing import Any, Sequence

from model_factory.domain.colab_policy import evaluate_preflight, validate_sha256_hex
from model_factory.domain.cycle_spec import build_zerocot_spec_from_deficits
from model_factory.domain.explainer import sanitize_plain_ru
from model_factory.domain.privacy_guard import assert_clean_payload
from model_factory.domain.types import (
    BacklogItem, BacklogStatus, ColabQuotaPolicy, ColabQuotaSnapshot, ComputeBackend,
    ExperimentRecord, FailureRootCause, ModelRole, ModelTrack, PrivacyViolationError,
    SliceDeficit, ValidationError, Verdict, VerificationReport, ZeroCotDatasetSpec,
    optional_str, require_bool, require_dict, require_enum, require_float, require_int,
    require_mapping, require_str,
)


class CycleState(str, Enum):
    PLANNED = "planned"
    SYNTHESIZING = "synthesizing"
    BUNDLE_READY = "bundle_ready"
    TRAINING = "training"
    EVALUATING = "evaluating"
    RECORDED = "recorded"
    ABORTED = "aborted"
    FAILED = "failed"


def _cycle_id(value: Any) -> str:
    name = require_str(value, "cycle_id")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name):
        raise ValidationError("cycle_id must be a single safe directory name")
    return name


@dataclass(frozen=True)
class CyclePlan:
    cycle_id: str
    backlog_id: str
    source_experiment_id: str
    track: ModelTrack
    role: ModelRole
    title_ru: str
    target_slices: tuple[SliceDeficit, ...]
    zerocot_spec: ZeroCotDatasetSpec | None
    backend: ComputeBackend
    wall_budget_s: int
    estimated_cu: float
    max_cu_budget: float
    max_usd_budget: float
    dry_run: bool
    created_at_utc: str
    plan_rationale_ru: str

    def to_dict(self) -> dict[str, Any]:
        return {
            **vars(self),
            "track": self.track.value,
            "role": self.role.value,
            "backend": self.backend.value,
            "target_slices": [item.to_dict() for item in self.target_slices],
            "zerocot_spec": self.zerocot_spec.to_dict() if self.zerocot_spec else None,
        }

    @classmethod
    def from_dict(cls, data: Any) -> CyclePlan:
        obj = require_mapping(data, "CyclePlan")
        assert_clean_payload(obj, location="cycle_plan")
        targets = obj.get("target_slices")
        if not isinstance(targets, (list, tuple)):
            raise ValidationError("target_slices must be a list")
        slices = tuple(SliceDeficit.from_dict(item) for item in targets)
        if any(item.missed_count == 0 for item in slices):
            raise ValidationError("target_slices must have measured misses")
        raw_spec = obj.get("zerocot_spec")
        spec = ZeroCotDatasetSpec.from_dict(raw_spec) if raw_spec is not None else None
        source_id = require_str(obj.get("source_experiment_id"), "source_experiment_id")
        usd = require_float(obj.get("max_usd_budget"), "max_usd_budget", minimum=0)
        cu = require_float(obj.get("max_cu_budget"), "max_cu_budget", minimum=0)
        if spec and (
            spec.source_experiment_id != source_id or spec.estimated_total_usd > usd
            or spec.hard_usd_cap > usd or usd == 0
            or {t.source_slice_id for t in spec.targets} != {s.slice_id for s in slices}
        ):
            raise ValidationError("Zero-CoT specification disagrees with cycle inputs")
        return cls(
            cycle_id=_cycle_id(obj.get("cycle_id")),
            backlog_id=require_str(obj.get("backlog_id"), "backlog_id"),
            source_experiment_id=source_id,
            track=require_enum(ModelTrack, obj.get("track"), "track"),
            role=require_enum(ModelRole, obj.get("role"), "role"),
            title_ru=require_str(obj.get("title_ru"), "title_ru"),
            target_slices=slices,
            zerocot_spec=spec,
            backend=require_enum(ComputeBackend, obj.get("backend"), "backend"),
            wall_budget_s=require_int(obj.get("wall_budget_s"), "wall_budget_s", minimum=1),
            estimated_cu=require_float(obj.get("estimated_cu"), "estimated_cu", minimum=0, maximum=cu),
            max_cu_budget=cu,
            max_usd_budget=usd,
            dry_run=require_bool(obj.get("dry_run"), "dry_run"),
            created_at_utc=require_str(obj.get("created_at_utc"), "created_at_utc"),
            plan_rationale_ru=require_str(obj.get("plan_rationale_ru"), "plan_rationale_ru"),
        )


@dataclass(frozen=True)
class CycleRecord:
    cycle_id: str
    plan: CyclePlan
    state: CycleState
    started_at_utc: str
    updated_at_utc: str
    finished_at_utc: str | None = None
    synth_summary: dict[str, Any] | None = None
    bundle_manifest_sha256: str | None = None
    colab_run_id: str | None = None
    produced_experiment_id: str | None = None
    verdict: Verdict | None = None
    followup_backlog_id: str | None = None
    actual_usd_spent: float = 0.0
    actual_cu_spent: float = 0.0
    stage_history: tuple[dict[str, Any], ...] = ()
    error_summary: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            **vars(self),
            "plan": self.plan.to_dict(),
            "state": self.state.value,
            "verdict": self.verdict.value if self.verdict else None,
            "synth_summary": dict(self.synth_summary) if self.synth_summary is not None else None,
            "stage_history": [dict(stage) for stage in self.stage_history],
        }

    @classmethod
    def from_dict(cls, data: Any) -> CycleRecord:
        obj = require_mapping(data, "CycleRecord")
        assert_clean_payload(obj, location="cycle_state")
        plan = CyclePlan.from_dict(obj.get("plan"))
        if obj.get("cycle_id") != plan.cycle_id:
            raise ValidationError("Cycle ID does not match plan")
        stages = obj.get("stage_history")
        if not isinstance(stages, (list, tuple)):
            raise ValidationError("stage_history must be a list")
        try:
            state = CycleState(obj.get("state"))
        except ValueError as exc:
            raise ValidationError("Invalid cycle state") from exc
        summary = obj.get("synth_summary")
        digest = obj.get("bundle_manifest_sha256")
        verdict = obj.get("verdict")
        return cls(
            cycle_id=plan.cycle_id, plan=plan, state=state,
            started_at_utc=require_str(obj.get("started_at_utc"), "started_at_utc"),
            updated_at_utc=require_str(obj.get("updated_at_utc"), "updated_at_utc"),
            finished_at_utc=optional_str(obj.get("finished_at_utc"), "finished_at_utc"),
            synth_summary=require_dict(summary, "synth_summary") if summary is not None else None,
            bundle_manifest_sha256=validate_sha256_hex(digest) if digest is not None else None,
            colab_run_id=optional_str(obj.get("colab_run_id"), "colab_run_id"),
            produced_experiment_id=optional_str(obj.get("produced_experiment_id"), "produced_experiment_id"),
            verdict=require_enum(Verdict, verdict, "verdict") if verdict is not None else None,
            followup_backlog_id=optional_str(obj.get("followup_backlog_id"), "followup_backlog_id"),
            actual_usd_spent=require_float(obj.get("actual_usd_spent"), "actual_usd_spent", minimum=0),
            actual_cu_spent=require_float(obj.get("actual_cu_spent"), "actual_cu_spent", minimum=0),
            stage_history=tuple(require_dict(stage, "stage_history entry") for stage in stages),
            error_summary=optional_str(obj.get("error_summary"), "error_summary"),
        )


def plan_closed_loop_cycle(
    cycle_id: str,
    backlog_item: BacklogItem,
    source_experiment: ExperimentRecord,
    quota: ColabQuotaSnapshot,
    policy: ColabQuotaPolicy,
    has_unconfirmed_release: bool,
    max_usd_budget: float,
    max_cu_budget: float,
    wall_budget_s: int,
    override_deficits: Sequence[SliceDeficit] | None = None,
    backend_override: ComputeBackend | None = None,
    dry_run: bool = False,
    *,
    created_at_utc: str,
) -> CyclePlan:
    """Only measured misses can authorize a synthesis request, including in simulations."""
    if require_bool(has_unconfirmed_release, "has_unconfirmed_release"):
        raise ValidationError("RELEASE_UNCONFIRMED: reconcile the previous run first")
    usd = require_float(max_usd_budget, "max_usd_budget", minimum=0)
    cu = require_float(max_cu_budget, "max_cu_budget", minimum=0)
    seconds = require_int(wall_budget_s, "wall_budget_s", minimum=1)
    backend = backlog_item.recommended_backend if backend_override is None else backend_override
    estimate = 0.0
    if backend is not ComputeBackend.VINT_CPU:
        decision = evaluate_preflight(
            backend=backend, wall_budget_s=seconds, quota=quota, policy=policy,
            has_unconfirmed_release=False,
        )
        if not decision.allowed:
            raise ValidationError(", ".join(decision.reasons))
        estimate = decision.estimated_cu
        if estimate > cu:
            raise ValidationError("estimated_cu exceeds max_cu_budget")

    candidate = source_experiment.candidate_eval
    if candidate.blind_exam_touched or candidate.leak_overlaps:
        raise PrivacyViolationError("Source evaluation cannot be used for training")
    # Current VerificationReport keeps the diagnosis. Its input snapshot owns the counts.
    deficits = override_deficits
    if deficits is None:
        deficits = getattr(source_experiment.verification, "measured_slice_deficits", candidate.slice_deficits)
    if (not isinstance(deficits, Sequence) or isinstance(deficits, (str, bytes))
            or any(not isinstance(s, SliceDeficit) for s in deficits)):
        raise ValidationError("Expected a sequence of measured slice deficits")
    measured = tuple(SliceDeficit.from_dict(s.to_dict()) for s in deficits)
    targets = tuple(s for s in measured if s.missed_count > 0)
    spec = None
    if targets and usd > 0:
        spec = build_zerocot_spec_from_deficits(
            source_experiment.experiment_id, targets, created_at_utc=created_at_utc, hard_usd_cap=usd,
        )
        rationale = "Синтез без записи рассуждений / Zero-CoT по срезам " + ", ".join(
            target.source_slice_id for target in spec.targets
        )
    elif targets:
        rationale = "Лимит на синтез равен нулю. Проверим обучение / training на доступных данных."
    else:
        rationale = "Нет измеренных пропусков. Проведём проверку / evaluation без синтеза."
    plan = CyclePlan(
        cycle_id=_cycle_id(cycle_id), backlog_id=backlog_item.backlog_id,
        source_experiment_id=source_experiment.experiment_id,
        track=backlog_item.track, role=backlog_item.role, title_ru=sanitize_plain_ru(backlog_item.title_ru),
        target_slices=targets, zerocot_spec=spec, backend=backend, wall_budget_s=seconds,
        estimated_cu=estimate, max_cu_budget=cu, max_usd_budget=usd, dry_run=dry_run,
        created_at_utc=created_at_utc, plan_rationale_ru=sanitize_plain_ru(rationale),
    )
    return CyclePlan.from_dict(plan.to_dict())


def derive_followup_backlog_item(
    source_backlog: BacklogItem,
    produced_experiment: ExperimentRecord,
    report: VerificationReport,
    cycle_id: str,
) -> BacklogItem | None:
    """Translate a measured verdict into one stable owner task, never an automatic deployment."""
    experiment_id = produced_experiment.experiment_id
    if report.experiment_id != experiment_id:
        raise ValidationError("Report refers to another experiment")
    priority, status = "P1", BacklogStatus.READY
    backend, cu, usd = ComputeBackend.VINT_CPU, 0.0, 0.0
    minutes = source_backlog.estimated_minutes
    drop_reason = None
    cause = report.primary_cause
    if report.verdict is Verdict("PROMOTE_CANDIDATE"):
        priority = "P0"
        title = "Владельцу вручную проверить модель перед переносом в тестовый контур / staging"
    elif report.verdict is Verdict.DROP:
        priority, status, minutes = "ARCHIVED", BacklogStatus.DROPPED, 0
        title = "Сохранить причину отклонения модели в архиве / archive"
        drop_reason = report.summary_ru
    elif report.verdict is Verdict.HOLD and cause is FailureRootCause.DATA_WALL and report.zerocot_spec:
        spec = report.zerocot_spec
        priority = "P0"
        backend = produced_experiment.training.backend
        cu = produced_experiment.training.cu_spent
        usd = spec.estimated_total_usd
        names = ", ".join(t.source_slice_id for t in spec.targets)
        title = f"Собрать примеры без записи рассуждений / Zero-CoT и дообучить модель на срезах {names}"
    elif report.verdict is Verdict.HOLD and cause is FailureRootCause("QUANTIZATION_WALL"):
        title = "Уточнить экспорт / SmoothQuant и сверить ошибки до и после сжатия"
    elif report.verdict is Verdict.HOLD and cause is FailureRootCause("CALIBRATION_WALL"):
        title = "Уточнить пороги срабатывания / calibration и перепроверить ложные тревоги"
    else:
        return None

    item = replace(
        source_backlog, backlog_id=f"bl-{_cycle_id(cycle_id)}-followup",
        track=produced_experiment.track, role=produced_experiment.role, priority=priority,
        status=status, title_ru=sanitize_plain_ru(f"{title} ({experiment_id})"),
        user_benefit_ru=sanitize_plain_ru(produced_experiment.user_value_ru),
        hypothesis_ru=sanitize_plain_ru(report.next_action_detail_ru),
        recommended_backend=backend, estimated_cu=cu, estimated_usd=usd, estimated_minutes=minutes,
        prerequisites_ru=(f"Сверить отчёт проверки / verification report {experiment_id}.",),
        drop_reason_ru=drop_reason, return_trigger_ru=report.return_trigger_ru,
    )
    assert_clean_payload(item.to_dict(), location="followup_backlog")
    return item

"""Strict domain types for Broxy Model Factory (Parse, Don't Validate; zero assert statements)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
import math
from typing import Any, Mapping, TypeVar


class ValidationError(ValueError):
    """Raised when external or serialized input violates a domain contract."""


class PrivacyViolationError(ValueError):
    """Raised when a privacy, secret, reasoning_content, or path boundary is violated."""


class ModelTrack(StrEnum):
    GATE2_152FZ = "gate2_152fz"
    SECRETS_BITWARDEN = "secrets_bitwarden"
    VISUAL_OCR = "visual_ocr"
    DATA_DISTILLATION = "data_distillation"


class ModelRole(StrEnum):
    STUDENT = "student"
    TEACHER = "teacher"
    DUAL_CASCADE = "dual_cascade"
    CLASSIFIER = "classifier"
    OCR_VISUAL = "ocr_visual"
    SYNTH_PIPELINE = "synth_pipeline"


class Verdict(StrEnum):
    PROMOTE_CANDIDATE = "PROMOTE_CANDIDATE"
    HOLD = "HOLD"
    DROP = "DROP"
    BASELINE_CHAMPION = "BASELINE_CHAMPION"


class FailureRootCause(StrEnum):
    NONE = "NONE"
    DATA_WALL = "DATA_WALL"
    QUANTIZATION_WALL = "QUANTIZATION_WALL"
    ARCHITECTURE_WALL = "ARCHITECTURE_WALL"
    HYPERPARAM_WALL = "HYPERPARAM_WALL"
    CALIBRATION_WALL = "CALIBRATION_WALL"
    INFRA_ABORT = "INFRA_ABORT"
    UNKNOWN = "UNKNOWN"


class ComputeBackend(StrEnum):
    VINT_CPU = "vint_cpu"
    COLAB_T4 = "colab_t4"
    COLAB_L4 = "colab_l4"
    COLAB_A100 = "colab_a100"


class BacklogStatus(StrEnum):
    READY = "ready"
    IN_PROGRESS_EXTERNAL = "in_progress_external"
    QUEUED = "queued"
    DONE = "done"
    DROPPED = "dropped"


class NextActionKind(StrEnum):
    PROMOTE_TO_STAGE = "PROMOTE_TO_STAGE"
    GENERATE_ZEROCOT_DATASET = "GENERATE_ZEROCOT_DATASET"
    RETUNE_TRAINING = "RETUNE_TRAINING"
    UPGRADE_EXPORT = "UPGRADE_EXPORT"
    FIX_CALIBRATION = "FIX_CALIBRATION"
    FIX_INFRA_AND_RETRY = "FIX_INFRA_AND_RETRY"
    ARCHIVE_UNTIL_TRIGGER = "ARCHIVE_UNTIL_TRIGGER"
    KEEP_CHAMPION = "KEEP_CHAMPION"


class ColabRunState(StrEnum):
    PLANNED = "planned"
    ALLOCATING = "allocating"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    RELEASED = "released"
    RELEASE_UNCONFIRMED = "release_unconfirmed"


EnumT = TypeVar("EnumT", bound=StrEnum)


def require_mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValidationError(f"{name} must be a JSON object")
    return value


def require_str(value: Any, name: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{name} must be a string")
    if not allow_empty and not value.strip():
        raise ValidationError(f"{name} must be non-empty")
    return value


def optional_str(value: Any, name: str) -> str | None:
    if value is None:
        return None
    return require_str(value, name, allow_empty=False)


def require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValidationError(f"{name} must be a boolean")
    return value


def require_int(value: Any, name: str, *, minimum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{name} must be an integer")
    if minimum is not None and value < minimum:
        raise ValidationError(f"{name} must be >= {minimum}")
    return value


def optional_int(value: Any, name: str, *, minimum: int | None = None) -> int | None:
    if value is None:
        return None
    return require_int(value, name, minimum=minimum)


def require_float(
    value: Any,
    name: str,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{name} must be a finite number")
    result = float(value)
    if not math.isfinite(result):
        raise ValidationError(f"{name} must be finite")
    if minimum is not None and result < minimum:
        raise ValidationError(f"{name} must be >= {minimum}")
    if maximum is not None and result > maximum:
        raise ValidationError(f"{name} must be <= {maximum}")
    return result


def optional_float(
    value: Any,
    name: str,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float | None:
    if value is None:
        return None
    return require_float(value, name, minimum=minimum, maximum=maximum)


def require_enum(enum_cls: type[EnumT], value: Any, name: str) -> EnumT:
    raw = require_str(value, name)
    try:
        return enum_cls(raw)
    except ValueError as exc:
        allowed = ", ".join(item.value for item in enum_cls)
        raise ValidationError(f"{name} has invalid value {raw!r}; expected one of: {allowed}") from exc


def require_str_tuple(value: Any, name: str, *, allow_empty_items: bool = False) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{name} must be a list of strings")
    items: list[str] = []
    for idx, entry in enumerate(value):
        items.append(require_str(entry, f"{name}[{idx}]", allow_empty=allow_empty_items))
    return tuple(items)


def require_dict(value: Any, name: str) -> dict[str, Any]:
    mapping = require_mapping(value, name)
    result: dict[str, Any] = {}
    for key, item in mapping.items():
        if not isinstance(key, str):
            raise ValidationError(f"{name} keys must be strings")
        result[key] = item
    return result


@dataclass(frozen=True)
class SuiteMetric:
    suite_id: str
    leaks: int | None = None
    leaks_total: int | None = None
    clean_fp: int | None = None
    clean_total: int | None = None
    fast_exit_count: int | None = None
    fast_exit_rate: float | None = None
    route_c_count: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite_id": self.suite_id,
            "leaks": self.leaks,
            "leaks_total": self.leaks_total,
            "clean_fp": self.clean_fp,
            "clean_total": self.clean_total,
            "fast_exit_count": self.fast_exit_count,
            "fast_exit_rate": self.fast_exit_rate,
            "route_c_count": self.route_c_count,
            "extra": dict(self.extra),
        }

    @classmethod
    def from_dict(cls, data: Any) -> SuiteMetric:
        obj = require_mapping(data, "SuiteMetric")
        return cls(
            suite_id=require_str(obj.get("suite_id"), "suite_id"),
            leaks=optional_int(obj.get("leaks"), "leaks", minimum=0),
            leaks_total=optional_int(obj.get("leaks_total"), "leaks_total", minimum=1),
            clean_fp=optional_int(obj.get("clean_fp"), "clean_fp", minimum=0),
            clean_total=optional_int(obj.get("clean_total"), "clean_total", minimum=1),
            fast_exit_count=optional_int(obj.get("fast_exit_count"), "fast_exit_count", minimum=0),
            fast_exit_rate=optional_float(obj.get("fast_exit_rate"), "fast_exit_rate", minimum=0.0, maximum=1.0),
            route_c_count=optional_int(obj.get("route_c_count"), "route_c_count", minimum=0),
            extra=require_dict(obj.get("extra", {}), "extra"),
        )


@dataclass(frozen=True)
class ExportProof:
    method: str
    model_size_mib: float
    matmul_int_count: int | None = None
    excluded_nodes: tuple[str, ...] = ()
    excluded_nodes_quantized: int = 0
    per_channel: bool = False
    reduce_range: bool = True
    fp32_fold_max_diff: float | None = None
    val_token_flips: int | None = None
    val_tokens_total: int | None = None
    val_risk_rmse: float | None = None
    ort_1_32_parity_ok: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "model_size_mib": self.model_size_mib,
            "matmul_int_count": self.matmul_int_count,
            "excluded_nodes": list(self.excluded_nodes),
            "excluded_nodes_quantized": self.excluded_nodes_quantized,
            "per_channel": self.per_channel,
            "reduce_range": self.reduce_range,
            "fp32_fold_max_diff": self.fp32_fold_max_diff,
            "val_token_flips": self.val_token_flips,
            "val_tokens_total": self.val_tokens_total,
            "val_risk_rmse": self.val_risk_rmse,
            "ort_1_32_parity_ok": self.ort_1_32_parity_ok,
        }

    @classmethod
    def from_dict(cls, data: Any) -> ExportProof:
        obj = require_mapping(data, "ExportProof")
        if "excluded_nodes_quantized" not in obj:
            raise ValidationError("ExportProof.excluded_nodes_quantized is required")
        if "reduce_range" not in obj:
            raise ValidationError("ExportProof.reduce_range is required")
        if "ort_1_32_parity_ok" not in obj:
            raise ValidationError("ExportProof.ort_1_32_parity_ok is required")
        return cls(
            method=require_str(obj.get("method"), "method"),
            model_size_mib=require_float(obj.get("model_size_mib"), "model_size_mib", minimum=0.0),
            matmul_int_count=optional_int(obj.get("matmul_int_count"), "matmul_int_count", minimum=0),
            excluded_nodes=require_str_tuple(obj.get("excluded_nodes", ()), "excluded_nodes"),
            excluded_nodes_quantized=require_int(
                obj.get("excluded_nodes_quantized"), "excluded_nodes_quantized", minimum=0
            ),
            per_channel=require_bool(obj.get("per_channel", False), "per_channel"),
            reduce_range=require_bool(obj.get("reduce_range"), "reduce_range"),
            fp32_fold_max_diff=optional_float(obj.get("fp32_fold_max_diff"), "fp32_fold_max_diff", minimum=0.0),
            val_token_flips=optional_int(obj.get("val_token_flips"), "val_token_flips", minimum=0),
            val_tokens_total=optional_int(obj.get("val_tokens_total"), "val_tokens_total", minimum=1),
            val_risk_rmse=optional_float(obj.get("val_risk_rmse"), "val_risk_rmse", minimum=0.0),
            ort_1_32_parity_ok=require_bool(obj.get("ort_1_32_parity_ok"), "ort_1_32_parity_ok"),
        )


@dataclass(frozen=True)
class SliceDeficit:
    slice_id: str
    suite_id: str
    description_ru: str
    missed_count: int
    total_count: int
    kind: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "slice_id": self.slice_id,
            "suite_id": self.suite_id,
            "description_ru": self.description_ru,
            "missed_count": self.missed_count,
            "total_count": self.total_count,
            "kind": self.kind,
        }

    @classmethod
    def from_dict(cls, data: Any) -> SliceDeficit:
        obj = require_mapping(data, "SliceDeficit")
        kind = require_str(obj.get("kind"), "kind")
        if kind not in ("recall_leak", "clean_fp", "missed_fast_exit"):
            raise ValidationError(f"SliceDeficit.kind invalid: {kind!r}")
        missed = require_int(obj.get("missed_count"), "missed_count", minimum=0)
        total = require_int(obj.get("total_count"), "total_count", minimum=1)
        if missed > total:
            raise ValidationError("SliceDeficit.missed_count cannot exceed total_count")
        return cls(
            slice_id=require_str(obj.get("slice_id"), "slice_id"),
            suite_id=require_str(obj.get("suite_id"), "suite_id"),
            description_ru=require_str(obj.get("description_ru"), "description_ru"),
            missed_count=missed,
            total_count=total,
            kind=kind,
        )


@dataclass(frozen=True)
class EvalSnapshot:
    snapshot_id: str
    role: ModelRole
    baseline_id: str | None = None
    calibration_mode: str = "frozen"
    vmhwm_mib: float = 0.0
    model_size_mib: float = 0.0
    latency_p50_ms: float | None = None
    latency_p95_ms: float | None = None
    leak_overlaps: int = 0
    blind_exam_touched: bool = False
    canary_recall_leaks: int | None = None
    canary_fullspan_misses: int | None = None
    canary_cascade_leaks: int | None = None
    canary_clean_fp: int | None = None
    canary_clean_fast_exit_rate: float | None = None
    fp32_canary_recall_leaks: int | None = None
    fp32_canary_fullspan_misses: int | None = None
    fp32_canary_cascade_leaks: int | None = None
    fp32_canary_clean_fast_exit_rate: float | None = None
    suites: tuple[SuiteMetric, ...] = ()
    refit_ood_cal_fp: int | None = None
    export_proof: ExportProof | None = None
    slice_deficits: tuple[SliceDeficit, ...] = ()
    infra_error: str | None = None
    custom_metrics: dict[str, Any] = field(default_factory=dict)

    def suite_map(self) -> dict[str, SuiteMetric]:
        return {suite.suite_id: suite for suite in self.suites}

    def to_dict(self) -> dict[str, Any]:
        return {
            "snapshot_id": self.snapshot_id,
            "role": self.role.value,
            "baseline_id": self.baseline_id,
            "calibration_mode": self.calibration_mode,
            "vmhwm_mib": self.vmhwm_mib,
            "model_size_mib": self.model_size_mib,
            "latency_p50_ms": self.latency_p50_ms,
            "latency_p95_ms": self.latency_p95_ms,
            "leak_overlaps": self.leak_overlaps,
            "blind_exam_touched": self.blind_exam_touched,
            "canary_recall_leaks": self.canary_recall_leaks,
            "canary_fullspan_misses": self.canary_fullspan_misses,
            "canary_cascade_leaks": self.canary_cascade_leaks,
            "canary_clean_fp": self.canary_clean_fp,
            "canary_clean_fast_exit_rate": self.canary_clean_fast_exit_rate,
            "fp32_canary_recall_leaks": self.fp32_canary_recall_leaks,
            "fp32_canary_fullspan_misses": self.fp32_canary_fullspan_misses,
            "fp32_canary_cascade_leaks": self.fp32_canary_cascade_leaks,
            "fp32_canary_clean_fast_exit_rate": self.fp32_canary_clean_fast_exit_rate,
            "suites": [suite.to_dict() for suite in self.suites],
            "refit_ood_cal_fp": self.refit_ood_cal_fp,
            "export_proof": self.export_proof.to_dict() if self.export_proof is not None else None,
            "slice_deficits": [item.to_dict() for item in self.slice_deficits],
            "infra_error": self.infra_error,
            "custom_metrics": dict(self.custom_metrics),
        }

    @classmethod
    def from_dict(cls, data: Any) -> EvalSnapshot:
        obj = require_mapping(data, "EvalSnapshot")
        cal_mode = require_str(obj.get("calibration_mode", "frozen"), "calibration_mode")
        if cal_mode not in ("frozen", "refit", "n/a"):
            raise ValidationError(f"Invalid calibration_mode: {cal_mode!r}")
        raw_suites = obj.get("suites", ())
        if not isinstance(raw_suites, (list, tuple)):
            raise ValidationError("EvalSnapshot.suites must be a list")
        raw_deficits = obj.get("slice_deficits", ())
        if not isinstance(raw_deficits, (list, tuple)):
            raise ValidationError("EvalSnapshot.slice_deficits must be a list")
        raw_export = obj.get("export_proof")
        return cls(
            snapshot_id=require_str(obj.get("snapshot_id"), "snapshot_id"),
            role=require_enum(ModelRole, obj.get("role"), "role"),
            baseline_id=optional_str(obj.get("baseline_id"), "baseline_id"),
            calibration_mode=cal_mode,
            vmhwm_mib=require_float(obj.get("vmhwm_mib", 0.0), "vmhwm_mib", minimum=0.0),
            model_size_mib=require_float(obj.get("model_size_mib", 0.0), "model_size_mib", minimum=0.0),
            latency_p50_ms=optional_float(obj.get("latency_p50_ms"), "latency_p50_ms", minimum=0.0),
            latency_p95_ms=optional_float(obj.get("latency_p95_ms"), "latency_p95_ms", minimum=0.0),
            leak_overlaps=require_int(obj.get("leak_overlaps", 0), "leak_overlaps", minimum=0),
            blind_exam_touched=require_bool(obj.get("blind_exam_touched", False), "blind_exam_touched"),
            canary_recall_leaks=optional_int(obj.get("canary_recall_leaks"), "canary_recall_leaks", minimum=0),
            canary_fullspan_misses=optional_int(
                obj.get("canary_fullspan_misses"), "canary_fullspan_misses", minimum=0
            ),
            canary_cascade_leaks=optional_int(obj.get("canary_cascade_leaks"), "canary_cascade_leaks", minimum=0),
            canary_clean_fp=optional_int(obj.get("canary_clean_fp"), "canary_clean_fp", minimum=0),
            canary_clean_fast_exit_rate=optional_float(
                obj.get("canary_clean_fast_exit_rate"),
                "canary_clean_fast_exit_rate",
                minimum=0.0,
                maximum=1.0,
            ),
            fp32_canary_recall_leaks=optional_int(
                obj.get("fp32_canary_recall_leaks"), "fp32_canary_recall_leaks", minimum=0
            ),
            fp32_canary_fullspan_misses=optional_int(
                obj.get("fp32_canary_fullspan_misses"), "fp32_canary_fullspan_misses", minimum=0
            ),
            fp32_canary_cascade_leaks=optional_int(
                obj.get("fp32_canary_cascade_leaks"), "fp32_canary_cascade_leaks", minimum=0
            ),
            fp32_canary_clean_fast_exit_rate=optional_float(
                obj.get("fp32_canary_clean_fast_exit_rate"),
                "fp32_canary_clean_fast_exit_rate",
                minimum=0.0,
                maximum=1.0,
            ),
            suites=tuple(SuiteMetric.from_dict(item) for item in raw_suites),
            refit_ood_cal_fp=optional_int(obj.get("refit_ood_cal_fp"), "refit_ood_cal_fp", minimum=0),
            export_proof=ExportProof.from_dict(raw_export) if raw_export is not None else None,
            slice_deficits=tuple(SliceDeficit.from_dict(item) for item in raw_deficits),
            infra_error=optional_str(obj.get("infra_error"), "infra_error"),
            custom_metrics=require_dict(obj.get("custom_metrics", {}), "custom_metrics"),
        )


@dataclass(frozen=True)
class ZeroCotStratumTarget:
    stratum_id: str
    source_slice_id: str
    target_accepted_triplets: int
    target_raw_triplets: int
    batch_calls_b8: int
    estimated_usd: float
    prompt_focus_ru: str
    green_license_source: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "stratum_id": self.stratum_id,
            "source_slice_id": self.source_slice_id,
            "target_accepted_triplets": self.target_accepted_triplets,
            "target_raw_triplets": self.target_raw_triplets,
            "batch_calls_b8": self.batch_calls_b8,
            "estimated_usd": self.estimated_usd,
            "prompt_focus_ru": self.prompt_focus_ru,
            "green_license_source": self.green_license_source,
        }

    @classmethod
    def from_dict(cls, data: Any) -> ZeroCotStratumTarget:
        obj = require_mapping(data, "ZeroCotStratumTarget")
        return cls(
            stratum_id=require_str(obj.get("stratum_id"), "stratum_id"),
            source_slice_id=require_str(obj.get("source_slice_id"), "source_slice_id"),
            target_accepted_triplets=require_int(
                obj.get("target_accepted_triplets"), "target_accepted_triplets", minimum=1
            ),
            target_raw_triplets=require_int(obj.get("target_raw_triplets"), "target_raw_triplets", minimum=1),
            batch_calls_b8=require_int(obj.get("batch_calls_b8"), "batch_calls_b8", minimum=1),
            estimated_usd=require_float(obj.get("estimated_usd"), "estimated_usd", minimum=0.0),
            prompt_focus_ru=require_str(obj.get("prompt_focus_ru"), "prompt_focus_ru"),
            green_license_source=require_str(obj.get("green_license_source"), "green_license_source"),
        )


@dataclass(frozen=True)
class ZeroCotDatasetSpec:
    spec_id: str
    source_experiment_id: str
    created_at_utc: str
    model: str
    batch_size: int
    thinking_mode: str
    reasoning_tokens_persisted: int
    real_pii_allowed: bool
    expected_yield_rate: float
    usd_per_1k_accepted: float
    total_target_accepted_triplets: int
    total_raw_triplets: int
    total_calls_b8: int
    estimated_total_usd: float
    hard_usd_cap: float
    per_call_reserve_usd: float
    targets: tuple[ZeroCotStratumTarget, ...]
    green_licenses: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "spec_id": self.spec_id,
            "source_experiment_id": self.source_experiment_id,
            "created_at_utc": self.created_at_utc,
            "model": self.model,
            "batch_size": self.batch_size,
            "thinking_mode": self.thinking_mode,
            "reasoning_tokens_persisted": self.reasoning_tokens_persisted,
            "real_pii_allowed": self.real_pii_allowed,
            "expected_yield_rate": self.expected_yield_rate,
            "usd_per_1k_accepted": self.usd_per_1k_accepted,
            "total_target_accepted_triplets": self.total_target_accepted_triplets,
            "total_raw_triplets": self.total_raw_triplets,
            "total_calls_b8": self.total_calls_b8,
            "estimated_total_usd": self.estimated_total_usd,
            "hard_usd_cap": self.hard_usd_cap,
            "per_call_reserve_usd": self.per_call_reserve_usd,
            "targets": [item.to_dict() for item in self.targets],
            "green_licenses": list(self.green_licenses),
        }

    @classmethod
    def from_dict(cls, data: Any) -> ZeroCotDatasetSpec:
        obj = require_mapping(data, "ZeroCotDatasetSpec")
        reasoning_persisted = require_int(
            obj.get("reasoning_tokens_persisted", 0), "reasoning_tokens_persisted", minimum=0
        )
        if reasoning_persisted != 0:
            raise ValidationError("ZeroCotDatasetSpec.reasoning_tokens_persisted must be 0")
        real_pii = require_bool(obj.get("real_pii_allowed", False), "real_pii_allowed")
        if real_pii:
            raise ValidationError("ZeroCotDatasetSpec.real_pii_allowed must be False")
        thinking_mode = require_str(obj.get("thinking_mode", "disabled"), "thinking_mode")
        if thinking_mode != "disabled":
            raise ValidationError("ZeroCotDatasetSpec.thinking_mode must be 'disabled'")
        raw_targets = obj.get("targets", ())
        if not isinstance(raw_targets, (list, tuple)) or not raw_targets:
            raise ValidationError("ZeroCotDatasetSpec.targets must be a non-empty list")
        return cls(
            spec_id=require_str(obj.get("spec_id"), "spec_id"),
            source_experiment_id=require_str(obj.get("source_experiment_id"), "source_experiment_id"),
            created_at_utc=require_str(obj.get("created_at_utc"), "created_at_utc"),
            model=require_str(obj.get("model", "deepseek-flash"), "model"),
            batch_size=require_int(obj.get("batch_size", 8), "batch_size", minimum=1),
            thinking_mode=thinking_mode,
            reasoning_tokens_persisted=reasoning_persisted,
            real_pii_allowed=real_pii,
            expected_yield_rate=require_float(
                obj.get("expected_yield_rate", 0.875), "expected_yield_rate", minimum=0.05, maximum=1.0
            ),
            usd_per_1k_accepted=require_float(
                obj.get("usd_per_1k_accepted", 0.1037), "usd_per_1k_accepted", minimum=0.0
            ),
            total_target_accepted_triplets=require_int(
                obj.get("total_target_accepted_triplets"), "total_target_accepted_triplets", minimum=1
            ),
            total_raw_triplets=require_int(obj.get("total_raw_triplets"), "total_raw_triplets", minimum=1),
            total_calls_b8=require_int(obj.get("total_calls_b8"), "total_calls_b8", minimum=1),
            estimated_total_usd=require_float(obj.get("estimated_total_usd"), "estimated_total_usd", minimum=0.0),
            hard_usd_cap=require_float(obj.get("hard_usd_cap"), "hard_usd_cap", minimum=0.0),
            per_call_reserve_usd=require_float(
                obj.get("per_call_reserve_usd"), "per_call_reserve_usd", minimum=0.0
            ),
            targets=tuple(ZeroCotStratumTarget.from_dict(item) for item in raw_targets),
            green_licenses=require_str_tuple(obj.get("green_licenses", ()), "green_licenses"),
        )


@dataclass(frozen=True)
class VerificationReport:
    experiment_id: str
    baseline_id: str | None
    verdict: Verdict
    checkpoint_feasible: bool | None
    promotion_ready: bool
    primary_cause: FailureRootCause
    contributing_causes: tuple[FailureRootCause, ...]
    failed_gates: tuple[str, ...]
    passed_gates: tuple[str, ...]
    missing_metrics: tuple[str, ...]
    metric_deltas: dict[str, Any]
    summary_ru: str
    lessons_ru: tuple[str, ...]
    return_trigger_ru: str
    next_action: NextActionKind
    next_action_detail_ru: str
    zerocot_spec: ZeroCotDatasetSpec | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "experiment_id": self.experiment_id,
            "baseline_id": self.baseline_id,
            "verdict": self.verdict.value,
            "checkpoint_feasible": self.checkpoint_feasible,
            "promotion_ready": self.promotion_ready,
            "primary_cause": self.primary_cause.value,
            "contributing_causes": [item.value for item in self.contributing_causes],
            "failed_gates": list(self.failed_gates),
            "passed_gates": list(self.passed_gates),
            "missing_metrics": list(self.missing_metrics),
            "metric_deltas": dict(self.metric_deltas),
            "summary_ru": self.summary_ru,
            "lessons_ru": list(self.lessons_ru),
            "return_trigger_ru": self.return_trigger_ru,
            "next_action": self.next_action.value,
            "next_action_detail_ru": self.next_action_detail_ru,
            "zerocot_spec": self.zerocot_spec.to_dict() if self.zerocot_spec is not None else None,
        }

    @classmethod
    def from_dict(cls, data: Any) -> VerificationReport:
        obj = require_mapping(data, "VerificationReport")
        raw_contrib = obj.get("contributing_causes", ())
        if not isinstance(raw_contrib, (list, tuple)):
            raise ValidationError("contributing_causes must be a list")
        chk = obj.get("checkpoint_feasible")
        if chk is not None and not isinstance(chk, bool):
            raise ValidationError("checkpoint_feasible must be bool or null")
        raw_spec = obj.get("zerocot_spec")
        return cls(
            experiment_id=require_str(obj.get("experiment_id"), "experiment_id"),
            baseline_id=optional_str(obj.get("baseline_id"), "baseline_id"),
            verdict=require_enum(Verdict, obj.get("verdict"), "verdict"),
            checkpoint_feasible=chk,
            promotion_ready=require_bool(obj.get("promotion_ready"), "promotion_ready"),
            primary_cause=require_enum(FailureRootCause, obj.get("primary_cause"), "primary_cause"),
            contributing_causes=tuple(
                require_enum(FailureRootCause, item, f"contributing_causes[{idx}]")
                for idx, item in enumerate(raw_contrib)
            ),
            failed_gates=require_str_tuple(obj.get("failed_gates", ()), "failed_gates"),
            passed_gates=require_str_tuple(obj.get("passed_gates", ()), "passed_gates"),
            missing_metrics=require_str_tuple(obj.get("missing_metrics", ()), "missing_metrics"),
            metric_deltas=require_dict(obj.get("metric_deltas", {}), "metric_deltas"),
            summary_ru=require_str(obj.get("summary_ru"), "summary_ru"),
            lessons_ru=require_str_tuple(obj.get("lessons_ru", ()), "lessons_ru"),
            return_trigger_ru=require_str(obj.get("return_trigger_ru"), "return_trigger_ru"),
            next_action=require_enum(NextActionKind, obj.get("next_action"), "next_action"),
            next_action_detail_ru=require_str(obj.get("next_action_detail_ru"), "next_action_detail_ru"),
            zerocot_spec=ZeroCotDatasetSpec.from_dict(raw_spec) if raw_spec is not None else None,
        )


@dataclass(frozen=True)
class DatasetProvenance:
    name: str
    sources: tuple[str, ...]
    licenses: tuple[str, ...]
    row_count: int
    dedup_summary_ru: str
    leak_overlaps: int
    real_pii_count: int
    sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "sources": list(self.sources),
            "licenses": list(self.licenses),
            "row_count": self.row_count,
            "dedup_summary_ru": self.dedup_summary_ru,
            "leak_overlaps": self.leak_overlaps,
            "real_pii_count": self.real_pii_count,
            "sha256": self.sha256,
        }

    @classmethod
    def from_dict(cls, data: Any) -> DatasetProvenance:
        obj = require_mapping(data, "DatasetProvenance")
        real_pii_count = require_int(obj.get("real_pii_count", 0), "real_pii_count", minimum=0)
        if real_pii_count != 0:
            raise PrivacyViolationError("DatasetProvenance.real_pii_count must be 0")
        return cls(
            name=require_str(obj.get("name"), "name"),
            sources=require_str_tuple(obj.get("sources", ()), "sources"),
            licenses=require_str_tuple(obj.get("licenses", ()), "licenses"),
            row_count=require_int(obj.get("row_count", 0), "row_count", minimum=0),
            dedup_summary_ru=require_str(obj.get("dedup_summary_ru"), "dedup_summary_ru"),
            leak_overlaps=require_int(obj.get("leak_overlaps", 0), "leak_overlaps", minimum=0),
            real_pii_count=real_pii_count,
            sha256=optional_str(obj.get("sha256"), "sha256"),
        )


@dataclass(frozen=True)
class TrainingRunSpec:
    backend: ComputeBackend
    hardware_label: str
    duration_seconds: float
    cu_spent: float
    method_ru: str
    key_params: dict[str, Any] = field(default_factory=dict)
    review_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend.value,
            "hardware_label": self.hardware_label,
            "duration_seconds": self.duration_seconds,
            "cu_spent": self.cu_spent,
            "method_ru": self.method_ru,
            "key_params": dict(self.key_params),
            "review_sha256": self.review_sha256,
        }

    @classmethod
    def from_dict(cls, data: Any) -> TrainingRunSpec:
        obj = require_mapping(data, "TrainingRunSpec")
        return cls(
            backend=require_enum(ComputeBackend, obj.get("backend"), "backend"),
            hardware_label=require_str(obj.get("hardware_label"), "hardware_label"),
            duration_seconds=require_float(obj.get("duration_seconds", 0.0), "duration_seconds", minimum=0.0),
            cu_spent=require_float(obj.get("cu_spent", 0.0), "cu_spent", minimum=0.0),
            method_ru=require_str(obj.get("method_ru"), "method_ru"),
            key_params=require_dict(obj.get("key_params", {}), "key_params"),
            review_sha256=optional_str(obj.get("review_sha256"), "review_sha256"),
        )


@dataclass(frozen=True)
class DistillationInfo:
    used: bool
    provider: str
    mode: str
    why_ru: str
    cost_usd: float
    reasoning_tokens_saved: int
    gain_before_after_ru: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "used": self.used,
            "provider": self.provider,
            "mode": self.mode,
            "why_ru": self.why_ru,
            "cost_usd": self.cost_usd,
            "reasoning_tokens_saved": self.reasoning_tokens_saved,
            "gain_before_after_ru": self.gain_before_after_ru,
        }

    @classmethod
    def from_dict(cls, data: Any) -> DistillationInfo:
        obj = require_mapping(data, "DistillationInfo")
        reasoning_saved = require_int(
            obj.get("reasoning_tokens_saved", 0), "reasoning_tokens_saved", minimum=0
        )
        if reasoning_saved != 0:
            raise PrivacyViolationError("DistillationInfo.reasoning_tokens_saved must be 0")
        return cls(
            used=require_bool(obj.get("used"), "used"),
            provider=require_str(obj.get("provider", "none"), "provider"),
            mode=require_str(obj.get("mode", "none"), "mode"),
            why_ru=require_str(obj.get("why_ru"), "why_ru"),
            cost_usd=require_float(obj.get("cost_usd", 0.0), "cost_usd", minimum=0.0),
            reasoning_tokens_saved=reasoning_saved,
            gain_before_after_ru=require_str(obj.get("gain_before_after_ru"), "gain_before_after_ru"),
        )


@dataclass(frozen=True)
class PlainCard:
    experiment_id: str
    title_ru: str
    verdict_badge_ru: str
    user_benefit_ru: str
    section_1_model_role_ru: str
    section_2_before_state_ru: str
    section_3_dataset_ru: str
    section_4_training_ru: str
    section_5_distillation_ru: str
    section_6_result_explainer_ru: str
    lessons_ru: tuple[str, ...]
    return_trigger_ru: str
    next_step_ru: str
    style_lint_passed: bool
    style_lint_warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "experiment_id": self.experiment_id,
            "title_ru": self.title_ru,
            "verdict_badge_ru": self.verdict_badge_ru,
            "user_benefit_ru": self.user_benefit_ru,
            "section_1_model_role_ru": self.section_1_model_role_ru,
            "section_2_before_state_ru": self.section_2_before_state_ru,
            "section_3_dataset_ru": self.section_3_dataset_ru,
            "section_4_training_ru": self.section_4_training_ru,
            "section_5_distillation_ru": self.section_5_distillation_ru,
            "section_6_result_explainer_ru": self.section_6_result_explainer_ru,
            "lessons_ru": list(self.lessons_ru),
            "return_trigger_ru": self.return_trigger_ru,
            "next_step_ru": self.next_step_ru,
            "style_lint_passed": self.style_lint_passed,
            "style_lint_warnings": list(self.style_lint_warnings),
        }

    @classmethod
    def from_dict(cls, data: Any) -> PlainCard:
        obj = require_mapping(data, "PlainCard")
        return cls(
            experiment_id=require_str(obj.get("experiment_id"), "experiment_id"),
            title_ru=require_str(obj.get("title_ru"), "title_ru"),
            verdict_badge_ru=require_str(obj.get("verdict_badge_ru"), "verdict_badge_ru"),
            user_benefit_ru=require_str(obj.get("user_benefit_ru"), "user_benefit_ru"),
            section_1_model_role_ru=require_str(obj.get("section_1_model_role_ru"), "section_1_model_role_ru"),
            section_2_before_state_ru=require_str(
                obj.get("section_2_before_state_ru"), "section_2_before_state_ru"
            ),
            section_3_dataset_ru=require_str(obj.get("section_3_dataset_ru"), "section_3_dataset_ru"),
            section_4_training_ru=require_str(obj.get("section_4_training_ru"), "section_4_training_ru"),
            section_5_distillation_ru=require_str(
                obj.get("section_5_distillation_ru"), "section_5_distillation_ru"
            ),
            section_6_result_explainer_ru=require_str(
                obj.get("section_6_result_explainer_ru"), "section_6_result_explainer_ru"
            ),
            lessons_ru=require_str_tuple(obj.get("lessons_ru", ()), "lessons_ru"),
            return_trigger_ru=require_str(obj.get("return_trigger_ru"), "return_trigger_ru"),
            next_step_ru=require_str(obj.get("next_step_ru"), "next_step_ru"),
            style_lint_passed=require_bool(obj.get("style_lint_passed", True), "style_lint_passed"),
            style_lint_warnings=require_str_tuple(obj.get("style_lint_warnings", ()), "style_lint_warnings"),
        )


@dataclass(frozen=True)
class ExperimentRecord:
    experiment_id: str
    name_ru: str
    track: ModelTrack
    role: ModelRole
    date_utc: str
    verdict: Verdict
    primary_cause: FailureRootCause
    contributing_causes: tuple[FailureRootCause, ...]
    artifact_sha256: str | None
    source_report_ref: str
    user_value_ru: str
    before_summary_ru: str
    after_summary_ru: str
    dataset: DatasetProvenance
    training: TrainingRunSpec
    distillation: DistillationInfo
    baseline_eval: EvalSnapshot | None
    candidate_eval: EvalSnapshot
    verification: VerificationReport
    plain_card: PlainCard | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "experiment_id": self.experiment_id,
            "name_ru": self.name_ru,
            "track": self.track.value,
            "role": self.role.value,
            "date_utc": self.date_utc,
            "verdict": self.verdict.value,
            "primary_cause": self.primary_cause.value,
            "contributing_causes": [item.value for item in self.contributing_causes],
            "artifact_sha256": self.artifact_sha256,
            "source_report_ref": self.source_report_ref,
            "user_value_ru": self.user_value_ru,
            "before_summary_ru": self.before_summary_ru,
            "after_summary_ru": self.after_summary_ru,
            "dataset": self.dataset.to_dict(),
            "training": self.training.to_dict(),
            "distillation": self.distillation.to_dict(),
            "baseline_eval": self.baseline_eval.to_dict() if self.baseline_eval is not None else None,
            "candidate_eval": self.candidate_eval.to_dict(),
            "verification": self.verification.to_dict(),
            "plain_card": self.plain_card.to_dict() if self.plain_card is not None else None,
        }

    @classmethod
    def from_dict(cls, data: Any) -> ExperimentRecord:
        obj = require_mapping(data, "ExperimentRecord")
        raw_contrib = obj.get("contributing_causes", ())
        if not isinstance(raw_contrib, (list, tuple)):
            raise ValidationError("ExperimentRecord.contributing_causes must be a list")
        raw_base = obj.get("baseline_eval")
        raw_card = obj.get("plain_card")
        return cls(
            experiment_id=require_str(obj.get("experiment_id"), "experiment_id"),
            name_ru=require_str(obj.get("name_ru"), "name_ru"),
            track=require_enum(ModelTrack, obj.get("track"), "track"),
            role=require_enum(ModelRole, obj.get("role"), "role"),
            date_utc=require_str(obj.get("date_utc"), "date_utc"),
            verdict=require_enum(Verdict, obj.get("verdict"), "verdict"),
            primary_cause=require_enum(FailureRootCause, obj.get("primary_cause"), "primary_cause"),
            contributing_causes=tuple(
                require_enum(FailureRootCause, item, f"contributing_causes[{idx}]")
                for idx, item in enumerate(raw_contrib)
            ),
            artifact_sha256=optional_str(obj.get("artifact_sha256"), "artifact_sha256"),
            source_report_ref=require_str(obj.get("source_report_ref"), "source_report_ref"),
            user_value_ru=require_str(obj.get("user_value_ru"), "user_value_ru"),
            before_summary_ru=require_str(obj.get("before_summary_ru"), "before_summary_ru"),
            after_summary_ru=require_str(obj.get("after_summary_ru"), "after_summary_ru"),
            dataset=DatasetProvenance.from_dict(obj.get("dataset")),
            training=TrainingRunSpec.from_dict(obj.get("training")),
            distillation=DistillationInfo.from_dict(obj.get("distillation")),
            baseline_eval=EvalSnapshot.from_dict(raw_base) if raw_base is not None else None,
            candidate_eval=EvalSnapshot.from_dict(obj.get("candidate_eval")),
            verification=VerificationReport.from_dict(obj.get("verification")),
            plain_card=PlainCard.from_dict(raw_card) if raw_card is not None else None,
        )


@dataclass(frozen=True)
class BacklogItem:
    backlog_id: str
    priority: str
    track: ModelTrack
    role: ModelRole
    status: BacklogStatus
    title_ru: str
    user_benefit_ru: str
    hypothesis_ru: str
    recommended_backend: ComputeBackend
    estimated_cu: float
    estimated_usd: float
    estimated_minutes: int
    prerequisites_ru: tuple[str, ...]
    drop_reason_ru: str | None
    return_trigger_ru: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "backlog_id": self.backlog_id,
            "priority": self.priority,
            "track": self.track.value,
            "role": self.role.value,
            "status": self.status.value,
            "title_ru": self.title_ru,
            "user_benefit_ru": self.user_benefit_ru,
            "hypothesis_ru": self.hypothesis_ru,
            "recommended_backend": self.recommended_backend.value,
            "estimated_cu": self.estimated_cu,
            "estimated_usd": self.estimated_usd,
            "estimated_minutes": self.estimated_minutes,
            "prerequisites_ru": list(self.prerequisites_ru),
            "drop_reason_ru": self.drop_reason_ru,
            "return_trigger_ru": self.return_trigger_ru,
        }

    @classmethod
    def from_dict(cls, data: Any) -> BacklogItem:
        obj = require_mapping(data, "BacklogItem")
        priority = require_str(obj.get("priority"), "priority")
        if priority not in ("P0", "P1", "P2", "ARCHIVED"):
            raise ValidationError(f"BacklogItem.priority invalid: {priority!r}")
        return cls(
            backlog_id=require_str(obj.get("backlog_id"), "backlog_id"),
            priority=priority,
            track=require_enum(ModelTrack, obj.get("track"), "track"),
            role=require_enum(ModelRole, obj.get("role"), "role"),
            status=require_enum(BacklogStatus, obj.get("status"), "status"),
            title_ru=require_str(obj.get("title_ru"), "title_ru"),
            user_benefit_ru=require_str(obj.get("user_benefit_ru"), "user_benefit_ru"),
            hypothesis_ru=require_str(obj.get("hypothesis_ru"), "hypothesis_ru"),
            recommended_backend=require_enum(
                ComputeBackend, obj.get("recommended_backend"), "recommended_backend"
            ),
            estimated_cu=require_float(obj.get("estimated_cu", 0.0), "estimated_cu", minimum=0.0),
            estimated_usd=require_float(obj.get("estimated_usd", 0.0), "estimated_usd", minimum=0.0),
            estimated_minutes=require_int(obj.get("estimated_minutes", 1), "estimated_minutes", minimum=0),
            prerequisites_ru=require_str_tuple(obj.get("prerequisites_ru", ()), "prerequisites_ru"),
            drop_reason_ru=optional_str(obj.get("drop_reason_ru"), "drop_reason_ru"),
            return_trigger_ru=require_str(obj.get("return_trigger_ru"), "return_trigger_ru"),
        )


@dataclass(frozen=True)
class ColabQuotaSnapshot:
    captured_at_utc: str
    balance_cu: float
    usage_rate_cu_hr: float
    active_assignments: int
    active_session_names: tuple[str, ...] = ()
    source: str = "colab_cli"

    def to_dict(self) -> dict[str, Any]:
        return {
            "captured_at_utc": self.captured_at_utc,
            "balance_cu": self.balance_cu,
            "usage_rate_cu_hr": self.usage_rate_cu_hr,
            "active_assignments": self.active_assignments,
            "active_session_names": list(self.active_session_names),
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: Any) -> ColabQuotaSnapshot:
        obj = require_mapping(data, "ColabQuotaSnapshot")
        return cls(
            captured_at_utc=require_str(obj.get("captured_at_utc"), "captured_at_utc"),
            balance_cu=require_float(obj.get("balance_cu"), "balance_cu", minimum=0.0),
            usage_rate_cu_hr=require_float(obj.get("usage_rate_cu_hr", 0.0), "usage_rate_cu_hr", minimum=0.0),
            active_assignments=require_int(obj.get("active_assignments", 0), "active_assignments", minimum=0),
            active_session_names=require_str_tuple(
                obj.get("active_session_names", ()), "active_session_names"
            ),
            source=require_str(obj.get("source", "colab_cli"), "source"),
        )


DEFAULT_CU_RATES_PER_HOUR: dict[str, float] = {
    ComputeBackend.VINT_CPU.value: 0.0,
    ComputeBackend.COLAB_T4.value: 1.96,
    ComputeBackend.COLAB_L4.value: 4.82,
    ComputeBackend.COLAB_A100.value: 11.77,
}


@dataclass(frozen=True)
class ColabQuotaPolicy:
    min_reserve_cu: float = 25.0
    max_job_cu: float = 15.0
    max_wall_seconds: int = 3600
    cu_rates_per_hour: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_CU_RATES_PER_HOUR))

    def rate_for(self, backend: ComputeBackend) -> float:
        rate = self.cu_rates_per_hour.get(backend.value)
        if rate is None:
            raise ValidationError(f"Unknown backend rate for {backend.value}")
        return require_float(rate, f"cu_rates_per_hour[{backend.value}]", minimum=0.0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "min_reserve_cu": self.min_reserve_cu,
            "max_job_cu": self.max_job_cu,
            "max_wall_seconds": self.max_wall_seconds,
            "cu_rates_per_hour": dict(self.cu_rates_per_hour),
        }


@dataclass(frozen=True)
class ColabRunRecord:
    run_id: str
    backlog_id: str | None
    experiment_id: str | None
    job_uuid: str
    session_name: str
    backend: ComputeBackend
    state: ColabRunState
    started_at_utc: str
    finished_at_utc: str | None = None
    wall_budget_s: int = 2400
    elapsed_s: float | None = None
    estimated_cu: float = 0.0
    before_cu: float | None = None
    after_cu: float | None = None
    actual_cu_spent: float | None = None
    endpoint_sha256: str | None = None
    unit_name: str | None = None
    launch_id: str | None = None
    post_active_assignments: int | None = None
    artifact_digests: dict[str, str] = field(default_factory=dict)
    error_summary: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "backlog_id": self.backlog_id,
            "experiment_id": self.experiment_id,
            "job_uuid": self.job_uuid,
            "session_name": self.session_name,
            "backend": self.backend.value,
            "state": self.state.value,
            "started_at_utc": self.started_at_utc,
            "finished_at_utc": self.finished_at_utc,
            "wall_budget_s": self.wall_budget_s,
            "elapsed_s": self.elapsed_s,
            "estimated_cu": self.estimated_cu,
            "before_cu": self.before_cu,
            "after_cu": self.after_cu,
            "actual_cu_spent": self.actual_cu_spent,
            "endpoint_sha256": self.endpoint_sha256,
            "unit_name": self.unit_name,
            "launch_id": self.launch_id,
            "post_active_assignments": self.post_active_assignments,
            "artifact_digests": dict(self.artifact_digests),
            "error_summary": self.error_summary,
        }

    @classmethod
    def from_dict(cls, data: Any) -> ColabRunRecord:
        obj = require_mapping(data, "ColabRunRecord")
        raw_digests = require_dict(obj.get("artifact_digests", {}), "artifact_digests")
        digests: dict[str, str] = {}
        for key, val in raw_digests.items():
            digests[key] = require_str(val, f"artifact_digests[{key}]")
        return cls(
            run_id=require_str(obj.get("run_id"), "run_id"),
            backlog_id=optional_str(obj.get("backlog_id"), "backlog_id"),
            experiment_id=optional_str(obj.get("experiment_id"), "experiment_id"),
            job_uuid=require_str(obj.get("job_uuid"), "job_uuid"),
            session_name=require_str(obj.get("session_name"), "session_name"),
            backend=require_enum(ComputeBackend, obj.get("backend"), "backend"),
            state=require_enum(ColabRunState, obj.get("state"), "state"),
            started_at_utc=require_str(obj.get("started_at_utc"), "started_at_utc"),
            finished_at_utc=optional_str(obj.get("finished_at_utc"), "finished_at_utc"),
            wall_budget_s=require_int(obj.get("wall_budget_s", 2400), "wall_budget_s", minimum=60),
            elapsed_s=optional_float(obj.get("elapsed_s"), "elapsed_s", minimum=0.0),
            estimated_cu=require_float(obj.get("estimated_cu", 0.0), "estimated_cu", minimum=0.0),
            before_cu=optional_float(obj.get("before_cu"), "before_cu", minimum=0.0),
            after_cu=optional_float(obj.get("after_cu"), "after_cu", minimum=0.0),
            actual_cu_spent=optional_float(obj.get("actual_cu_spent"), "actual_cu_spent", minimum=0.0),
            endpoint_sha256=optional_str(obj.get("endpoint_sha256"), "endpoint_sha256"),
            unit_name=optional_str(obj.get("unit_name"), "unit_name"),
            launch_id=optional_str(obj.get("launch_id"), "launch_id"),
            post_active_assignments=optional_int(
                obj.get("post_active_assignments"), "post_active_assignments", minimum=0
            ),
            artifact_digests=digests,
            error_summary=optional_str(obj.get("error_summary"), "error_summary"),
        )


@dataclass(frozen=True)
class NightlyBudgetPolicy:
    enabled: bool = False
    requires_owner_approval: bool = True
    step1_ready: bool = True
    step2_ready: bool = False
    step3_enabled: bool = False
    max_cu_per_day: float = 8.0
    max_usd_per_day: float = 0.50
    min_reserve_cu: float = 25.0
    typical_cycle_t4_cu: float = 1.47
    typical_cycle_l4_cu: float = 3.62
    typical_cycle_usd: float = 0.2074
    typical_cycle_accepted_triplets: int = 2000

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "requires_owner_approval": self.requires_owner_approval,
            "step1_ready": self.step1_ready,
            "step2_ready": self.step2_ready,
            "step3_enabled": self.step3_enabled,
            "max_cu_per_day": self.max_cu_per_day,
            "max_usd_per_day": self.max_usd_per_day,
            "min_reserve_cu": self.min_reserve_cu,
            "typical_cycle_t4_cu": self.typical_cycle_t4_cu,
            "typical_cycle_l4_cu": self.typical_cycle_l4_cu,
            "typical_cycle_usd": self.typical_cycle_usd,
            "typical_cycle_accepted_triplets": self.typical_cycle_accepted_triplets,
        }

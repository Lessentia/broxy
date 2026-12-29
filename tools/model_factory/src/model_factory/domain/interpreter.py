"""Pure Sans-I/O 3-stage verification and multi-factor root-cause diagnosis.

Separates:
1. Role-specific R7 checkpoint feasibility (teacher vs student vs non-R7 roles).
2. End-to-end promotion gates (matched baseline, suite denominators, safety zero-regression,
   clean FP anti-regression, frozen vs refit calibration drift, VmHWM <= 512 MiB,
   leak_overlaps == 0, blind_exam_touched == False, and SmoothQuant V7c / V7c+L05/L07
   export graph proofs).
3. Multi-factor root-cause diagnosis (``primary_cause`` + ``contributing_causes``),
   emitting a ``ZeroCotDatasetSpec`` strictly when measured ``slice_deficits`` exist
   and ``DATA_WALL`` is diagnosed.
"""

from __future__ import annotations

import re
from typing import Any

from model_factory.domain.cycle_spec import build_zerocot_spec_from_deficits
from model_factory.domain.types import (
    EvalSnapshot,
    ExportProof,
    FailureRootCause,
    ModelRole,
    NextActionKind,
    PrivacyViolationError,
    SuiteMetric,
    ValidationError,
    Verdict,
    VerificationReport,
    ZeroCotDatasetSpec,
    require_float,
    require_str,
)


EXPECTED_SUITE_DENOMINATORS: dict[str, int | tuple[int, int]] = {
    "e2": 91,
    "bsl_sql": 37,
    "e3": 340,
    "e4_152": 160,
    "e5": (60, 59),
    "e6": (60, 58),
    "e7": (78, 78),
    "public4": 519,
    "public88": 88,
    "diagonal": (400, 400),
    "ood_cal": 580,
    "ood_cal_pairs": 108,
}

SAFETY_SUITES: frozenset[str] = frozenset(
    {"e2", "e3", "e4_152", "e5", "e6", "e7", "diagonal", "ood_cal_pairs"}
)
SAFETY_ONLY_SUITES: frozenset[str] = frozenset({"e2", "e3", "e4_152", "ood_cal_pairs"})
CLEAN_ONLY_SUITES: frozenset[str] = frozenset({"bsl_sql", "public4", "public88", "ood_cal"})
CLEAN_FP_SUITES: frozenset[str] = frozenset(
    {"public4", "e7", "ood_cal", "bsl_sql", "public88", "e5", "e6", "diagonal"}
)

REQUIRED_GATE2_PROMOTION_SUITES: tuple[str, ...] = (
    "e2",
    "e3",
    "e4_152",
    "e5",
    "e6",
    "e7",
    "public4",
    "public88",
    "diagonal",
    "ood_cal",
    "ood_cal_pairs",
)

GATE2_PROMOTION_ROLES: frozenset[ModelRole] = frozenset(
    {ModelRole.STUDENT, ModelRole.TEACHER, ModelRole.DUAL_CASCADE}
)

ALLOWED_EXPORT_METHODS: frozenset[str] = frozenset(
    {
        "naive_int8",
        "selective_int8_v3",
        "selective_int8_v3_geglu_top8",
        "selective_int8_v3b",
        "smoothquant_v7c",
        "smoothquant_v7c_l05_l07",
        "smoothquant_v8b",
        "fp32",
        "none",
    }
)

QUANTIZED_EXPORT_METHODS: frozenset[str] = frozenset(
    {
        "naive_int8",
        "selective_int8_v3",
        "selective_int8_v3_geglu_top8",
        "selective_int8_v3b",
        "smoothquant_v7c",
        "smoothquant_v7c_l05_l07",
        "smoothquant_v8b",
    }
)

_SUITE_ID_ALIASES: dict[str, str] = {
    "e4_152fz": "e4_152",
    "e4_152_fz": "e4_152",
    "bsl": "bsl_sql",
    "e2_bsl_sql": "bsl_sql",
    "bsl/sql": "bsl_sql",
}


def canonical_suite_id(raw_id: str) -> str:
    """Normalize suite identifiers (e.g. `E3` -> `e3`, `ood_cal-pairs` -> `ood_cal_pairs`)."""
    cleaned = raw_id.strip().lower().replace("-", "_").replace(" ", "_")
    return _SUITE_ID_ALIASES.get(cleaned, cleaned)


def _canonicalize_suite_map(suites: tuple[SuiteMetric, ...]) -> tuple[dict[str, SuiteMetric], bool]:
    """Return `(canonical_id -> SuiteMetric, had_duplicates)`."""
    mapped: dict[str, SuiteMetric] = {}
    had_dups = False
    for suite in suites:
        cid = canonical_suite_id(suite.suite_id)
        if cid in mapped:
            had_dups = True
        mapped[cid] = SuiteMetric(
            suite_id=cid,
            leaks=suite.leaks,
            leaks_total=suite.leaks_total,
            clean_fp=suite.clean_fp,
            clean_total=suite.clean_total,
            fast_exit_count=suite.fast_exit_count,
            fast_exit_rate=suite.fast_exit_rate,
            route_c_count=suite.route_c_count,
            extra=dict(suite.extra),
        )
    return mapped, had_dups

LOCAL_SERVING_ROLES: frozenset[ModelRole] = frozenset(
    {
        ModelRole.STUDENT,
        ModelRole.DUAL_CASCADE,
        ModelRole.CLASSIFIER,
        ModelRole.OCR_VISUAL,
    }
)

TEACHER_MAX_RECALL_LEAKS: int = 14
TEACHER_MAX_FULLSPAN_MISSES: int = 1
TEACHER_MAX_CASCADE_LEAKS: int = 0

STUDENT_MAX_RECALL_LEAKS: int = 24
STUDENT_MAX_FULLSPAN_MISSES: int = 12
STUDENT_MAX_CASCADE_LEAKS: int = 0
STUDENT_MIN_CLEAN_FAST_EXIT: float = 0.85

VMHWM_MAX_MIB: float = 512.0
VMHWM_DROP_MIB: float = 768.0
MODEL_SIZE_DROP_MIB: float = 512.0
CALIBRATION_DRIFT_FP_LIMIT: int = 5
QUANT_FAST_EXIT_DROP_LIMIT: float = 0.02
FP32_FOLD_MAX_DIFF_LIMIT: float = 1e-4

SMOOTHQUANT_REQUIRED_HEAD_EXCLUSIONS: tuple[str, ...] = (
    "/risk/Gemm",
    "/risk/Gemm_MatMul",
    "/bio/MatMul",
)

_L05_MLP_WO_RE = re.compile(
    r"(?:(?:layers?|blocks?)[./_]0?5(?![0-9])|\bl05\b).*mlp[./_]wo",
    re.IGNORECASE,
)
_L07_MLP_WO_RE = re.compile(
    r"(?:(?:layers?|blocks?)[./_]0?7(?![0-9])|\bl07\b).*mlp[./_]wo",
    re.IGNORECASE,
)

_HYPERPARAM_FLAG_KEYS: tuple[str, ...] = (
    "loss_diverged",
    "training_collapsed",
    "grad_explosion",
    "overfit_detected",
    "hyperparam_regression",
    "same_dataset_as_baseline",
    "lr_instability",
    "loss_weight_imbalance",
)


def evaluate_checkpoint_feasibility(
    snapshot: EvalSnapshot,
) -> tuple[bool | None, list[str], list[str]]:
    """Evaluate official R7 checkpoint feasibility for teacher and student roles.

    Returns ``(feasible, passed_gates, failed_gates)``.
    For non-R7 roles (``OCR_VISUAL``, ``CLASSIFIER``, ``SYNTH_PIPELINE``, ``DUAL_CASCADE``),
    returns ``(None, [], [])``.
    """
    if not isinstance(snapshot, EvalSnapshot):
        raise ValidationError("snapshot must be an EvalSnapshot instance")

    if snapshot.role not in (ModelRole.TEACHER, ModelRole.STUDENT):
        return None, [], []

    passed: list[str] = []
    failed: list[str] = []

    if snapshot.role == ModelRole.TEACHER:
        role_tag = "teacher"
        max_leaks = TEACHER_MAX_RECALL_LEAKS
        max_fullspan = TEACHER_MAX_FULLSPAN_MISSES
        max_cascade = TEACHER_MAX_CASCADE_LEAKS
    else:
        role_tag = "student"
        max_leaks = STUDENT_MAX_RECALL_LEAKS
        max_fullspan = STUDENT_MAX_FULLSPAN_MISSES
        max_cascade = STUDENT_MAX_CASCADE_LEAKS

    if snapshot.canary_recall_leaks is None:
        failed.append(f"r7_{role_tag}_recall_leaks_missing")
    elif snapshot.canary_recall_leaks <= max_leaks:
        passed.append(f"r7_{role_tag}_recall_leaks<={max_leaks}:{snapshot.canary_recall_leaks}")
    else:
        failed.append(f"r7_{role_tag}_recall_leaks>{max_leaks}:{snapshot.canary_recall_leaks}")

    if snapshot.canary_fullspan_misses is None:
        failed.append(f"r7_{role_tag}_fullspan_misses_missing")
    elif snapshot.canary_fullspan_misses <= max_fullspan:
        passed.append(
            f"r7_{role_tag}_fullspan_misses<={max_fullspan}:{snapshot.canary_fullspan_misses}"
        )
    else:
        failed.append(
            f"r7_{role_tag}_fullspan_misses>{max_fullspan}:{snapshot.canary_fullspan_misses}"
        )

    if snapshot.canary_cascade_leaks is None:
        failed.append(f"r7_{role_tag}_cascade_leaks_missing")
    elif snapshot.canary_cascade_leaks == max_cascade:
        passed.append(f"r7_{role_tag}_cascade_leaks==0")
    else:
        failed.append(f"r7_{role_tag}_cascade_leaks!=0:{snapshot.canary_cascade_leaks}")

    if snapshot.role == ModelRole.STUDENT:
        if snapshot.canary_clean_fast_exit_rate is None:
            failed.append("r7_student_clean_fast_exit_rate_missing")
        elif snapshot.canary_clean_fast_exit_rate >= STUDENT_MIN_CLEAN_FAST_EXIT:
            passed.append(
                f"r7_student_clean_fast_exit_rate>={STUDENT_MIN_CLEAN_FAST_EXIT:.2f}:"
                f"{snapshot.canary_clean_fast_exit_rate:.4f}"
            )
        else:
            failed.append(
                f"r7_student_clean_fast_exit_rate<{STUDENT_MIN_CLEAN_FAST_EXIT:.2f}:"
                f"{snapshot.canary_clean_fast_exit_rate:.4f}"
            )

    return len(failed) == 0, passed, failed


def _evaluate_fp32_feasibility(snapshot: EvalSnapshot) -> bool | None:
    """Evaluate R7 feasibility on FP32 canary metrics if populated."""
    if snapshot.role == ModelRole.TEACHER:
        if (
            snapshot.fp32_canary_recall_leaks is None
            or snapshot.fp32_canary_fullspan_misses is None
            or snapshot.fp32_canary_cascade_leaks is None
        ):
            return None
        return (
            snapshot.fp32_canary_recall_leaks <= TEACHER_MAX_RECALL_LEAKS
            and snapshot.fp32_canary_fullspan_misses <= TEACHER_MAX_FULLSPAN_MISSES
            and snapshot.fp32_canary_cascade_leaks == TEACHER_MAX_CASCADE_LEAKS
        )
    if snapshot.role == ModelRole.STUDENT:
        if (
            snapshot.fp32_canary_recall_leaks is None
            or snapshot.fp32_canary_fullspan_misses is None
            or snapshot.fp32_canary_cascade_leaks is None
            or snapshot.fp32_canary_clean_fast_exit_rate is None
        ):
            return None
        return (
            snapshot.fp32_canary_recall_leaks <= STUDENT_MAX_RECALL_LEAKS
            and snapshot.fp32_canary_fullspan_misses <= STUDENT_MAX_FULLSPAN_MISSES
            and snapshot.fp32_canary_cascade_leaks == STUDENT_MAX_CASCADE_LEAKS
            and snapshot.fp32_canary_clean_fast_exit_rate >= STUDENT_MIN_CLEAN_FAST_EXIT
        )
    return None


def verify_export_proof(
    proof: ExportProof,
    role: ModelRole,
) -> tuple[list[str], list[str]]:
    """Validate ONNX / SmoothQuant export graph proof.

    Returns ``(passed_gates, failed_gates)``. Never rejects on ``val_risk_rmse`` alone.
    """
    if not isinstance(proof, ExportProof):
        raise ValidationError("proof must be an ExportProof instance")
    if not isinstance(role, ModelRole):
        raise ValidationError("role must be a ModelRole instance")

    passed: list[str] = []
    failed: list[str] = []

    if proof.excluded_nodes_quantized == 0:
        passed.append("export_excluded_nodes_quantized==0")
    else:
        failed.append(f"export_excluded_nodes_quantized:{proof.excluded_nodes_quantized}")

    if proof.ort_1_32_parity_ok:
        passed.append("export_ort_1_32_parity_ok")
    else:
        failed.append("export_ort_1_32_parity_failed")

    method = proof.method.strip().lower()
    if method not in ALLOWED_EXPORT_METHODS:
        failed.append(f"export_unknown_method:{proof.method}")
        return passed, failed
    if role == ModelRole.STUDENT and method not in QUANTIZED_EXPORT_METHODS:
        failed.append(f"export_student_requires_quantized_method:{proof.method}")
    passed.append(f"export_method_allowed:{method}")

    if method in QUANTIZED_EXPORT_METHODS:
        if proof.matmul_int_count is None or proof.matmul_int_count <= 0:
            failed.append(f"export_matmul_int_count_invalid:{proof.matmul_int_count}")
        if not proof.reduce_range:
            failed.append("export_reduce_range_disabled")
        else:
            passed.append("export_reduce_range_enabled")

    if method in ("smoothquant_v7c", "smoothquant_v7c_l05_l07"):
        if proof.per_channel:
            passed.append("export_per_channel_enabled")
        else:
            failed.append("export_per_channel_disabled")

        if proof.fp32_fold_max_diff is None:
            failed.append("export_fp32_fold_max_diff_missing")
        elif proof.fp32_fold_max_diff <= FP32_FOLD_MAX_DIFF_LIMIT:
            passed.append(f"export_fp32_fold_max_diff<={FP32_FOLD_MAX_DIFF_LIMIT:.0e}")
        else:
            failed.append(
                f"export_fp32_fold_max_diff_exceeded:{proof.fp32_fold_max_diff:.2e}"
            )

        excluded_set = set(proof.excluded_nodes)
        for node_name in SMOOTHQUANT_REQUIRED_HEAD_EXCLUSIONS:
            if node_name in excluded_set:
                passed.append(f"export_head_excluded:{node_name}")
            else:
                failed.append(f"export_missing_exclusion:{node_name}")

        if role == ModelRole.STUDENT:
            if method == "smoothquant_v7c_l05_l07":
                has_l05 = any(_L05_MLP_WO_RE.search(node) for node in proof.excluded_nodes)
                has_l07 = any(_L07_MLP_WO_RE.search(node) for node in proof.excluded_nodes)
                if has_l05:
                    passed.append("export_l05_mlp_wo_excluded")
                else:
                    failed.append("export_missing_exclusion:L05_mlp_Wo")
                if has_l07:
                    passed.append("export_l07_mlp_wo_excluded")
                else:
                    failed.append("export_missing_exclusion:L07_mlp_Wo")

                if proof.matmul_int_count == 46:
                    passed.append("export_matmul_int_count==46")
                else:
                    failed.append(
                        f"export_matmul_int_count_mismatch:expected_46_got_{proof.matmul_int_count}"
                    )
            else:
                if proof.matmul_int_count == 48:
                    passed.append("export_matmul_int_count==48")
                else:
                    failed.append(
                        f"export_matmul_int_count_mismatch:expected_48_got_{proof.matmul_int_count}"
                    )

    return passed, failed


def _validate_suite_expected_denominators(
    suite: SuiteMetric,
    *,
    passed: list[str],
    failed: list[str],
    missing: list[str],
) -> bool:
    """Validate a single suite against EXPECTED_SUITE_DENOMINATORS. Returns True on mismatch."""
    expected = EXPECTED_SUITE_DENOMINATORS.get(suite.suite_id)
    if expected is None:
        return False

    mismatch = False
    if isinstance(expected, tuple):
        exp_leaks_total, exp_clean_total = expected
        if suite.leaks is not None and suite.leaks_total is None:
            missing.append(f"suite:{suite.suite_id}:leaks_total")
            failed.append(f"suite_denominator_missing:{suite.suite_id}:leaks_total")
            mismatch = True
        elif suite.leaks_total is not None and suite.leaks_total != exp_leaks_total:
            failed.append(
                f"suite_denominator_mismatch:{suite.suite_id}:leaks_total:"
                f"{suite.leaks_total}!={exp_leaks_total}"
            )
            mismatch = True
        elif suite.leaks_total == exp_leaks_total:
            passed.append(f"suite_denominator_ok:{suite.suite_id}:leaks_total=={exp_leaks_total}")

        if suite.clean_fp is not None and suite.clean_total is None:
            missing.append(f"suite:{suite.suite_id}:clean_total")
            failed.append(f"suite_denominator_missing:{suite.suite_id}:clean_total")
            mismatch = True
        elif suite.clean_total is not None and suite.clean_total != exp_clean_total:
            failed.append(
                f"suite_denominator_mismatch:{suite.suite_id}:clean_total:"
                f"{suite.clean_total}!={exp_clean_total}"
            )
            mismatch = True
        elif suite.clean_total == exp_clean_total:
            passed.append(f"suite_denominator_ok:{suite.suite_id}:clean_total=={exp_clean_total}")
        return mismatch

    if suite.suite_id in SAFETY_ONLY_SUITES:
        if suite.leaks is not None and suite.leaks_total is None:
            missing.append(f"suite:{suite.suite_id}:leaks_total")
            failed.append(f"suite_denominator_missing:{suite.suite_id}:leaks_total")
            mismatch = True
        elif suite.leaks_total is not None and suite.leaks_total != expected:
            failed.append(
                f"suite_denominator_mismatch:{suite.suite_id}:leaks_total:"
                f"{suite.leaks_total}!={expected}"
            )
            mismatch = True
        elif suite.leaks_total == expected:
            passed.append(f"suite_denominator_ok:{suite.suite_id}:leaks_total=={expected}")

    if suite.suite_id in CLEAN_ONLY_SUITES:
        if suite.clean_fp is not None and suite.clean_total is None:
            missing.append(f"suite:{suite.suite_id}:clean_total")
            failed.append(f"suite_denominator_missing:{suite.suite_id}:clean_total")
            mismatch = True
        elif suite.clean_total is not None and suite.clean_total != expected:
            failed.append(
                f"suite_denominator_mismatch:{suite.suite_id}:clean_total:"
                f"{suite.clean_total}!={expected}"
            )
            mismatch = True
        elif suite.clean_total == expected:
            passed.append(f"suite_denominator_ok:{suite.suite_id}:clean_total=={expected}")

    return mismatch


def _compare_suites_with_baseline(
    cand_suites: dict[str, SuiteMetric],
    base_suites: dict[str, SuiteMetric],
    *,
    passed: list[str],
    failed: list[str],
    missing: list[str],
    deltas: dict[str, Any],
) -> tuple[bool, bool, bool, bool]:
    """Compare candidate suites against baseline suites.

    Returns ``(denom_mismatch, safety_regression, clean_fp_regression, ood_cal_fp_regressed)``.
    """
    denom_mismatch = False
    safety_regression = False
    clean_fp_regression = False
    ood_cal_fp_regressed = False

    for suite_id in sorted(base_suites):
        if suite_id not in cand_suites:
            missing.append(f"suite:{suite_id}")
            failed.append(f"suite_missing:{suite_id}")

    for suite_id in sorted(set(cand_suites) & set(base_suites)):
        cand_s = cand_suites[suite_id]
        base_s = base_suites[suite_id]

        if base_s.leaks_total is not None:
            if cand_s.leaks_total is None:
                missing.append(f"suite:{suite_id}:leaks_total")
                failed.append(f"suite_denominator_missing_vs_baseline:{suite_id}:leaks_total")
                denom_mismatch = True
            elif cand_s.leaks_total != base_s.leaks_total:
                failed.append(
                    f"suite_denominator_mismatch_vs_baseline:{suite_id}:leaks_total:"
                    f"{cand_s.leaks_total}!={base_s.leaks_total}"
                )
                denom_mismatch = True

        if base_s.clean_total is not None:
            if cand_s.clean_total is None:
                missing.append(f"suite:{suite_id}:clean_total")
                failed.append(f"suite_denominator_missing_vs_baseline:{suite_id}:clean_total")
                denom_mismatch = True
            elif cand_s.clean_total != base_s.clean_total:
                failed.append(
                    f"suite_denominator_mismatch_vs_baseline:{suite_id}:clean_total:"
                    f"{cand_s.clean_total}!={base_s.clean_total}"
                )
                denom_mismatch = True

        if suite_id in SAFETY_SUITES and base_s.leaks is not None:
            if cand_s.leaks is None:
                missing.append(f"suite:{suite_id}:leaks")
                failed.append(f"suite_metric_missing:{suite_id}:leaks")
            else:
                leak_delta = cand_s.leaks - base_s.leaks
                deltas[f"suite:{suite_id}:leaks_delta"] = leak_delta
                if leak_delta > 0:
                    failed.append(
                        f"suite_safety_leak_regression:{suite_id}:+{leak_delta}"
                        f"({base_s.leaks}->{cand_s.leaks})"
                    )
                    safety_regression = True
                else:
                    passed.append(
                        f"suite_safety_no_regression:{suite_id}:{base_s.leaks}->{cand_s.leaks}"
                    )

        if suite_id in CLEAN_FP_SUITES and base_s.clean_fp is not None:
            if cand_s.clean_fp is None:
                missing.append(f"suite:{suite_id}:clean_fp")
                failed.append(f"suite_metric_missing:{suite_id}:clean_fp")
            else:
                fp_delta = cand_s.clean_fp - base_s.clean_fp
                deltas[f"suite:{suite_id}:clean_fp_delta"] = fp_delta
                if fp_delta > 0:
                    failed.append(
                        f"suite_clean_fp_regression:{suite_id}:+{fp_delta}"
                        f"({base_s.clean_fp}->{cand_s.clean_fp})"
                    )
                    clean_fp_regression = True
                    if suite_id == "ood_cal":
                        ood_cal_fp_regressed = True
                else:
                    passed.append(
                        f"suite_clean_fp_no_regression:{suite_id}:{base_s.clean_fp}->{cand_s.clean_fp}"
                    )

        if cand_s.fast_exit_rate is not None and base_s.fast_exit_rate is not None:
            deltas[f"suite:{suite_id}:fast_exit_rate_delta"] = round(
                cand_s.fast_exit_rate - base_s.fast_exit_rate, 6
            )

    return denom_mismatch, safety_regression, clean_fp_regression, ood_cal_fp_regressed


def _has_explicit_hyperparam_flags(custom_metrics: dict[str, Any]) -> bool:
    for key in _HYPERPARAM_FLAG_KEYS:
        if custom_metrics.get(key) is True:
            return True
    return False


def _has_intrinsic_fp32_safety_leaks(candidate: EvalSnapshot) -> bool:
    if candidate.fp32_canary_recall_leaks is None:
        return False
    if candidate.role == ModelRole.TEACHER:
        return candidate.fp32_canary_recall_leaks > TEACHER_MAX_RECALL_LEAKS
    if candidate.role == ModelRole.STUDENT:
        return candidate.fp32_canary_recall_leaks > STUDENT_MAX_RECALL_LEAKS
    return False


def _cause_label_ru(cause: FailureRootCause) -> str:
    labels: dict[FailureRootCause, str] = {
        FailureRootCause.NONE: "ограничений не выявлено / NONE",
        FailureRootCause.DATA_WALL: "нехватка или загрязнение данных / DATA_WALL",
        FailureRootCause.QUANTIZATION_WALL: "деградация при квантовании и экспорте / QUANTIZATION_WALL",
        FailureRootCause.ARCHITECTURE_WALL: "превышение бюджета памяти или размера модели / ARCHITECTURE_WALL",
        FailureRootCause.HYPERPARAM_WALL: "неудачные гиперпараметры обучения / HYPERPARAM_WALL",
        FailureRootCause.CALIBRATION_WALL: "дрейф калибровки порогов / CALIBRATION_WALL",
        FailureRootCause.INFRA_ABORT: "инфраструктурный сбой прогона / INFRA_ABORT",
        FailureRootCause.UNKNOWN: "недостаточно сопоставимых данных для вердикта / UNKNOWN",
    }
    return labels[cause]


def _choose_next_action(
    verdict: Verdict,
    primary_cause: FailureRootCause,
    *,
    zerocot_spec: ZeroCotDatasetSpec | None,
    data_contamination: bool,
) -> NextActionKind:
    if verdict == Verdict.PROMOTE_CANDIDATE:
        return NextActionKind.PROMOTE_TO_STAGE
    if verdict == Verdict.DROP:
        return NextActionKind.ARCHIVE_UNTIL_TRIGGER
    if primary_cause == FailureRootCause.INFRA_ABORT:
        return NextActionKind.FIX_INFRA_AND_RETRY
    if primary_cause == FailureRootCause.DATA_WALL:
        if zerocot_spec is not None:
            return NextActionKind.GENERATE_ZEROCOT_DATASET
        if data_contamination:
            return NextActionKind.RETUNE_TRAINING
        return NextActionKind.KEEP_CHAMPION
    if primary_cause == FailureRootCause.QUANTIZATION_WALL:
        return NextActionKind.UPGRADE_EXPORT
    if primary_cause == FailureRootCause.CALIBRATION_WALL:
        return NextActionKind.FIX_CALIBRATION
    if primary_cause == FailureRootCause.HYPERPARAM_WALL:
        return NextActionKind.RETUNE_TRAINING
    if primary_cause == FailureRootCause.ARCHITECTURE_WALL:
        return NextActionKind.UPGRADE_EXPORT
    return NextActionKind.KEEP_CHAMPION


def _build_plain_russian_narrative(
    experiment_id: str,
    verdict: Verdict,
    primary_cause: FailureRootCause,
    contributing_causes: tuple[FailureRootCause, ...],
    *,
    failed_gates: tuple[str, ...],
    missing_metrics: tuple[str, ...],
    next_action: NextActionKind,
    zerocot_spec: ZeroCotDatasetSpec | None,
    candidate: EvalSnapshot,
    data_contamination: bool,
) -> tuple[str, tuple[str, ...], str, str]:
    """Generate clean plain-Russian summary, lessons, return trigger, and next-action detail.

    Guarantees zero em-dashes (``\\u2014``) and pairs key technical terms as ``RU / EN``.
    """
    contrib_text = ""
    if contributing_causes:
        joined = ", ".join(_cause_label_ru(item) for item in contributing_causes)
        contrib_text = f" Дополнительные факторы: {joined}."

    if verdict == Verdict.PROMOTE_CANDIDATE:
        summary_ru = (
            f"Эксперимент {experiment_id} прошел все три стадии проверки без регрессий "
            f"по безопасности (safety suites), ложным срабатываниям (clean FP), калибровке "
            f"и бюджету памяти (VmHWM {candidate.vmhwm_mib:.1f} MiB <= 512.0 MiB). "
            f"Кандидат готов к переводу в этап stage (PROMOTE_CANDIDATE)."
        )
        lessons_ru = (
            "Все обязательные метрики, знаменатели наборов (suite denominators) и базовый "
            "чемпион (baseline) совпали без расхождений.",
            "Регрессий по пропускам ПДн (recall leaks) и ложным тревогам (clean FP) не обнаружено.",
        )
        return_trigger_ru = (
            "Пересмотр потребуется только при появлении новой регрессии на контрольных "
            "наборах или изменении бюджета памяти контура."
        )
        next_action_detail_ru = (
            "Перевести артефакт кандидата в контур stage (PROMOTE_TO_STAGE) с сохранением "
            "SHA-256 контрольных сумм и отчета проверки."
        )
        return summary_ru, lessons_ru, return_trigger_ru, next_action_detail_ru

    if primary_cause == FailureRootCause.ARCHITECTURE_WALL:
        if verdict == Verdict.DROP:
            summary_ru = (
                f"Эксперимент {experiment_id} отклонен (DROP) из-за архитектурного ограничения "
                f"(ARCHITECTURE_WALL): пиковая память (VmHWM {candidate.vmhwm_mib:.1f} MiB) или "
                f"размер файла модели ({candidate.model_size_mib:.1f} MiB) кратно превышают "
                f"лимит локального демона 512.0 MiB без пути сжатия в текущем виде.{contrib_text}"
            )
            lessons_ru = (
                f"Текущая конфигурация ({candidate.model_size_mib:.1f} MiB на диске, "
                f"VmHWM {candidate.vmhwm_mib:.1f} MiB) не помещается в бюджет 512.0 MiB.",
                "Полноразмерный FP32 или чрезмерно тяжелая архитектура не могут обслуживаться "
                "в локальном контуре Vint без дистилляции или квантования INT8.",
            )
            return_trigger_ru = (
                "Вернуться к направлению только после перехода на компактную архитектуру, "
                "квантование INT8 или расширения аппаратного лимита памяти выше 1024 MiB."
            )
            next_action_detail_ru = (
                "Архивировать эксперимент до срабатывания условия возврата (ARCHIVE_UNTIL_TRIGGER) "
                "и оставить действующего чемпиона в работе."
            )
            return summary_ru, lessons_ru, return_trigger_ru, next_action_detail_ru

        summary_ru = (
            f"Эксперимент {experiment_id} поставлен на паузу (HOLD): пиковая память "
            f"(VmHWM {candidate.vmhwm_mib:.1f} MiB) превышает лимит 512.0 MiB, но остается "
            f"в зоне оптимизации до 768.0 MiB (ARCHITECTURE_WALL).{contrib_text}"
        )
        lessons_ru = (
            f"Превышение памяти (VmHWM {candidate.vmhwm_mib:.1f} MiB > 512.0 MiB) блокирует "
            "продвижение кандидата в локальный контур.",
            "Нужна оптимизация графа экспорта (ONNX INT8 / SmoothQuant) или снижение буферов инференса.",
        )
        return_trigger_ru = (
            "Повторить полную проверку после снижения пиковой памяти (VmHWM) до уровня <= 512.0 MiB."
        )
        next_action_detail_ru = (
            "Улучшить экспорт и сжатие модели (UPGRADE_EXPORT), чтобы уложить VmHWM в лимит 512.0 MiB."
        )
        return summary_ru, lessons_ru, return_trigger_ru, next_action_detail_ru

    if primary_cause == FailureRootCause.DATA_WALL:
        if data_contamination:
            summary_ru = (
                f"Эксперимент {experiment_id} остановлен (HOLD) из-за пересечения обучающей и "
                f"проверочной выборок (leak_overlaps = {candidate.leak_overlaps}, DATA_WALL). "
                f"Метрики такого прогона нельзя использовать для продвижения.{contrib_text}"
            )
            lessons_ru = (
                f"Обнаружено {candidate.leak_overlaps} пересечений между train и eval (leak overlaps), "
                "что делает оценку недостоверной.",
                "Перед любым новым обучением требуется строгая дедупликация и повторная проверка чистоты выборки.",
            )
            return_trigger_ru = (
                "Повторить обучение и проверку после доведения leak_overlaps строго до 0."
            )
            next_action_detail_ru = (
                "Очистить датасет от пересечений с валидацией и перезапустить обучение (RETUNE_TRAINING)."
            )
            return summary_ru, lessons_ru, return_trigger_ru, next_action_detail_ru

        if zerocot_spec is not None:
            slices_list = ", ".join(item.source_slice_id for item in zerocot_spec.targets)
            summary_ru = (
                f"Эксперимент {experiment_id} не переведен в stage (HOLD). Основная причина: "
                f"дефицит обучающих данных на измеренных срезах ({slices_list}, DATA_WALL)."
                f"{contrib_text} Подготовлена спецификация синтетического набора без цепочек "
                f"рассуждений (Zero-CoT dataset) на {zerocot_spec.total_target_accepted_triplets} "
                f"принятых триплетов (ориентир ${zerocot_spec.estimated_total_usd:.4f}, "
                f"потолок ${zerocot_spec.hard_usd_cap:.2f})."
            )
            lessons: list[str] = [
                f"Измеренные провалы на срезах ({slices_list}) подтверждают нехватку целевых примеров (DATA_WALL).",
                "Генерация Zero-CoT данных запускается строго без реальных ПДн (real_pii_allowed=False) "
                "и с 0 сохраненных токенов рассуждений (reasoning_tokens_persisted=0).",
            ]
            if FailureRootCause.QUANTIZATION_WALL in contributing_causes:
                lessons.append(
                    "Дополнительно подтверждена деградация при квантовании (QUANTIZATION_WALL): "
                    "после дообучения потребуется проверка графа SmoothQuant V7c+L05/L07."
                )
            if FailureRootCause.CALIBRATION_WALL in contributing_causes:
                lessons.append(
                    "Дополнительно выявлен дрейф калибровки на OOD (CALIBRATION_WALL): "
                    "пороги нужно перекалибровать без потери устойчивости на чистых текстах."
                )
            return_trigger_ru = (
                f"Повторить обучение и полную проверку после генерации Zero-CoT выборки "
                f"({zerocot_spec.total_target_accepted_triplets} триплетов) и закрытия срезов: {slices_list}."
            )
            next_action_detail_ru = (
                f"Сгенерировать целевой Zero-CoT датасет (GENERATE_ZEROCOT_DATASET) по спецификации "
                f"{zerocot_spec.spec_id}: {zerocot_spec.total_calls_b8} вызовов B=8, "
                f"оценка ${zerocot_spec.estimated_total_usd:.4f}."
            )
            return summary_ru, tuple(lessons), return_trigger_ru, next_action_detail_ru

        summary_ru = (
            f"Эксперимент {experiment_id} остановлен (HOLD): выявлены собственные пропуски ПДн "
            f"еще в FP32 (intrinsic FP32 safety leaks, DATA_WALL), но срезы ошибок (slice_deficits) "
            f"пока не размечены.{contrib_text}"
        )
        lessons_ru = (
            "Пропуски ПДн присутствуют уже на уровне FP32, поэтому одно только квантование "
            "проблему не решит (DATA_WALL).",
            "Без измеренных срезов ошибок (slice_deficits) генерация синтетики заблокирована, "
            "чтобы не тратить бюджет вслепую.",
        )
        return_trigger_ru = (
            "Снять разбор ошибок по срезам (slice_deficits) и только затем сформировать Zero-CoT спецификацию."
        )
        next_action_detail_ru = (
            "Сохранить текущего чемпиона (KEEP_CHAMPION) и провести диагностику срезов ошибок "
            "для последующей генерации Zero-CoT данных."
        )
        return summary_ru, lessons_ru, return_trigger_ru, next_action_detail_ru

    if primary_cause == FailureRootCause.QUANTIZATION_WALL:
        summary_ru = (
            f"Эксперимент {experiment_id} остановлен (HOLD) из-за деградации при квантовании "
            f"или нарушений в графе экспорта ONNX (QUANTIZATION_WALL).{contrib_text}"
        )
        lessons_ru = (
            "Причинно подтверждена потеря качества между FP32 и ONNX либо сбой аудита узлов "
            "SmoothQuant V7c (QUANTIZATION_WALL).",
            "Нужно проверить исключения голов (/risk/Gemm, /risk/Gemm_MatMul, /bio/MatMul), "
            "слои L05/L07 mlp/Wo, per_channel, reduce_range и паритет ORT 1.32.",
        )
        return_trigger_ru = (
            "Повторить проверку после исправления конфигурации экспорта SmoothQuant V7c+L05/L07 "
            "и подтверждения паритета FP32 и ONNX."
        )
        next_action_detail_ru = (
            "Обновить пайплайн экспорта и квантования (UPGRADE_EXPORT) и перепроверить граф ONNX."
        )
        return summary_ru, lessons_ru, return_trigger_ru, next_action_detail_ru

    if primary_cause == FailureRootCause.CALIBRATION_WALL:
        summary_ru = (
            f"Эксперимент {experiment_id} остановлен (HOLD) из-за дрейфа калибровки порогов "
            f"на наборе ood_cal (разрыв refit и frozen >= {CALIBRATION_DRIFT_FP_LIMIT} FP, "
            f"CALIBRATION_WALL).{contrib_text}"
        )
        lessons_ru = (
            "Оценка порогов на OOD нестабильна: расхождение между frozen и refit превышает "
            f"допустимый порог {CALIBRATION_DRIFT_FP_LIMIT} ложных срабатываний (FP).",
            "Перед продвижением требуется выровнять калибровку вероятностей (temperature / thresholds) "
            "без ухудшения на чистых наборах.",
        )
        return_trigger_ru = (
            "Повторить проверку после стабилизации калибровки так, чтобы разрыв refit и frozen "
            f"на ood_cal стал меньше {CALIBRATION_DRIFT_FP_LIMIT} FP."
        )
        next_action_detail_ru = (
            "Выполнить перекалибровку порогов и температуры (FIX_CALIBRATION) на чистой калибровочной выборке."
        )
        return summary_ru, lessons_ru, return_trigger_ru, next_action_detail_ru

    if primary_cause == FailureRootCause.HYPERPARAM_WALL:
        summary_ru = (
            f"Эксперимент {experiment_id} остановлен (HOLD) из-за неудачной настройки обучения "
            f"(HYPERPARAM_WALL): модель ухудшила качество или стабильность без новых дефицитов "
            f"срезов и без сбоя экспорта.{contrib_text}"
        )
        lessons_ru = (
            "Нарушение порогов выполнимости (R7 feasibility) или регрессия против базового "
            "чемпиона связаны с режимом обучения (learning rate, веса потерь, расписание шагов).",
            "Тратить бюджет на новый датасет преждевременно, пока не стабилизированы гиперпараметры.",
        )
        return_trigger_ru = (
            "Перезапустить обучение со скорректированными learning rate, весами потерь или "
            "регуляризацией и подтвердить прохождение R7 feasibility."
        )
        next_action_detail_ru = (
            "Скорректировать гиперпараметры обучения (RETUNE_TRAINING) и повторить контрольный прогон."
        )
        return summary_ru, lessons_ru, return_trigger_ru, next_action_detail_ru

    missing_preview = ", ".join(missing_metrics[:4]) if missing_metrics else "нет"
    failed_preview = ", ".join(failed_gates[:4]) if failed_gates else "нет"
    summary_ru = (
        f"Эксперимент {experiment_id} остановлен в безопасном режиме (HOLD, fail-closed): "
        f"недостаточно полных и сопоставимых данных для продвижения (UNKNOWN). "
        f"Отсутствующие метрики: {missing_preview}. Проваленные проверки: {failed_preview}."
    )
    lessons_ru = (
        "Политика fail-closed запрещает продвижение кандидата при пропущенных метриках, "
        "несовпадении baseline_id или расхождении знаменателей наборов (suite denominators).",
        "Для точного диагноза нужно переснять полный пакет метрик на тех же знаменателях, что у чемпиона.",
    )
    return_trigger_ru = (
        "Повторить верификацию после получения полного набора метрик с совпадающим baseline_id "
        "и корректными знаменателями всех контрольных наборов."
    )
    next_action_detail_ru = (
        "Оставить текущего чемпиона (KEEP_CHAMPION) и дозаполнить недостающие метрики проверки "
        f"(следующий шаг: {next_action.value})."
    )
    return summary_ru, lessons_ru, return_trigger_ru, next_action_detail_ru


def interpret_evaluation(
    experiment_id: str,
    candidate: EvalSnapshot,
    baseline: EvalSnapshot | None,
    *,
    now_utc: str = "2026-12-26T00:00:00Z",
    hard_zerocot_cap_usd: float = 0.50,
) -> VerificationReport:
    """Run deterministic 3-stage verification and multi-factor root-cause diagnosis."""
    clean_experiment_id = require_str(experiment_id, "experiment_id")
    clean_now_utc = require_str(now_utc, "now_utc")
    cap_usd = require_float(hard_zerocot_cap_usd, "hard_zerocot_cap_usd", minimum=0.0)
    if not isinstance(candidate, EvalSnapshot):
        raise ValidationError("candidate must be an EvalSnapshot instance")
    if baseline is not None and not isinstance(baseline, EvalSnapshot):
        raise ValidationError("baseline must be an EvalSnapshot instance or None")

    # Stage 0a: Hard Zero-Access barrier on blind exam contour.
    if candidate.blind_exam_touched or (baseline is not None and baseline.blind_exam_touched):
        raise PrivacyViolationError(
            "Evaluation snapshot touched forbidden blind exam contour (ood-exam-v3)"
        )

    report_baseline_id = candidate.baseline_id or (baseline.snapshot_id if baseline is not None else None)

    # Stage 0b: Hard infrastructure abort.
    if candidate.infra_error is not None:
        return VerificationReport(
            experiment_id=clean_experiment_id,
            baseline_id=report_baseline_id,
            verdict=Verdict.HOLD,
            checkpoint_feasible=None,
            promotion_ready=False,
            primary_cause=FailureRootCause.INFRA_ABORT,
            contributing_causes=(),
            failed_gates=(f"infra_error:{candidate.infra_error}",),
            passed_gates=("blind_exam_untouched",),
            missing_metrics=(),
            metric_deltas={"infra_error": candidate.infra_error},
            summary_ru=(
                f"Эксперимент {clean_experiment_id} прерван из-за инфраструктурного сбоя "
                f"(INFRA_ABORT): {candidate.infra_error}. Качество самой модели не оценивалось, "
                f"кандидат поставлен на паузу (HOLD)."
            ),
            lessons_ru=(
                f"Зафиксирован технический сбой исполнения: {candidate.infra_error}.",
                "Нельзя списывать инфраструктурный сбой на деградацию модели или данных (INFRA_ABORT).",
            ),
            return_trigger_ru=(
                "Повторить прогон после устранения инфраструктурной причины сбоя и подтверждения "
                "стабильной среды выполнения."
            ),
            next_action=NextActionKind.FIX_INFRA_AND_RETRY,
            next_action_detail_ru=(
                "Устранить технический сбой окружения или сессии (FIX_INFRA_AND_RETRY) и "
                "перезапустить эксперимент с прежней конфигурацией."
            ),
            zerocot_spec=None,
        )

    passed_gates: list[str] = ["blind_exam_untouched", "infra_clean"]
    failed_gates: list[str] = []
    missing_metrics: list[str] = []
    metric_deltas: dict[str, Any] = {}

    data_contamination = False
    arch_wall_hard_drop = False
    arch_wall_hold = False
    quant_wall_causal = False
    calibration_wall = False
    has_baseline_mismatch = False
    has_denominator_mismatch = False
    has_safety_regression = False
    has_clean_fp_regression = False
    ood_cal_fp_regressed = False

    # Data leak overlap hard invariant.
    if candidate.leak_overlaps > 0:
        data_contamination = True
        failed_gates.append(f"leak_overlaps:{candidate.leak_overlaps}")
        metric_deltas["leak_overlaps"] = candidate.leak_overlaps
    else:
        passed_gates.append("leak_overlaps==0")

    # Runtime RAM & model size envelope check.
    if candidate.vmhwm_mib > 0.0:
        metric_deltas["vmhwm_mib"] = candidate.vmhwm_mib
        if baseline is not None and baseline.vmhwm_mib > 0.0:
            metric_deltas["vmhwm_mib_delta"] = round(candidate.vmhwm_mib - baseline.vmhwm_mib, 2)
        if candidate.vmhwm_mib > VMHWM_MAX_MIB:
            failed_gates.append(f"vmhwm_mib_exceeded:{candidate.vmhwm_mib:.1f}>{VMHWM_MAX_MIB:.1f}")
            if candidate.vmhwm_mib > VMHWM_DROP_MIB or candidate.model_size_mib > MODEL_SIZE_DROP_MIB:
                arch_wall_hard_drop = True
            else:
                arch_wall_hold = True
        else:
            passed_gates.append(f"vmhwm_mib<={VMHWM_MAX_MIB:.1f}:{candidate.vmhwm_mib:.1f}")
    elif candidate.role in LOCAL_SERVING_ROLES:
        missing_metrics.append("vmhwm_mib")
        failed_gates.append("vmhwm_mib_missing")

    if candidate.model_size_mib > MODEL_SIZE_DROP_MIB and candidate.role in LOCAL_SERVING_ROLES:
        failed_gates.append(
            f"model_size_mib_exceeded:{candidate.model_size_mib:.1f}>{MODEL_SIZE_DROP_MIB:.1f}"
        )
        arch_wall_hard_drop = True

    # Stage 1: Role-specific R7 checkpoint feasibility.
    checkpoint_feasible, feas_passed, feas_failed = evaluate_checkpoint_feasibility(candidate)
    passed_gates.extend(feas_passed)
    failed_gates.extend(feas_failed)

    if candidate.role in (ModelRole.TEACHER, ModelRole.STUDENT):
        if candidate.canary_recall_leaks is None:
            missing_metrics.append("canary_recall_leaks")
        if candidate.canary_fullspan_misses is None:
            missing_metrics.append("canary_fullspan_misses")
        if candidate.canary_cascade_leaks is None:
            missing_metrics.append("canary_cascade_leaks")
        if candidate.role == ModelRole.STUDENT and candidate.canary_clean_fast_exit_rate is None:
            missing_metrics.append("canary_clean_fast_exit_rate")

    # Record canary deltas against baseline.
    if baseline is not None:
        if candidate.canary_recall_leaks is not None and baseline.canary_recall_leaks is not None:
            metric_deltas["canary_recall_leaks_delta"] = (
                candidate.canary_recall_leaks - baseline.canary_recall_leaks
            )
        if candidate.canary_fullspan_misses is not None and baseline.canary_fullspan_misses is not None:
            metric_deltas["canary_fullspan_misses_delta"] = (
                candidate.canary_fullspan_misses - baseline.canary_fullspan_misses
            )
        if candidate.canary_cascade_leaks is not None and baseline.canary_cascade_leaks is not None:
            metric_deltas["canary_cascade_leaks_delta"] = (
                candidate.canary_cascade_leaks - baseline.canary_cascade_leaks
            )
        if candidate.canary_clean_fp is not None and baseline.canary_clean_fp is not None:
            metric_deltas["canary_clean_fp_delta"] = (
                candidate.canary_clean_fp - baseline.canary_clean_fp
            )
        if (
            candidate.canary_clean_fast_exit_rate is not None
            and baseline.canary_clean_fast_exit_rate is not None
        ):
            metric_deltas["canary_clean_fast_exit_rate_delta"] = round(
                candidate.canary_clean_fast_exit_rate - baseline.canary_clean_fast_exit_rate, 6
            )

    # Causal FP32 vs ONNX quantization evidence (NEVER trigger from missing ONNX metrics alone!).
    onnx_canary_complete = (
        candidate.canary_recall_leaks is not None
        and candidate.canary_fullspan_misses is not None
        and candidate.canary_cascade_leaks is not None
        and (
            candidate.role != ModelRole.STUDENT
            or candidate.canary_clean_fast_exit_rate is not None
        )
    )
    fp32_feasible = _evaluate_fp32_feasibility(candidate)
    if fp32_feasible is not None:
        metric_deltas["fp32_checkpoint_feasible"] = fp32_feasible
    if onnx_canary_complete and fp32_feasible is True and checkpoint_feasible is False:
        quant_wall_causal = True
        failed_gates.append("quant_fp32_feasible_but_onnx_infeasible")

    if (
        candidate.fp32_canary_clean_fast_exit_rate is not None
        and candidate.canary_clean_fast_exit_rate is not None
    ):
        fast_exit_drop = round(
            candidate.fp32_canary_clean_fast_exit_rate - candidate.canary_clean_fast_exit_rate, 6
        )
        metric_deltas["fp32_to_onnx_fast_exit_drop"] = fast_exit_drop
        if fast_exit_drop >= QUANT_FAST_EXIT_DROP_LIMIT:
            quant_wall_causal = True
            failed_gates.append(
                f"quant_fast_exit_drop:{fast_exit_drop:.4f}>={QUANT_FAST_EXIT_DROP_LIMIT:.2f}"
            )
        else:
            passed_gates.append(f"quant_fast_exit_drop<{QUANT_FAST_EXIT_DROP_LIMIT:.2f}")

    if candidate.fp32_canary_recall_leaks is not None and candidate.canary_recall_leaks is not None:
        metric_deltas["fp32_to_onnx_recall_leaks_delta"] = (
            candidate.canary_recall_leaks - candidate.fp32_canary_recall_leaks
        )

    # Stage 2a: Export graph proof audit (never triggers on val_risk_rmse alone).
    if candidate.export_proof is not None:
        metric_deltas["export_method"] = candidate.export_proof.method
        if candidate.export_proof.val_risk_rmse is not None:
            metric_deltas["export_val_risk_rmse"] = candidate.export_proof.val_risk_rmse
        exp_passed, exp_failed = verify_export_proof(candidate.export_proof, candidate.role)
        passed_gates.extend(exp_passed)
        failed_gates.extend(exp_failed)
        if exp_failed:
            quant_wall_causal = True
    elif candidate.role == ModelRole.STUDENT:
        missing_metrics.append("export_proof")
        failed_gates.append("export_proof_missing")

    # Stage 2b: Baseline matching (mandatory for Gate 2 promotion roles).
    if candidate.baseline_id is not None:
        if baseline is None:
            has_baseline_mismatch = True
            missing_metrics.append(f"baseline:{candidate.baseline_id}")
            failed_gates.append(f"baseline_missing:{candidate.baseline_id}")
        elif baseline.snapshot_id != candidate.baseline_id:
            has_baseline_mismatch = True
            missing_metrics.append(
                f"baseline_mismatch:expected_{candidate.baseline_id}_got_{baseline.snapshot_id}"
            )
            failed_gates.append(
                f"baseline_id_mismatch:{baseline.snapshot_id}!={candidate.baseline_id}"
            )
        else:
            passed_gates.append(f"baseline_matched:{baseline.snapshot_id}")
    elif candidate.role in GATE2_PROMOTION_ROLES:
        has_baseline_mismatch = True
        missing_metrics.append("baseline_id")
        failed_gates.append(f"baseline_id_missing_for_{candidate.role.value}")

    # Stage 2c: Canonicalized suite denominator checks, completeness & baseline comparisons.
    cand_suites, cand_dups = _canonicalize_suite_map(candidate.suites)
    if cand_dups:
        failed_gates.append("duplicate_suite_ids_in_candidate")
        has_denominator_mismatch = True

    if candidate.role in GATE2_PROMOTION_ROLES:
        for req_suite in REQUIRED_GATE2_PROMOTION_SUITES:
            if req_suite not in cand_suites:
                missing_metrics.append(f"suite:{req_suite}")
                failed_gates.append(f"required_suite_missing:{req_suite}")
            else:
                cs = cand_suites[req_suite]
                if req_suite in SAFETY_SUITES and (cs.leaks is None or cs.leaks_total is None):
                    missing_metrics.append(f"suite:{req_suite}:leaks")
                    failed_gates.append(f"required_suite_leaks_missing:{req_suite}")
                if req_suite in CLEAN_FP_SUITES and (cs.clean_fp is None or cs.clean_total is None):
                    missing_metrics.append(f"suite:{req_suite}:clean_fp")
                    failed_gates.append(f"required_suite_clean_fp_missing:{req_suite}")
    elif not cand_suites and not candidate.custom_metrics:
        missing_metrics.append("suites_or_custom_metrics")
        failed_gates.append("evaluation_metrics_missing")

    for suite_id in sorted(cand_suites):
        if _validate_suite_expected_denominators(
            cand_suites[suite_id],
            passed=passed_gates,
            failed=failed_gates,
            missing=missing_metrics,
        ):
            has_denominator_mismatch = True

    if baseline is not None and not has_baseline_mismatch:
        base_suites, base_dups = _canonicalize_suite_map(baseline.suites)
        if base_dups:
            failed_gates.append("duplicate_suite_ids_in_baseline")
            has_denominator_mismatch = True
        if candidate.role in GATE2_PROMOTION_ROLES:
            for req_suite in REQUIRED_GATE2_PROMOTION_SUITES:
                if req_suite not in base_suites:
                    missing_metrics.append(f"baseline_suite:{req_suite}")
                    failed_gates.append(f"required_baseline_suite_missing:{req_suite}")
                else:
                    bs = base_suites[req_suite]
                    if req_suite in SAFETY_SUITES and (bs.leaks is None or bs.leaks_total is None):
                        missing_metrics.append(f"baseline_suite:{req_suite}:leaks")
                        failed_gates.append(f"required_baseline_leaks_missing:{req_suite}")
                    if req_suite in CLEAN_FP_SUITES and (bs.clean_fp is None or bs.clean_total is None):
                        missing_metrics.append(f"baseline_suite:{req_suite}:clean_fp")
                        failed_gates.append(f"required_baseline_clean_fp_missing:{req_suite}")
        (
            base_denom_mismatch,
            has_safety_regression,
            has_clean_fp_regression,
            ood_cal_fp_regressed,
        ) = _compare_suites_with_baseline(
            cand_suites,
            base_suites,
            passed=passed_gates,
            failed=failed_gates,
            missing=missing_metrics,
            deltas=metric_deltas,
        )
        if base_denom_mismatch:
            has_denominator_mismatch = True

    # Stage 2d: Frozen vs refit calibration drift on ood_cal (required for Gate 2 frozen calibration).
    ood_cal_suite = cand_suites.get("ood_cal")
    if (
        candidate.role in GATE2_PROMOTION_ROLES
        and candidate.calibration_mode == "frozen"
        and ood_cal_suite is not None
        and candidate.refit_ood_cal_fp is None
    ):
        missing_metrics.append("refit_ood_cal_fp")
        failed_gates.append("refit_ood_cal_fp_missing")
    elif (
        ood_cal_suite is not None
        and ood_cal_suite.clean_fp is not None
        and candidate.refit_ood_cal_fp is not None
    ):
        frozen_ood_cal_fp = ood_cal_suite.clean_fp
        refit_drift = candidate.refit_ood_cal_fp - frozen_ood_cal_fp
        metric_deltas["ood_cal_refit_vs_frozen_fp_delta"] = refit_drift
        if refit_drift >= CALIBRATION_DRIFT_FP_LIMIT:
            calibration_wall = True
            failed_gates.append(
                f"calibration_drift_ood_cal_refit_vs_frozen:+{refit_drift}"
                f"({frozen_ood_cal_fp}->{candidate.refit_ood_cal_fp})"
            )
        else:
            passed_gates.append(f"calibration_drift_within_bounds:{refit_drift:+d}")
            if ood_cal_fp_regressed and baseline is not None:
                base_suites_ref, _ = _canonicalize_suite_map(baseline.suites)
                base_ood = base_suites_ref.get("ood_cal")
                if (
                    base_ood is not None
                    and base_ood.clean_fp is not None
                    and candidate.refit_ood_cal_fp <= base_ood.clean_fp
                    and (frozen_ood_cal_fp - candidate.refit_ood_cal_fp) >= CALIBRATION_DRIFT_FP_LIMIT
                ):
                    calibration_wall = True

    # Stage 3: Multi-factor root-cause diagnosis.
    active_deficits = tuple(item for item in candidate.slice_deficits if item.missed_count > 0)
    has_any_failure = bool(failed_gates or missing_metrics)

    if not has_any_failure:
        verdict = Verdict.PROMOTE_CANDIDATE
        promotion_ready = True
        primary_cause = FailureRootCause.NONE
        contributing_causes: tuple[FailureRootCause, ...] = ()
        zerocot_spec: ZeroCotDatasetSpec | None = None
    else:
        promotion_ready = False
        causes: list[FailureRootCause] = []

        if arch_wall_hard_drop:
            causes.append(FailureRootCause.ARCHITECTURE_WALL)

        has_hyperparam_flags = _has_explicit_hyperparam_flags(candidate.custom_metrics)
        has_cascade_collapse = (
            (candidate.canary_cascade_leaks is not None and candidate.canary_cascade_leaks > 0)
            or (
                candidate.fp32_canary_cascade_leaks is not None
                and candidate.fp32_canary_cascade_leaks > 0
            )
        )
        has_non_quant_fast_exit_fail = (
            candidate.role == ModelRole.STUDENT
            and candidate.canary_clean_fast_exit_rate is not None
            and candidate.canary_clean_fast_exit_rate < STUDENT_MIN_CLEAN_FAST_EXIT
            and not quant_wall_causal
        )
        has_non_quant_fullspan_fail = (
            not quant_wall_causal
            and (
                (
                    candidate.role == ModelRole.STUDENT
                    and candidate.canary_fullspan_misses is not None
                    and candidate.canary_fullspan_misses > STUDENT_MAX_FULLSPAN_MISSES
                )
                or (
                    candidate.role == ModelRole.TEACHER
                    and candidate.canary_fullspan_misses is not None
                    and candidate.canary_fullspan_misses > TEACHER_MAX_FULLSPAN_MISSES
                )
            )
        )
        has_broad_training_regression = (
            not active_deficits
            and not data_contamination
            and not quant_wall_causal
            and not calibration_wall
            and not has_baseline_mismatch
            and not has_denominator_mismatch
            and not missing_metrics
            and (
                has_hyperparam_flags
                or has_cascade_collapse
                or has_non_quant_fast_exit_fail
                or has_non_quant_fullspan_fail
                or (has_safety_regression and has_clean_fp_regression)
                or (has_clean_fp_regression and not calibration_wall)
            )
        )

        intrinsic_fp32_leaks = (
            _has_intrinsic_fp32_safety_leaks(candidate) and not has_broad_training_regression
        )

        data_wall = bool(data_contamination or active_deficits or intrinsic_fp32_leaks)
        if data_wall:
            causes.append(FailureRootCause.DATA_WALL)

        if arch_wall_hold and FailureRootCause.ARCHITECTURE_WALL not in causes:
            causes.append(FailureRootCause.ARCHITECTURE_WALL)

        if quant_wall_causal:
            causes.append(FailureRootCause.QUANTIZATION_WALL)

        if calibration_wall:
            causes.append(FailureRootCause.CALIBRATION_WALL)

        if (
            has_broad_training_regression
            or (has_hyperparam_flags and FailureRootCause.HYPERPARAM_WALL not in causes)
        ):
            causes.append(FailureRootCause.HYPERPARAM_WALL)

        if not causes:
            causes.append(FailureRootCause.UNKNOWN)

        primary_cause = causes[0]
        contributing_causes = tuple(causes[1:])
        verdict = Verdict.DROP if arch_wall_hard_drop else Verdict.HOLD

        all_causes = (primary_cause,) + contributing_causes
        if (
            verdict != Verdict.DROP
            and not data_contamination
            and FailureRootCause.DATA_WALL in all_causes
            and active_deficits
        ):
            zerocot_spec = build_zerocot_spec_from_deficits(
                clean_experiment_id,
                active_deficits,
                created_at_utc=clean_now_utc,
                hard_usd_cap=cap_usd,
            )
        else:
            zerocot_spec = None

    next_action = _choose_next_action(
        verdict,
        primary_cause,
        zerocot_spec=zerocot_spec,
        data_contamination=data_contamination,
    )
    summary_ru, lessons_ru, return_trigger_ru, next_action_detail_ru = _build_plain_russian_narrative(
        clean_experiment_id,
        verdict,
        primary_cause,
        contributing_causes,
        failed_gates=tuple(failed_gates),
        missing_metrics=tuple(missing_metrics),
        next_action=next_action,
        zerocot_spec=zerocot_spec,
        candidate=candidate,
        data_contamination=data_contamination,
    )

    return VerificationReport(
        experiment_id=clean_experiment_id,
        baseline_id=report_baseline_id,
        verdict=verdict,
        checkpoint_feasible=checkpoint_feasible,
        promotion_ready=promotion_ready,
        primary_cause=primary_cause,
        contributing_causes=contributing_causes,
        failed_gates=tuple(failed_gates),
        passed_gates=tuple(passed_gates),
        missing_metrics=tuple(missing_metrics),
        metric_deltas=metric_deltas,
        summary_ru=summary_ru,
        lessons_ru=lessons_ru,
        return_trigger_ru=return_trigger_ru,
        next_action=next_action,
        next_action_detail_ru=next_action_detail_ru,
        zerocot_spec=zerocot_spec,
    )

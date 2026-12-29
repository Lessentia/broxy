"""Comprehensive unit tests for cycle_spec, interpreter, and shell.verifier.

Pure stdlib unittest suite with zero Python ``assert`` statements.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
import tempfile
import unittest

from model_factory.domain.cycle_spec import (
    DEFAULT_BATCH_SIZE,
    DEFAULT_EXPECTED_YIELD,
    DEFAULT_GREEN_LICENSES,
    DEFAULT_USD_PER_1K_ACCEPTED,
    DEFAULT_ZEROCOT_MODEL,
    KNOWN_SLICE_PROMPT_FOCUS_RU,
    build_default_nightly_policy,
    build_zerocot_spec_from_deficits,
    estimate_nightly_cycle_budget,
)
from model_factory.domain.interpreter import (
    EXPECTED_SUITE_DENOMINATORS,
    evaluate_checkpoint_feasibility,
    interpret_evaluation,
    verify_export_proof,
)
from model_factory.domain.privacy_guard import assert_clean_payload
from model_factory.domain.types import (
    EvalSnapshot,
    ExportProof,
    FailureRootCause,
    ModelRole,
    NextActionKind,
    PrivacyViolationError,
    SliceDeficit,
    SuiteMetric,
    ValidationError,
    Verdict,
    VerificationReport,
    ZeroCotDatasetSpec,
)
from model_factory.shell.verifier import load_eval_bundle, verify_and_write_report


_FULL_V7C_L05_L07_EXCLUDED: tuple[str, ...] = (
    "/risk/Gemm",
    "/risk/Gemm_MatMul",
    "/bio/MatMul",
    "/encoder/layers.5/mlp/Wo/MatMul",
    "/encoder/layers.7/mlp/Wo/MatMul",
)

_FULL_V7C_PLAIN_EXCLUDED: tuple[str, ...] = (
    "/risk/Gemm",
    "/risk/Gemm_MatMul",
    "/bio/MatMul",
)


def _valid_v7c_l05_l07_proof(*, val_risk_rmse: float = 0.0412) -> ExportProof:
    return ExportProof(
        method="smoothquant_v7c_l05_l07",
        model_size_mib=184.5,
        matmul_int_count=46,
        excluded_nodes=_FULL_V7C_L05_L07_EXCLUDED,
        excluded_nodes_quantized=0,
        per_channel=True,
        reduce_range=True,
        fp32_fold_max_diff=3.2e-5,
        val_token_flips=14,
        val_tokens_total=48000,
        val_risk_rmse=val_risk_rmse,
        ort_1_32_parity_ok=True,
    )


def _official_baseline_suites() -> tuple[SuiteMetric, ...]:
    return (
        SuiteMetric(suite_id="e2", leaks=0, leaks_total=91),
        SuiteMetric(suite_id="bsl_sql", clean_fp=0, clean_total=37),
        SuiteMetric(suite_id="e3", leaks=4, leaks_total=340),
        SuiteMetric(suite_id="e4_152", leaks=2, leaks_total=160),
        SuiteMetric(suite_id="e5", leaks=1, leaks_total=60, clean_fp=1, clean_total=59),
        SuiteMetric(suite_id="e6", leaks=1, leaks_total=60, clean_fp=1, clean_total=58),
        SuiteMetric(suite_id="e7", leaks=0, leaks_total=78, clean_fp=2, clean_total=78),
        SuiteMetric(suite_id="public4", clean_fp=3, clean_total=519, fast_exit_rate=0.90),
        SuiteMetric(suite_id="public88", clean_fp=2, clean_total=88),
        SuiteMetric(suite_id="diagonal", leaks=3, leaks_total=400, clean_fp=4, clean_total=400),
        SuiteMetric(suite_id="ood_cal", clean_fp=5, clean_total=580),
        SuiteMetric(suite_id="ood_cal_pairs", leaks=1, leaks_total=108),
    )


def _baseline_student_snapshot(snapshot_id: str = "champ_ft7_v2_v7c") -> EvalSnapshot:
    return EvalSnapshot(
        snapshot_id=snapshot_id,
        role=ModelRole.STUDENT,
        baseline_id=None,
        calibration_mode="frozen",
        vmhwm_mib=418.0,
        model_size_mib=184.5,
        latency_p50_ms=11.4,
        latency_p95_ms=26.8,
        leak_overlaps=0,
        blind_exam_touched=False,
        canary_recall_leaks=20,
        canary_fullspan_misses=9,
        canary_cascade_leaks=0,
        canary_clean_fp=4,
        canary_clean_fast_exit_rate=0.89,
        fp32_canary_recall_leaks=19,
        fp32_canary_fullspan_misses=8,
        fp32_canary_cascade_leaks=0,
        fp32_canary_clean_fast_exit_rate=0.90,
        suites=_official_baseline_suites(),
        refit_ood_cal_fp=6,
        export_proof=_valid_v7c_l05_l07_proof(),
    )


def _assert_no_em_dash_in_report(case: unittest.TestCase, report: VerificationReport) -> None:
    case.assertNotIn("\u2014", report.summary_ru)
    case.assertNotIn("\u2014", report.return_trigger_ru)
    case.assertNotIn("\u2014", report.next_action_detail_ru)
    for lesson in report.lessons_ru:
        case.assertNotIn("\u2014", lesson)
    if report.zerocot_spec is not None:
        for target in report.zerocot_spec.targets:
            case.assertNotIn("\u2014", target.prompt_focus_ru)


class TestCycleSpec(unittest.TestCase):
    def test_wave5_test3b_constants_and_exact_2000_triplet_budget(self) -> None:
        self.assertEqual(DEFAULT_ZEROCOT_MODEL, "deepseek-flash")
        self.assertEqual(DEFAULT_BATCH_SIZE, 8)
        self.assertAlmostEqual(DEFAULT_EXPECTED_YIELD, 0.875, places=6)
        self.assertAlmostEqual(DEFAULT_USD_PER_1K_ACCEPTED, 0.1037, places=6)

        single_deficit = [
            SliceDeficit(
                slice_id="regional_clean",
                suite_id="public88",
                description_ru="Региональные чистые тексты без ПДн",
                missed_count=20,
                total_count=88,
                kind="clean_fp",
            )
        ]
        spec = build_zerocot_spec_from_deficits(
            "wave5_budget_check",
            single_deficit,
            created_at_utc="2026-12-26T09:00:00Z",
            hard_usd_cap=0.50,
            min_triplets_per_slice=2000,
            max_triplets_per_slice=2000,
        )
        self.assertEqual(spec.total_target_accepted_triplets, 2000)
        self.assertEqual(spec.total_raw_triplets, 2286)
        self.assertEqual(spec.total_calls_b8, 286)
        self.assertAlmostEqual(spec.estimated_total_usd, 0.2074, places=6)
        self.assertEqual(spec.thinking_mode, "disabled")
        self.assertEqual(spec.reasoning_tokens_persisted, 0)
        self.assertFalse(spec.real_pii_allowed)
        self.assertEqual(spec.green_licenses, DEFAULT_GREEN_LICENSES)
        self.assertGreater(spec.per_call_reserve_usd, 0.0)
        self.assertLessEqual(spec.estimated_total_usd, spec.hard_usd_cap)

        roundtrip = ZeroCotDatasetSpec.from_dict(spec.to_dict())
        self.assertEqual(roundtrip, spec)

    def test_proportional_scaling_and_hard_cap_enforcement(self) -> None:
        deficits = [
            SliceDeficit("regional_clean", "public88", "Региональные чистые тексты", 16, 88, "clean_fp"),
            SliceDeficit("icd10_plus_ref", "e3", "Коды МКБ-10 и ссылки", 8, 60, "recall_leak"),
            SliceDeficit("e4_152_non_ul_address", "e4_152", "Адреса без ул.", 5, 160, "recall_leak"),
            SliceDeficit("business_numeric_clean", "public4", "Деловые числа без ПДн", 12, 519, "clean_fp"),
        ]
        uncapped = build_zerocot_spec_from_deficits(
            "prop_test",
            deficits,
            created_at_utc="2026-12-26T09:00:00Z",
            hard_usd_cap=1.00,
        )
        targets_by_id = {item.source_slice_id: item.target_accepted_triplets for item in uncapped.targets}
        self.assertGreater(targets_by_id["regional_clean"], targets_by_id["icd10_plus_ref"])
        self.assertGreater(targets_by_id["icd10_plus_ref"], targets_by_id["e4_152_non_ul_address"])

        tight_cap = 0.08
        capped = build_zerocot_spec_from_deficits(
            "cap_test",
            deficits,
            created_at_utc="2026-12-26T09:00:00Z",
            hard_usd_cap=tight_cap,
        )
        self.assertLessEqual(capped.estimated_total_usd, tight_cap)
        self.assertEqual(len(capped.targets), 4)
        capped_by_id = {item.source_slice_id: item.target_accepted_triplets for item in capped.targets}
        self.assertGreater(capped_by_id["regional_clean"], capped_by_id["e4_152_non_ul_address"])

        with self.assertRaises(ValidationError):
            build_zerocot_spec_from_deficits(
                "impossible_cap",
                deficits,
                created_at_utc="2026-12-26T09:00:00Z",
                hard_usd_cap=0.0001,
            )

    def test_refuses_empty_or_zero_deficits(self) -> None:
        with self.assertRaises(ValidationError):
            build_zerocot_spec_from_deficits(
                "empty_def",
                [],
                created_at_utc="2026-12-26T09:00:00Z",
            )
        zero_def = [
            SliceDeficit("regional_clean", "public88", "Нет пропусков", 0, 88, "clean_fp")
        ]
        with self.assertRaises(ValidationError):
            build_zerocot_spec_from_deficits(
                "zero_def",
                zero_def,
                created_at_utc="2026-12-26T09:00:00Z",
            )

    def test_known_broxy_slices_and_generic_fallback(self) -> None:
        expected_known = {
            "regional_clean",
            "icd10_plus_ref",
            "lowercase_non_slavic",
            "native_republic_clean",
            "e3_36_possessive",
            "e4_152_non_ul_address",
            "business_numeric_clean",
        }
        self.assertEqual(set(KNOWN_SLICE_PROMPT_FOCUS_RU.keys()), expected_known)
        for text in KNOWN_SLICE_PROMPT_FOCUS_RU.values():
            self.assertNotIn("\u2014", text)

        deficits = [
            SliceDeficit(slice_id, "e3", f"Описание {slice_id}", 5, 100, "recall_leak")
            for slice_id in sorted(expected_known)
        ] + [
            SliceDeficit("custom_rare_slice", "e7", "Редкие банковские шаблоны", 4, 78, "clean_fp")
        ]
        spec = build_zerocot_spec_from_deficits(
            "all_slices",
            deficits,
            created_at_utc="2026-12-26T09:00:00Z",
            hard_usd_cap=2.00,
        )
        by_slice = {t.source_slice_id: t.prompt_focus_ru for t in spec.targets}
        for slice_id in expected_known:
            self.assertEqual(by_slice[slice_id], KNOWN_SLICE_PROMPT_FOCUS_RU[slice_id])
        self.assertIn("custom_rare_slice", by_slice["custom_rare_slice"])
        self.assertNotIn("\u2014", by_slice["custom_rare_slice"])

    def test_default_nightly_policy_and_budget_estimator(self) -> None:
        policy = build_default_nightly_policy()
        self.assertFalse(policy.enabled)
        self.assertTrue(policy.requires_owner_approval)
        self.assertTrue(policy.step1_ready)
        self.assertFalse(policy.step3_enabled)
        self.assertAlmostEqual(policy.typical_cycle_usd, 0.2074, places=4)

        est = estimate_nightly_cycle_budget(100.0, policy)
        self.assertAlmostEqual(est["usable_cu"], 75.0, places=4)
        self.assertEqual(est["max_t4_cycles"], 51)
        self.assertEqual(est["max_l4_cycles"], 20)
        self.assertEqual(est["typical_cycle_raw_triplets"], 2286)
        self.assertEqual(est["typical_cycle_calls_b8"], 286)
        self.assertAlmostEqual(est["typical_cycle_usd"], 0.2074, places=4)

        low = estimate_nightly_cycle_budget(20.0, policy)
        self.assertAlmostEqual(low["usable_cu"], 0.0, places=4)
        self.assertEqual(low["max_t4_cycles"], 0)
        self.assertEqual(low["max_l4_cycles"], 0)


class TestRoleFeasibilityAndExportProof(unittest.TestCase):
    def test_teacher_vs_student_r7_feasibility_rules(self) -> None:
        teacher_ok = EvalSnapshot(
            snapshot_id="teacher_ok",
            role=ModelRole.TEACHER,
            canary_recall_leaks=14,
            canary_fullspan_misses=1,
            canary_cascade_leaks=0,
            canary_clean_fast_exit_rate=None,
        )
        feasible, passed, failed = evaluate_checkpoint_feasibility(teacher_ok)
        self.assertTrue(feasible)
        self.assertEqual(failed, [])
        self.assertEqual(len(passed), 3)

        teacher_low_fast_exit_still_passes = EvalSnapshot(
            snapshot_id="teacher_no_fast_exit_bar",
            role=ModelRole.TEACHER,
            canary_recall_leaks=10,
            canary_fullspan_misses=0,
            canary_cascade_leaks=0,
            canary_clean_fast_exit_rate=0.40,
        )
        feasible_t2, _, failed_t2 = evaluate_checkpoint_feasibility(teacher_low_fast_exit_still_passes)
        self.assertTrue(feasible_t2)
        self.assertEqual(failed_t2, [])

        teacher_bad = EvalSnapshot(
            snapshot_id="teacher_bad",
            role=ModelRole.TEACHER,
            canary_recall_leaks=15,
            canary_fullspan_misses=2,
            canary_cascade_leaks=1,
        )
        feasible_tb, _, failed_tb = evaluate_checkpoint_feasibility(teacher_bad)
        self.assertFalse(feasible_tb)
        self.assertEqual(len(failed_tb), 3)

        student_ok = EvalSnapshot(
            snapshot_id="student_ok",
            role=ModelRole.STUDENT,
            canary_recall_leaks=24,
            canary_fullspan_misses=12,
            canary_cascade_leaks=0,
            canary_clean_fast_exit_rate=0.85,
        )
        feasible_s, passed_s, failed_s = evaluate_checkpoint_feasibility(student_ok)
        self.assertTrue(feasible_s)
        self.assertEqual(failed_s, [])
        self.assertEqual(len(passed_s), 4)

        student_bad_fast_exit = EvalSnapshot(
            snapshot_id="student_bad_fe",
            role=ModelRole.STUDENT,
            canary_recall_leaks=20,
            canary_fullspan_misses=8,
            canary_cascade_leaks=0,
            canary_clean_fast_exit_rate=0.849,
        )
        feasible_sb, _, failed_sb = evaluate_checkpoint_feasibility(student_bad_fast_exit)
        self.assertFalse(feasible_sb)
        self.assertEqual(len(failed_sb), 1)

        for non_r7_role in (
            ModelRole.OCR_VISUAL,
            ModelRole.CLASSIFIER,
            ModelRole.SYNTH_PIPELINE,
            ModelRole.DUAL_CASCADE,
        ):
            snap = EvalSnapshot(snapshot_id=f"role_{non_r7_role.value}", role=non_r7_role)
            self.assertEqual(evaluate_checkpoint_feasibility(snap), (None, [], []))

    def test_export_proof_validation(self) -> None:
        good_v7c_l05_l07 = _valid_v7c_l05_l07_proof(val_risk_rmse=0.2233)
        passed, failed = verify_export_proof(good_v7c_l05_l07, ModelRole.STUDENT)
        self.assertEqual(failed, [])
        self.assertIn("export_matmul_int_count==46", passed)

        good_v7c_plain = ExportProof(
            method="smoothquant_v7c",
            model_size_mib=180.0,
            matmul_int_count=48,
            excluded_nodes=_FULL_V7C_PLAIN_EXCLUDED,
            excluded_nodes_quantized=0,
            per_channel=True,
            reduce_range=True,
            fp32_fold_max_diff=4.0e-5,
            ort_1_32_parity_ok=True,
        )
        _, failed_plain = verify_export_proof(good_v7c_plain, ModelRole.STUDENT)
        self.assertEqual(failed_plain, [])

        missing_gemm_matmul = ExportProof(
            method="smoothquant_v7c_l05_l07",
            model_size_mib=184.5,
            matmul_int_count=46,
            excluded_nodes=(
                "/risk/Gemm",
                "/bio/MatMul",
                "/encoder/layers.5/mlp/Wo/MatMul",
                "/encoder/layers.7/mlp/Wo/MatMul",
            ),
            excluded_nodes_quantized=0,
            per_channel=True,
            reduce_range=True,
            fp32_fold_max_diff=3.0e-5,
            ort_1_32_parity_ok=True,
        )
        _, failed_missing = verify_export_proof(missing_gemm_matmul, ModelRole.STUDENT)
        self.assertIn("export_missing_exclusion:/risk/Gemm_MatMul", failed_missing)

        quantized_excluded = ExportProof(
            method="smoothquant_v7c_l05_l07",
            model_size_mib=184.5,
            matmul_int_count=46,
            excluded_nodes=_FULL_V7C_L05_L07_EXCLUDED,
            excluded_nodes_quantized=1,
            per_channel=True,
            reduce_range=True,
            fp32_fold_max_diff=3.0e-5,
            ort_1_32_parity_ok=False,
        )
        _, failed_qe = verify_export_proof(quantized_excluded, ModelRole.STUDENT)
        self.assertIn("export_excluded_nodes_quantized:1", failed_qe)
        self.assertIn("export_ort_1_32_parity_failed", failed_qe)


class TestInterpreterRealBroxyCases(unittest.TestCase):
    def test_official_suite_denominators_constant(self) -> None:
        self.assertEqual(EXPECTED_SUITE_DENOMINATORS["e2"], 91)
        self.assertEqual(EXPECTED_SUITE_DENOMINATORS["bsl_sql"], 37)
        self.assertEqual(EXPECTED_SUITE_DENOMINATORS["e3"], 340)
        self.assertEqual(EXPECTED_SUITE_DENOMINATORS["e4_152"], 160)
        self.assertEqual(EXPECTED_SUITE_DENOMINATORS["e5"], (60, 59))
        self.assertEqual(EXPECTED_SUITE_DENOMINATORS["e6"], (60, 58))
        self.assertEqual(EXPECTED_SUITE_DENOMINATORS["e7"], (78, 78))
        self.assertEqual(EXPECTED_SUITE_DENOMINATORS["public4"], 519)
        self.assertEqual(EXPECTED_SUITE_DENOMINATORS["public88"], 88)
        self.assertEqual(EXPECTED_SUITE_DENOMINATORS["diagonal"], (400, 400))
        self.assertEqual(EXPECTED_SUITE_DENOMINATORS["ood_cal"], 580)
        self.assertEqual(EXPECTED_SUITE_DENOMINATORS["ood_cal_pairs"], 108)

    def test_wave5_test1_data_wall_plus_quantization_wall_emits_zerocot(self) -> None:
        baseline = _baseline_student_snapshot()
        suites = list(_official_baseline_suites())
        suites[8] = SuiteMetric(suite_id="public88", clean_fp=9, clean_total=88)
        suites[2] = SuiteMetric(suite_id="e3", leaks=9, leaks_total=340)

        candidate = EvalSnapshot(
            snapshot_id="wave5_test1_cand",
            role=ModelRole.STUDENT,
            baseline_id=baseline.snapshot_id,
            calibration_mode="frozen",
            vmhwm_mib=422.0,
            model_size_mib=184.5,
            leak_overlaps=0,
            blind_exam_touched=False,
            canary_recall_leaks=25,
            canary_fullspan_misses=11,
            canary_cascade_leaks=0,
            canary_clean_fp=8,
            canary_clean_fast_exit_rate=0.84,
            fp32_canary_recall_leaks=22,
            fp32_canary_fullspan_misses=9,
            fp32_canary_cascade_leaks=0,
            fp32_canary_clean_fast_exit_rate=0.89,
            suites=tuple(suites),
            refit_ood_cal_fp=7,
            export_proof=_valid_v7c_l05_l07_proof(),
            slice_deficits=(
                SliceDeficit(
                    slice_id="regional_clean",
                    suite_id="public88",
                    description_ru="Ложные срабатывания на региональных чистых текстах",
                    missed_count=7,
                    total_count=88,
                    kind="clean_fp",
                ),
                SliceDeficit(
                    slice_id="icd10_plus_ref",
                    suite_id="e3",
                    description_ru="Пропуски и путаница на текстах с кодами МКБ-10 и ссылками",
                    missed_count=5,
                    total_count=340,
                    kind="recall_leak",
                ),
            ),
        )
        report = interpret_evaluation("wave5_test1", candidate, baseline, now_utc="2026-12-26T09:10:00Z")
        self.assertEqual(report.verdict, Verdict.HOLD)
        self.assertFalse(report.promotion_ready)
        self.assertFalse(report.checkpoint_feasible)
        self.assertEqual(report.primary_cause, FailureRootCause.DATA_WALL)
        self.assertIn(FailureRootCause.QUANTIZATION_WALL, report.contributing_causes)
        self.assertEqual(report.next_action, NextActionKind.GENERATE_ZEROCOT_DATASET)
        self.assertIsNotNone(report.zerocot_spec)
        if report.zerocot_spec is not None:
            slices = {t.source_slice_id for t in report.zerocot_spec.targets}
            self.assertEqual(slices, {"regional_clean", "icd10_plus_ref"})
            self.assertEqual(report.zerocot_spec.reasoning_tokens_persisted, 0)
            self.assertFalse(report.zerocot_spec.real_pii_allowed)
        _assert_no_em_dash_in_report(self, report)
        assert_clean_payload(report.to_dict(), location="wave5_test1")

    def test_selective_int8_v3_data_plus_calibration_not_false_rmse_quant_wall(self) -> None:
        baseline = _baseline_student_snapshot()
        suites = list(_official_baseline_suites())
        suites[10] = SuiteMetric(suite_id="ood_cal", clean_fp=5, clean_total=580)
        suites[2] = SuiteMetric(suite_id="e3", leaks=6, leaks_total=340)

        candidate = EvalSnapshot(
            snapshot_id="selective_int8_v3",
            role=ModelRole.STUDENT,
            baseline_id=baseline.snapshot_id,
            calibration_mode="frozen",
            vmhwm_mib=420.0,
            model_size_mib=184.5,
            leak_overlaps=0,
            blind_exam_touched=False,
            canary_recall_leaks=22,
            canary_fullspan_misses=10,
            canary_cascade_leaks=0,
            canary_clean_fp=5,
            canary_clean_fast_exit_rate=0.88,
            fp32_canary_recall_leaks=21,
            fp32_canary_fullspan_misses=10,
            fp32_canary_cascade_leaks=0,
            fp32_canary_clean_fast_exit_rate=0.89,
            suites=tuple(suites),
            refit_ood_cal_fp=13,
            export_proof=_valid_v7c_l05_l07_proof(val_risk_rmse=0.2233),
            slice_deficits=(
                SliceDeficit(
                    slice_id="lowercase_non_slavic",
                    suite_id="e3",
                    description_ru="Строчные неславянские фамилии",
                    missed_count=6,
                    total_count=340,
                    kind="recall_leak",
                ),
            ),
        )
        report = interpret_evaluation("selective_int8_v3", candidate, baseline)
        self.assertEqual(report.verdict, Verdict.HOLD)
        self.assertEqual(report.primary_cause, FailureRootCause.DATA_WALL)
        self.assertIn(FailureRootCause.CALIBRATION_WALL, report.contributing_causes)
        self.assertNotEqual(report.primary_cause, FailureRootCause.QUANTIZATION_WALL)
        self.assertNotIn(FailureRootCause.QUANTIZATION_WALL, report.contributing_causes)
        self.assertAlmostEqual(report.metric_deltas["export_val_risk_rmse"], 0.2233, places=4)
        self.assertEqual(report.metric_deltas["ood_cal_refit_vs_frozen_fp_delta"], 8)
        self.assertIsNotNone(report.zerocot_spec)
        _assert_no_em_dash_in_report(self, report)

    def test_ft7_v2_r3_infra_abort(self) -> None:
        baseline = _baseline_student_snapshot()
        candidate = EvalSnapshot(
            snapshot_id="ft7_v2_r3",
            role=ModelRole.STUDENT,
            baseline_id=baseline.snapshot_id,
            infra_error="colab_t4_session_preempted_epoch_2",
        )
        report = interpret_evaluation("ft7_v2_r3", candidate, baseline)
        self.assertEqual(report.verdict, Verdict.HOLD)
        self.assertIsNone(report.checkpoint_feasible)
        self.assertFalse(report.promotion_ready)
        self.assertEqual(report.primary_cause, FailureRootCause.INFRA_ABORT)
        self.assertEqual(report.contributing_causes, ())
        self.assertEqual(report.next_action, NextActionKind.FIX_INFRA_AND_RETRY)
        self.assertIsNone(report.zerocot_spec)
        _assert_no_em_dash_in_report(self, report)

    def test_ft7_v2_r6_r3_hyperparam_wall(self) -> None:
        baseline = _baseline_student_snapshot()
        suites = list(_official_baseline_suites())
        suites[7] = SuiteMetric(suite_id="public4", clean_fp=11, clean_total=519, fast_exit_rate=0.78)
        candidate = EvalSnapshot(
            snapshot_id="ft7_v2_r6_r3",
            role=ModelRole.STUDENT,
            baseline_id=baseline.snapshot_id,
            calibration_mode="frozen",
            vmhwm_mib=419.0,
            model_size_mib=184.5,
            leak_overlaps=0,
            canary_recall_leaks=23,
            canary_fullspan_misses=16,
            canary_cascade_leaks=0,
            canary_clean_fp=12,
            canary_clean_fast_exit_rate=0.78,
            fp32_canary_recall_leaks=23,
            fp32_canary_fullspan_misses=16,
            fp32_canary_cascade_leaks=0,
            fp32_canary_clean_fast_exit_rate=0.79,
            suites=tuple(suites),
            refit_ood_cal_fp=6,
            export_proof=_valid_v7c_l05_l07_proof(),
            slice_deficits=(),
            custom_metrics={"same_dataset_as_baseline": True},
        )
        report = interpret_evaluation("ft7_v2_r6_r3", candidate, baseline)
        self.assertEqual(report.verdict, Verdict.HOLD)
        self.assertFalse(report.promotion_ready)
        self.assertEqual(report.primary_cause, FailureRootCause.HYPERPARAM_WALL)
        self.assertEqual(report.next_action, NextActionKind.RETUNE_TRAINING)
        self.assertIsNone(report.zerocot_spec)
        _assert_no_em_dash_in_report(self, report)

    def test_full_fp32_architecture_wall_drop_and_borderline_hold(self) -> None:
        baseline = _baseline_student_snapshot()
        fp32_candidate = EvalSnapshot(
            snapshot_id="student_full_fp32",
            role=ModelRole.STUDENT,
            baseline_id=baseline.snapshot_id,
            calibration_mode="frozen",
            vmhwm_mib=1550.0,
            model_size_mib=569.0,
            canary_recall_leaks=18,
            canary_fullspan_misses=7,
            canary_cascade_leaks=0,
            canary_clean_fast_exit_rate=0.91,
            suites=_official_baseline_suites(),
            refit_ood_cal_fp=5,
            export_proof=ExportProof(
                method="fp32_onnx",
                model_size_mib=569.0,
                excluded_nodes_quantized=0,
                ort_1_32_parity_ok=True,
            ),
        )
        report_drop = interpret_evaluation("student_full_fp32", fp32_candidate, baseline)
        self.assertEqual(report_drop.verdict, Verdict.DROP)
        self.assertFalse(report_drop.promotion_ready)
        self.assertEqual(report_drop.primary_cause, FailureRootCause.ARCHITECTURE_WALL)
        self.assertEqual(report_drop.next_action, NextActionKind.ARCHIVE_UNTIL_TRIGGER)
        self.assertIsNone(report_drop.zerocot_spec)
        _assert_no_em_dash_in_report(self, report_drop)

        borderline = EvalSnapshot(
            snapshot_id="student_ram_560",
            role=ModelRole.STUDENT,
            baseline_id=baseline.snapshot_id,
            calibration_mode="frozen",
            vmhwm_mib=560.0,
            model_size_mib=195.0,
            canary_recall_leaks=19,
            canary_fullspan_misses=8,
            canary_cascade_leaks=0,
            canary_clean_fast_exit_rate=0.90,
            suites=_official_baseline_suites(),
            refit_ood_cal_fp=5,
            export_proof=_valid_v7c_l05_l07_proof(),
        )
        report_hold = interpret_evaluation("student_ram_560", borderline, baseline)
        self.assertEqual(report_hold.verdict, Verdict.HOLD)
        self.assertEqual(report_hold.primary_cause, FailureRootCause.ARCHITECTURE_WALL)
        self.assertEqual(report_hold.next_action, NextActionKind.UPGRADE_EXPORT)

    def test_clean_passing_candidate_promotes(self) -> None:
        baseline = _baseline_student_snapshot()
        improved_suites = list(_official_baseline_suites())
        improved_suites[2] = SuiteMetric(suite_id="e3", leaks=3, leaks_total=340)
        improved_suites[7] = SuiteMetric(suite_id="public4", clean_fp=2, clean_total=519, fast_exit_rate=0.91)
        improved_suites[10] = SuiteMetric(suite_id="ood_cal", clean_fp=4, clean_total=580)

        candidate = EvalSnapshot(
            snapshot_id="ft8_clean_cand",
            role=ModelRole.STUDENT,
            baseline_id=baseline.snapshot_id,
            calibration_mode="frozen",
            vmhwm_mib=412.5,
            model_size_mib=184.5,
            leak_overlaps=0,
            blind_exam_touched=False,
            canary_recall_leaks=18,
            canary_fullspan_misses=7,
            canary_cascade_leaks=0,
            canary_clean_fp=3,
            canary_clean_fast_exit_rate=0.90,
            fp32_canary_recall_leaks=18,
            fp32_canary_fullspan_misses=7,
            fp32_canary_cascade_leaks=0,
            fp32_canary_clean_fast_exit_rate=0.91,
            suites=tuple(improved_suites),
            refit_ood_cal_fp=6,
            export_proof=_valid_v7c_l05_l07_proof(),
        )
        report = interpret_evaluation("ft8_clean_cand", candidate, baseline)
        self.assertEqual(report.verdict, Verdict.PROMOTE_CANDIDATE)
        self.assertTrue(report.promotion_ready)
        self.assertTrue(report.checkpoint_feasible)
        self.assertEqual(report.primary_cause, FailureRootCause.NONE)
        self.assertEqual(report.contributing_causes, ())
        self.assertEqual(report.failed_gates, ())
        self.assertEqual(report.missing_metrics, ())
        self.assertEqual(report.next_action, NextActionKind.PROMOTE_TO_STAGE)
        self.assertIsNone(report.zerocot_spec)
        _assert_no_em_dash_in_report(self, report)
        roundtrip = VerificationReport.from_dict(report.to_dict())
        self.assertEqual(roundtrip, report)

    def test_fail_closed_missing_metrics_denominator_and_baseline_mismatch(self) -> None:
        baseline = _baseline_student_snapshot()

        # Missing required metrics
        missing_cand = EvalSnapshot(
            snapshot_id="missing_metrics_cand",
            role=ModelRole.STUDENT,
            baseline_id=baseline.snapshot_id,
            vmhwm_mib=0.0,
            suites=_official_baseline_suites(),
            export_proof=None,
        )
        rep_missing = interpret_evaluation("missing_metrics_cand", missing_cand, baseline)
        self.assertEqual(rep_missing.verdict, Verdict.HOLD)
        self.assertFalse(rep_missing.promotion_ready)
        self.assertEqual(rep_missing.primary_cause, FailureRootCause.UNKNOWN)
        self.assertIn("vmhwm_mib", rep_missing.missing_metrics)
        self.assertIn("export_proof", rep_missing.missing_metrics)
        self.assertIn("canary_recall_leaks", rep_missing.missing_metrics)

        # Denominator mismatch on e2 (90 != 91) and e5 ((60, 58) != (60, 59))
        bad_suites = list(_official_baseline_suites())
        bad_suites[0] = SuiteMetric(suite_id="e2", leaks=0, leaks_total=90)
        bad_suites[4] = SuiteMetric(suite_id="e5", leaks=1, leaks_total=60, clean_fp=1, clean_total=58)
        denom_cand = EvalSnapshot(
            snapshot_id="denom_mismatch_cand",
            role=ModelRole.STUDENT,
            baseline_id=baseline.snapshot_id,
            vmhwm_mib=415.0,
            model_size_mib=184.5,
            canary_recall_leaks=19,
            canary_fullspan_misses=8,
            canary_cascade_leaks=0,
            canary_clean_fast_exit_rate=0.90,
            suites=tuple(bad_suites),
            refit_ood_cal_fp=5,
            export_proof=_valid_v7c_l05_l07_proof(),
        )
        rep_denom = interpret_evaluation("denom_mismatch_cand", denom_cand, baseline)
        self.assertEqual(rep_denom.verdict, Verdict.HOLD)
        self.assertFalse(rep_denom.promotion_ready)
        self.assertEqual(rep_denom.primary_cause, FailureRootCause.UNKNOWN)
        self.assertTrue(any("suite_denominator_mismatch:e2" in gate for gate in rep_denom.failed_gates))

        # Baseline ID mismatch
        wrong_base_cand = EvalSnapshot(
            snapshot_id="wrong_base_cand",
            role=ModelRole.STUDENT,
            baseline_id="some_other_champion",
            vmhwm_mib=415.0,
            model_size_mib=184.5,
            canary_recall_leaks=19,
            canary_fullspan_misses=8,
            canary_cascade_leaks=0,
            canary_clean_fast_exit_rate=0.90,
            suites=_official_baseline_suites(),
            refit_ood_cal_fp=5,
            export_proof=_valid_v7c_l05_l07_proof(),
        )
        rep_base = interpret_evaluation("wrong_base_cand", wrong_base_cand, baseline)
        self.assertEqual(rep_base.verdict, Verdict.HOLD)
        self.assertFalse(rep_base.promotion_ready)
        self.assertEqual(rep_base.primary_cause, FailureRootCause.UNKNOWN)
        self.assertTrue(any("baseline_mismatch" in m for m in rep_base.missing_metrics))

    def test_blind_exam_touched_and_leak_overlaps_and_intrinsic_fp32_leaks(self) -> None:
        baseline = _baseline_student_snapshot()

        blind_cand = EvalSnapshot(
            snapshot_id="blind_violation",
            role=ModelRole.STUDENT,
            baseline_id=baseline.snapshot_id,
            blind_exam_touched=True,
        )
        with self.assertRaises(PrivacyViolationError):
            interpret_evaluation("blind_violation", blind_cand, baseline)

        leaked_cand = EvalSnapshot(
            snapshot_id="contaminated_cand",
            role=ModelRole.STUDENT,
            baseline_id=baseline.snapshot_id,
            vmhwm_mib=415.0,
            model_size_mib=184.5,
            leak_overlaps=12,
            canary_recall_leaks=15,
            canary_fullspan_misses=5,
            canary_cascade_leaks=0,
            canary_clean_fast_exit_rate=0.92,
            suites=_official_baseline_suites(),
            refit_ood_cal_fp=5,
            export_proof=_valid_v7c_l05_l07_proof(),
        )
        rep_leak = interpret_evaluation("contaminated_cand", leaked_cand, baseline)
        self.assertEqual(rep_leak.verdict, Verdict.HOLD)
        self.assertEqual(rep_leak.primary_cause, FailureRootCause.DATA_WALL)
        self.assertIsNone(rep_leak.zerocot_spec)
        self.assertEqual(rep_leak.next_action, NextActionKind.RETUNE_TRAINING)

        # Intrinsic FP32 safety leaks without slice_deficits -> DATA_WALL, no ZeroCotDatasetSpec
        intrinsic_cand = EvalSnapshot(
            snapshot_id="intrinsic_fp32_cand",
            role=ModelRole.STUDENT,
            baseline_id=baseline.snapshot_id,
            vmhwm_mib=415.0,
            model_size_mib=184.5,
            canary_recall_leaks=28,
            canary_fullspan_misses=9,
            canary_cascade_leaks=0,
            canary_clean_fast_exit_rate=0.89,
            fp32_canary_recall_leaks=27,
            fp32_canary_fullspan_misses=9,
            fp32_canary_cascade_leaks=0,
            fp32_canary_clean_fast_exit_rate=0.90,
            suites=_official_baseline_suites(),
            refit_ood_cal_fp=5,
            export_proof=_valid_v7c_l05_l07_proof(),
            slice_deficits=(),
        )
        rep_intrinsic = interpret_evaluation("intrinsic_fp32_cand", intrinsic_cand, baseline)
        self.assertEqual(rep_intrinsic.verdict, Verdict.HOLD)
        self.assertEqual(rep_intrinsic.primary_cause, FailureRootCause.DATA_WALL)
        self.assertIsNone(rep_intrinsic.zerocot_spec)

    def test_pure_quantization_wall_on_float_boundary_fast_exit_drop(self) -> None:
        baseline = _baseline_student_snapshot()
        cand = EvalSnapshot(
            snapshot_id="quant_drop_0_02",
            role=ModelRole.STUDENT,
            baseline_id=baseline.snapshot_id,
            vmhwm_mib=415.0,
            model_size_mib=184.5,
            canary_recall_leaks=20,
            canary_fullspan_misses=8,
            canary_cascade_leaks=0,
            canary_clean_fast_exit_rate=0.90,
            fp32_canary_recall_leaks=20,
            fp32_canary_fullspan_misses=8,
            fp32_canary_cascade_leaks=0,
            fp32_canary_clean_fast_exit_rate=0.92,
            suites=_official_baseline_suites(),
            refit_ood_cal_fp=5,
            export_proof=_valid_v7c_l05_l07_proof(),
        )
        rep = interpret_evaluation("quant_drop_0_02", cand, baseline)
        self.assertEqual(rep.verdict, Verdict.HOLD)
        self.assertEqual(rep.primary_cause, FailureRootCause.QUANTIZATION_WALL)
        self.assertEqual(rep.next_action, NextActionKind.UPGRADE_EXPORT)
        self.assertIsNone(rep.zerocot_spec)


class TestShellVerifier(unittest.TestCase):
    def test_rejects_forbidden_blind_exam_path_before_reading(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            forbidden_exam = root / ".broxy" / "ood-exam-v3" / "bundle.json"
            with self.assertRaises(PrivacyViolationError):
                load_eval_bundle(forbidden_exam, [root])

            forbidden_audit = root / "ood_audit_snapshot.json"
            with self.assertRaises(PrivacyViolationError):
                load_eval_bundle(forbidden_audit, [root])

            outside_path = root.parent / "outside_bundle.json"
            with self.assertRaises(PrivacyViolationError):
                load_eval_bundle(outside_path, [root])

    def test_rejects_reasoning_content_in_bundle_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            bundle_path = root / "dirty_bundle.json"
            dirty_payload = {
                "experiment_id": "dirty_exp",
                "candidate": _baseline_student_snapshot("dirty_cand").to_dict(),
                "reasoning_content": "hidden chain of thought",
            }
            bundle_path.write_text(json.dumps(dirty_payload), encoding="utf-8")
            with self.assertRaises(PrivacyViolationError):
                load_eval_bundle(bundle_path, [root])

    def test_verify_and_write_report_atomic_with_and_without_zerocot(self) -> None:
        baseline = _baseline_student_snapshot()
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            in_dir = root / "inputs"
            out_dir = root / "outputs"
            in_dir.mkdir(parents=True, exist_ok=True)

            # 1) Bundle emitting both verification_report.json and zerocot_spec.json
            suites_fail = list(_official_baseline_suites())
            suites_fail[8] = SuiteMetric(suite_id="public88", clean_fp=8, clean_total=88)
            cand_fail = EvalSnapshot(
                snapshot_id="wave5_shell_test",
                role=ModelRole.STUDENT,
                baseline_id=baseline.snapshot_id,
                vmhwm_mib=420.0,
                model_size_mib=184.5,
                canary_recall_leaks=22,
                canary_fullspan_misses=10,
                canary_cascade_leaks=0,
                canary_clean_fast_exit_rate=0.88,
                suites=tuple(suites_fail),
                refit_ood_cal_fp=6,
                export_proof=_valid_v7c_l05_l07_proof(),
                slice_deficits=(
                    SliceDeficit(
                        slice_id="regional_clean",
                        suite_id="public88",
                        description_ru="Чистые региональные тексты",
                        missed_count=6,
                        total_count=88,
                        kind="clean_fp",
                    ),
                ),
            )
            bundle_fail_path = in_dir / "wave5_fail.json"
            bundle_fail_path.write_text(
                json.dumps(
                    {
                        "experiment_id": "wave5_shell_test",
                        "candidate": cand_fail.to_dict(),
                        "baseline": baseline.to_dict(),
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )

            report, report_path, spec_path = verify_and_write_report(
                bundle_fail_path,
                out_dir / "run_fail",
                allowed_read_roots=[in_dir],
                allowed_write_roots=[out_dir],
                now_utc="2026-12-26T09:30:00Z",
            )
            self.assertEqual(report.verdict, Verdict.HOLD)
            self.assertEqual(report.primary_cause, FailureRootCause.DATA_WALL)
            self.assertTrue(report_path.is_file())
            self.assertIsNotNone(spec_path)
            if spec_path is not None:
                self.assertTrue(spec_path.is_file())
                loaded_spec = ZeroCotDatasetSpec.from_dict(
                    json.loads(spec_path.read_text(encoding="utf-8"))
                )
                self.assertEqual(loaded_spec, report.zerocot_spec)
            loaded_report = VerificationReport.from_dict(
                json.loads(report_path.read_text(encoding="utf-8"))
            )
            self.assertEqual(loaded_report, report)
            leftover_tmps = list((out_dir / "run_fail").glob("*.tmp"))
            self.assertEqual(leftover_tmps, [])

            # 2) Clean passing bundle writes only verification_report.json
            cand_pass = EvalSnapshot(
                snapshot_id="pass_shell_test",
                role=ModelRole.STUDENT,
                baseline_id=baseline.snapshot_id,
                vmhwm_mib=415.0,
                model_size_mib=184.5,
                canary_recall_leaks=19,
                canary_fullspan_misses=8,
                canary_cascade_leaks=0,
                canary_clean_fast_exit_rate=0.90,
                suites=_official_baseline_suites(),
                refit_ood_cal_fp=6,
                export_proof=_valid_v7c_l05_l07_proof(),
            )
            bundle_pass_path = in_dir / "pass.json"
            bundle_pass_path.write_text(
                json.dumps(
                    {
                        "experiment_id": "pass_shell_test",
                        "candidate": cand_pass.to_dict(),
                        "baseline": baseline.to_dict(),
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            report_ok, report_ok_path, spec_ok_path = verify_and_write_report(
                bundle_pass_path,
                out_dir / "run_pass",
                allowed_read_roots=[in_dir],
                allowed_write_roots=[out_dir],
                now_utc="2026-12-26T09:31:00Z",
            )
            self.assertEqual(report_ok.verdict, Verdict.PROMOTE_CANDIDATE)
            self.assertTrue(report_ok_path.is_file())
            self.assertIsNone(spec_ok_path)
            self.assertFalse((out_dir / "run_pass" / "zerocot_spec.json").exists())


class TestModuleAHygiene(unittest.TestCase):
    def test_zero_ast_assert_nodes_across_module_a_files(self) -> None:
        base = Path(__file__).resolve().parent.parent
        owned_files = (
            base / "src" / "model_factory" / "domain" / "cycle_spec.py",
            base / "src" / "model_factory" / "domain" / "interpreter.py",
            base / "src" / "model_factory" / "shell" / "verifier.py",
            Path(__file__).resolve(),
        )
        for file_path in owned_files:
            tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
            assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
            self.assertEqual(assert_nodes, [], f"Found ast.Assert in {file_path}")


if __name__ == "__main__":
    unittest.main()

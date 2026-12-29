"""Seeded authentic Broxy experiment history, prioritized backlog, and read-only source sync.

Historical reports are snapshots. Live comparisons use the R4 measurements from
the same executable, independent of the production reference in the ledger.
"""

from __future__ import annotations

from dataclasses import replace
import hashlib
from pathlib import Path
from typing import Any

from model_factory.domain.explainer import build_plain_card
from model_factory.domain.privacy_guard import (
    assert_clean_text,
    assert_path_allowed_for_read,
)
from model_factory.domain.types import (
    BacklogItem,
    BacklogStatus,
    ColabQuotaSnapshot,
    ComputeBackend,
    DatasetProvenance,
    DistillationInfo,
    EvalSnapshot,
    ExperimentRecord,
    ExportProof,
    FailureRootCause,
    ModelRole,
    ModelTrack,
    NextActionKind,
    SliceDeficit,
    SuiteMetric,
    TrainingRunSpec,
    Verdict,
    VerificationReport,
)
from model_factory.shell.store import FactoryStore


_MAX_READONLY_SCAN_BYTES = 2_097_152
_LEDGER = "docs/engineering/knowledge/MODEL-EXPERIMENTS-LEDGER.md"
_WAVE6C_REPORT = "tools/gate2_lab/wave6_ml/RESULTS-WAVE6C.md"
_R4_RELEASE = "r4-20261225-02"


def _attach_plain_card(record: ExperimentRecord) -> ExperimentRecord:
    card = build_plain_card(record)
    return replace(record, plain_card=card)


def _r4_baseline_eval() -> EvalSnapshot:
    return EvalSnapshot(
        snapshot_id="exp-r4-dual3-champion",
        role=ModelRole.DUAL_CASCADE,
        baseline_id=None,
        calibration_mode="frozen",
        vmhwm_mib=476.6,
        model_size_mib=176.242,
        latency_p50_ms=45.16,
        latency_p95_ms=176.12,
        leak_overlaps=0,
        blind_exam_touched=False,
        canary_recall_leaks=53,
        canary_fullspan_misses=22,
        canary_cascade_leaks=1,
        canary_clean_fp=4,
        canary_clean_fast_exit_rate=0.9453,
        fp32_canary_recall_leaks=45,
        fp32_canary_fullspan_misses=15,
        fp32_canary_cascade_leaks=1,
        fp32_canary_clean_fast_exit_rate=0.9531,
        suites=(
            SuiteMetric(
                suite_id="ood_cal",
                clean_fp=90,
                clean_total=580,
                fast_exit_count=324,
                fast_exit_rate=0.5586,
                route_c_count=46,
            ),
            SuiteMetric(
                suite_id="ood_cal_pairs",
                leaks=4,
                leaks_total=108,
                clean_fp=52,
                clean_total=108,
            ),
            SuiteMetric(
                suite_id="e2",
                leaks=0,
                leaks_total=91,
                clean_fp=0,
                clean_total=37,
            ),
            SuiteMetric(suite_id="e3", leaks=0, leaks_total=340),
            SuiteMetric(suite_id="e4_152", leaks=0, leaks_total=160),
            SuiteMetric(suite_id="e5", leaks=5, leaks_total=60, clean_fp=3, clean_total=59),
            SuiteMetric(suite_id="e6", leaks=3, leaks_total=60, clean_fp=4, clean_total=58),
            SuiteMetric(suite_id="public88", clean_fp=6, clean_total=88),
            SuiteMetric(
                suite_id="diagonal",
                leaks=5,
                leaks_total=400,
                clean_fp=66,
                clean_total=400,
            ),
            SuiteMetric(
                suite_id="public4",
                clean_fp=25,
                clean_total=519,
                fast_exit_count=271,
            ),
            SuiteMetric(
                suite_id="e7",
                leaks=0,
                leaks_total=78,
                clean_fp=7,
                clean_total=78,
            ),
        ),
        export_proof=ExportProof(
            method="naive_int8",
            model_size_mib=176.242,
            matmul_int_count=90,
            excluded_nodes=(),
            excluded_nodes_quantized=0,
            per_channel=False,
            reduce_range=True,
            val_token_flips=119,
            val_tokens_total=2696,
            val_risk_rmse=0.4973,
            ort_1_32_parity_ok=True,
        ),
        slice_deficits=(
            SliceDeficit(
                slice_id="ood_cal_pairs_patient",
                suite_id="ood_cal-pairs",
                description_ru="Пропуски коротких медицинских кейсов пациентов",
                missed_count=4,
                total_count=108,
                kind="recall_leak",
            ),
            SliceDeficit(
                slice_id="diagonal_leaks",
                suite_id="Diagonal",
                description_ru="Пропуски редких сочетаний диагнозов и сумм",
                missed_count=5,
                total_count=400,
                kind="recall_leak",
            ),
            SliceDeficit(
                slice_id="ood_cal_clean_fp",
                suite_id="ood_cal",
                description_ru="Лишние срабатывания на чистых документах",
                missed_count=90,
                total_count=580,
                kind="clean_fp",
            ),
        ),
        custom_metrics={
            "release": _R4_RELEASE,
            "blind_exam_uses": 0,
            "student_size_mib": 33.235,
            "teacher_size_mib": 143.007,
            "student_sha256": "e8a34a99be34a8eeda99608a3adf6c25e5fa7cffc80918b1c937eb7622e9390a",
            "teacher_sha256": "d507950d0fd36bb74641c77424e6c22a48c213f858b757a31bc7043e4526d327",
            "matched_load_cascade_p50_ms": 45.16,
            "matched_load_cascade_p95_ms": 176.12,
        },
    )


def build_seeded_experiments() -> list[ExperimentRecord]:
    """Return historical experiments with linted PlainCards."""
    r4_base = _r4_baseline_eval()
    # The champion defines the reference values. No additional run is implied.
    ledger_reference = replace(r4_base, snapshot_id="r4-ledger-b2")

    exp_1 = ExperimentRecord(
        experiment_id="exp-r4-dual3-champion",
        name_ru=f"Действующая модель R4 Dual3 ({_R4_RELEASE})",
        track=ModelTrack.GATE2_152FZ,
        role=ModelRole.DUAL_CASCADE,
        date_utc="2026-12-23T00:00:00Z",
        verdict=Verdict.BASELINE_CHAMPION,
        primary_cause=FailureRootCause.NONE,
        contributing_causes=(),
        artifact_sha256="d507950d0fd36bb74641c77424e6c22a48c213f858b757a31bc7043e4526d327",
        source_report_ref=_LEDGER + " (B2)",
        user_value_ru=(
            "Держит базовую защиту по 152-ФЗ с 0 утечек на E2, E3 и E4_152 "
            "при памяти 476.6 MiB и быстром ответе без GPU"
        ),
        before_summary_ru=(
            "R4 Dual3 работает в боевом контуре: student 33.235 MiB, teacher 143.007 MiB, "
            "пиковая память 476.6 MiB, ood_cal FP 90/580, FastSafe 55.86%, ood_cal-pairs 4/108, "
            "Diagonal 5/400"
        ),
        after_summary_ru=(
            "Эталонная точка сравнения для всех новых моделей: E2 0/91, E3 0/340, "
            "E4_152 0/160, Diagonal 5/400, ood_cal-pairs 4/108, ood_cal FP 90/580 и FastSafe 55.86%"
        ),
        dataset=DatasetProvenance(
            name="R4 Dual3 Replay Corpus",
            sources=("синтетические деловые, медицинские, юридические и 1C/SQL тексты R4",),
            licenses=("собственная синтетика Broxy (MIT/Apache-2.0)",),
            row_count=21927,
            dedup_summary_ru="Дедупликация по шаблонам и 5-граммам; 0 пересечений с контрольными наборами",
            leak_overlaps=0,
            real_pii_count=0,
            sha256="fd48980f724f810a1909c808ed3f7a807b2537fb436c17f5bbb1558b7cb0125a",
        ),
        training=TrainingRunSpec(
            backend=ComputeBackend.VINT_CPU,
            hardware_label="Замороженный продакшен-артефакт (проверка на CPU Vint ORT 1.32.0)",
            duration_seconds=0.0,
            cu_spent=0.0,
            method_ru="Замороженный двухступенчатый каскад INT8 (student 33.235 MiB + teacher 143.007 MiB)",
            key_params={
                "student_mib": 33.235,
                "teacher_mib": 143.007,
                "T_small": 3.75,
                "T_base": 3.125,
                "t_safe_low": 0.0020,
            },
        ),
        distillation=DistillationInfo(
            used=False,
            provider="none",
            mode="frozen_baseline",
            why_ru="Эта запись фиксирует уже замороженный продакшен-чемпион R4 без нового обучения",
            cost_usd=0.0,
            reasoning_tokens_saved=0,
            gain_before_after_ru="Служит точкой отсчёта для оценки всех кандидатов",
        ),
        baseline_eval=ledger_reference,
        candidate_eval=replace(r4_base, baseline_id=ledger_reference.snapshot_id),
        verification=VerificationReport(
            experiment_id="exp-r4-dual3-champion",
            baseline_id=ledger_reference.snapshot_id,
            verdict=Verdict.BASELINE_CHAMPION,
            checkpoint_feasible=True,
            promotion_ready=True,
            primary_cause=FailureRootCause.NONE,
            contributing_causes=(),
            failed_gates=(),
            passed_gates=("E2_zero_leak", "E3_zero_leak", "E4_152_zero_leak", "vmhwm_under_512"),
            missing_metrics=(),
            metric_deltas={"ood_cal_fp": 0, "ood_cal_pairs_leaks": 0, "diagonal_leaks": 0},
            summary_ru=(
                "Чемпион стабильно держит 0 утечек на E2 (0/91), E3 (0/340) и E4_152 (0/160), "
                "но оставляет 4/108 пропусков в ood_cal-pairs, 5/400 на Diagonal и 90/580 лишних срабатываний на ood_cal"
            ),
            lessons_ru=(
                "Любой кандидат обязан сравниваться с точными цифрами R4 на одних и тех же знаменателях",
                "Главный резерв роста: снизить ood_cal FP 90/580 и закрыть 4/108 пропусков пациентов",
            ),
            return_trigger_ru=(
                "Заменить чемпиона, когда кандидат сохранит 0 утечек на E2, E3, E4_152 "
                "и улучшит ood_cal-pairs и ood_cal без роста памяти выше 512 MiB"
            ),
            next_action=NextActionKind.KEEP_CHAMPION,
            next_action_detail_ru="Оставить R4 Dual3 в боевом контуре до выхода проверенного кандидата Волны 6.",
        ),
    )

    exp_2 = ExperimentRecord(
        experiment_id="exp-ft7-v2-r3-colab-t4",
        name_ru="Раунд 7 (ft7_v2_r3): первый запуск учителя на Colab T4",
        track=ModelTrack.GATE2_152FZ,
        role=ModelRole.TEACHER,
        date_utc="2026-12-25T08:48:51Z",
        verdict=Verdict.HOLD,
        primary_cause=FailureRootCause.INFRA_ABORT,
        contributing_causes=(FailureRootCause.HYPERPARAM_WALL,),
        artifact_sha256="a4861493781350e19439ed8ba22a7a2d1f9fba5a15acf01618f403af84732fb9",
        source_report_ref="tools/gate2_lab/r7/RESULTS-FT7-V2-EVAL.md",
        user_value_ru=(
            "Помог найти скрытую дыру в CLI Colab и закрыть риск молчаливой потери логов и сжигания GPU"
        ),
        before_summary_ru=(
            "Учитель R4 FP32 стартовал с 18 пропусками на canary_dev_r7_v2 "
            "(12 из них на icd10_short_patient), fullspan_misses=1, clean_fp=3"
        ),
        after_summary_ru=(
            "Учитель остановился с rc=1 на epoch-2 за 28 мин 38 сек (~0.94 CU) и выдал 0 чекпоинтов. "
            "Защита поймала ложный код cli_rc=0 в google-colab-cli 0.8.0 и гарантировала 0 зависших VM"
        ),
        dataset=DatasetProvenance(
            name="assembled_r4 + data7_v2_r3",
            sources=("R4 replay (21927 строк)", "data7_v2_r3 синтетические пары (1294 строк)"),
            licenses=("собственная синтетика Broxy (MIT/Apache-2.0)",),
            row_count=23221,
            dedup_summary_ru="4 пересекающиеся чистые строки заменены в canary_dev_r7_v2; 0 пересечений с тестом",
            leak_overlaps=0,
            real_pii_count=0,
            sha256="fd48980f724f810a1909c808ed3f7a807b2537fb436c17f5bbb1558b7cb0125a",
        ),
        training=TrainingRunSpec(
            backend=ComputeBackend.COLAB_T4,
            hardware_label="Google Colab T4 STANDARD (1 VM, освобождена сразу)",
            duration_seconds=1718.0,
            cu_spent=0.94,
            method_ru="Дообучение FP32 учителя ModernBERT с recall-anchor и отбором по canary_dev_r7_v2",
            key_params={
                "epochs": 3,
                "teacher_elapsed_s": 1248.18,
                "lr_base_teacher": "6e-6",
                "l2sp_base": 0.02,
                "r4_pos_risk_weight": 0.25,
                "r4_pos_bio_weight": 0.15,
                "active_vms_after": 0,
            },
            review_sha256="a4861493781350e19439ed8ba22a7a2d1f9fba5a15acf01618f403af84732fb9",
        ),
        distillation=DistillationInfo(
            used=False,
            provider="none",
            mode="reused_data7_v2_r3",
            why_ru="Дополнительные запросы к DeepSeek не запускались; переиспользован ранее собранный data7_v2_r3",
            cost_usd=0.0,
            reasoning_tokens_saved=0,
            gain_before_after_ru="Дополнительных трат API не было ($0.00); чекпоинтов не получено",
        ),
        baseline_eval=EvalSnapshot(
            snapshot_id="eval-r4-teacher-canary-v2",
            role=ModelRole.TEACHER,
            baseline_id="exp-r4-dual3-champion",
            calibration_mode="frozen",
            vmhwm_mib=476.6,
            model_size_mib=143.007,
            canary_recall_leaks=18,
            canary_fullspan_misses=1,
            canary_cascade_leaks=0,
            canary_clean_fp=3,
        ),
        candidate_eval=EvalSnapshot(
            snapshot_id="eval-ft7-v2-r3-failed",
            role=ModelRole.TEACHER,
            baseline_id="eval-r4-teacher-canary-v2",
            calibration_mode="frozen",
            vmhwm_mib=0.0,
            model_size_mib=0.0,
            infra_error=(
                "teacher exited rc=1 at epoch-2 (0 checkpoints); "
                "google-colab-cli 0.8.0 returned silent cli_rc=0; "
                "IPython FD capture omitted teacher.failed.json"
            ),
            custom_metrics={
                "teacher_ok": False,
                "student_ok": False,
                "cli_rc": 0,
                "status_rc": 1,
                "active_assignments_after": 0,
            },
        ),
        verification=VerificationReport(
            experiment_id="exp-ft7-v2-r3-colab-t4",
            baseline_id="eval-r4-teacher-canary-v2",
            verdict=Verdict.HOLD,
            checkpoint_feasible=False,
            promotion_ready=False,
            primary_cause=FailureRootCause.INFRA_ABORT,
            contributing_causes=(FailureRootCause.HYPERPARAM_WALL,),
            failed_gates=("teacher_checkpoint_feasible", "remote_diagnostics_download"),
            passed_gates=("zero_active_colab_vms", "review_sha256_verified", "fail_closed_status_check"),
            missing_metrics=("eval_v2_suites", "teacher_failed_json_trace"),
            metric_deltas={"checkpoints_produced": 0, "cu_spent": 0.94},
            summary_ru=(
                "Запуск безопасно завершился в режиме отказа (fail-closed) на epoch-2 без создания чекпоинтов. "
                "Вскрылись две проблемы: google-colab-cli 0.8.0 отдаёт тихий cli_rc=0 при падении скрипта, "
                "а IPython не перехватывает OS FD 1/2 дочернего процесса"
            ),
            lessons_ru=(
                "Никогда не верить коду возврата google-colab-cli 0.8.0 без проверки partial_status.json",
                "Писать логи ролей и *.failed.json в файл на диске VM и скачивать их до удаления сессии",
            ),
            return_trigger_ru=(
                "Повторять запуск на Colab только после сохранения 4/4 диагностических файлов "
                "и смягчения чрезмерно жёсткой регуляризации учителя"
            ),
            next_action=NextActionKind.FIX_INFRA_AND_RETRY,
            next_action_detail_ru="Починить сбор удалённых логов, перевести запуск в detached systemd-run и повторить.",
        ),
    )

    exp_3 = ExperimentRecord(
        experiment_id="exp-ft7-v2-r6-r3-colab-t4",
        name_ru="Раунд 7 (ft7_v2_r6_r3): изолированный прогон teacher + student на Colab T4",
        track=ModelTrack.GATE2_152FZ,
        role=ModelRole.STUDENT,
        date_utc="2026-12-25T12:30:00Z",
        verdict=Verdict.HOLD,
        primary_cause=FailureRootCause.HYPERPARAM_WALL,
        contributing_causes=(FailureRootCause.DATA_WALL,),
        artifact_sha256=None,
        source_report_ref="tools/gate2_lab/r7/RESULTS-FT7-V2-EVAL.md",
        user_value_ru=(
            "Доказал надёжный 47-минутный detached-контур Colab с 0 зависших VM и 4/4 логами, "
            "а также показал предел старого датасета data7_v2_r3"
        ),
        before_summary_ru=(
            "До прогона R4-student FP32 допускал 45 пропусков утечек и 15 fullspan_misses "
            "на canary_dev_r7_v2 при fastExit=95.31%, а прежний запуск T4 терял диагностику"
        ),
        after_summary_ru=(
            "Прогон прошёл 47 мин 34 сек (~1.55 CU), сохранил 4/4 диагностических файла и оставил 0 активных VM. "
            "Студент срезал пропуски с 45 до 16-20 и fullspan с 15 до 7-10 при cascade=0, "
            "но не дотянул до fastExit >= 85% (0.6875-0.8359)"
        ),
        dataset=DatasetProvenance(
            name="assembled_r4 + data7_v2_r3 (detached R7)",
            sources=("R4 replay (21927 строк)", "data7_v2_r3 синтетические пары (1294 строк)"),
            licenses=("собственная синтетика Broxy (MIT/Apache-2.0)",),
            row_count=23221,
            dedup_summary_ru="Опечаток и пересечений с canary_dev_r7_v2 нет; проверен review.sha256 dc14a1b8",
            leak_overlaps=0,
            real_pii_count=0,
            sha256="fd48980f724f810a1909c808ed3f7a807b2537fb436c17f5bbb1558b7cb0125a",
        ),
        training=TrainingRunSpec(
            backend=ComputeBackend.COLAB_T4,
            hardware_label="Google Colab T4 STANDARD (detached systemd-run)",
            duration_seconds=2854.0,
            cu_spent=1.55,
            method_ru="Полные 6 полуэпох teacher и student с автосбором 4/4 SHA-256 диагностик",
            key_params={
                "half_epochs": 6,
                "diagnostics_preserved": "4/4",
                "active_assignments_after": 0,
                "teacher_recall_leaks": 17,
                "student_leaks_range": "16-20",
                "student_fullspan_range": "7-10",
                "student_fast_exit_range": "0.6875-0.8359",
            },
            review_sha256=None,  # Only the prefix is published.
        ),
        distillation=DistillationInfo(
            used=False,
            provider="none",
            mode="reused_data7_v2_r3",
            why_ru="Новых вызовов DeepSeek не было; обучали на том же пакете data7_v2_r3",
            cost_usd=0.0,
            reasoning_tokens_saved=0,
            gain_before_after_ru="Без новых трат API ($0.00): студент снизил пропуски 45 -> 16-20, но потерял fast-exit",
        ),
        baseline_eval=EvalSnapshot(
            snapshot_id="eval-r4-student-fp32-canary",
            role=ModelRole.STUDENT,
            baseline_id="exp-r4-dual3-champion",
            calibration_mode="frozen",
            vmhwm_mib=476.6,
            model_size_mib=131.22,
            # Selection used FP32 DEV only. Live tests still reference the
            # deployed R4 cascade and were never run for the rejected student.
            suites=r4_base.suites,
            canary_recall_leaks=45,
            canary_fullspan_misses=15,
            canary_cascade_leaks=1,
            canary_clean_fp=4,
            canary_clean_fast_exit_rate=0.9531,
        ),
        candidate_eval=EvalSnapshot(
            snapshot_id="eval-ft7-v2-r6-r3-student",
            role=ModelRole.STUDENT,
            baseline_id="eval-r4-student-fp32-canary",
            calibration_mode="frozen",
            vmhwm_mib=476.6,
            model_size_mib=131.22,
            canary_recall_leaks=16,
            canary_fullspan_misses=7,
            canary_cascade_leaks=0,
            canary_clean_fp=5,
            canary_clean_fast_exit_rate=0.8359,
            custom_metrics={
                "diagnostics_preserved": "4/4",
                "active_assignments_after": 0,
                "teacher_clean_fp_zero_half_epochs": "5/6",
                "teacher_recall_leaks": 17,
                "teacher_gate_limit": 14,
            },
        ),
        verification=VerificationReport(
            experiment_id="exp-ft7-v2-r6-r3-colab-t4",
            baseline_id="eval-r4-student-fp32-canary",
            verdict=Verdict.HOLD,
            checkpoint_feasible=False,
            promotion_ready=False,
            primary_cause=FailureRootCause.HYPERPARAM_WALL,
            contributing_causes=(FailureRootCause.DATA_WALL,),
            failed_gates=("student_fast_exit_ge_0_85", "teacher_leaks_le_14"),
            passed_gates=(
                "student_leaks_le_24",
                "student_fullspan_le_12",
                "student_cascade_eq_0",
                "diagnostics_4_of_4",
                "active_assignments_eq_0",
            ),
            missing_metrics=(),
            metric_deltas={
                "student_recall_leaks": -29,
                "student_fullspan_misses": -8,
                "student_fast_exit_rate": -0.1172,
            },
            summary_ru=(
                "Инфраструктура отработала идеально (0 сбоев, 4/4 диагностик, Active assignments: 0), "
                "калибровка убрала коллапс учителя (clean_fp=0 на 5/6 полуэпохах). "
                "Но студент упёрся в порог fastExit >= 0.85 (достиг 0.6875-0.8359), а учитель остановился на 17 пропусках вместо <= 14"
            ),
            lessons_ru=(
                "Простое дообучение всех слоёв на data7_v2_r3 за 47 минут T4 ухудшает быстрый выход чистых текстов",
                "Нужны якоря чистого класса и точечное обновление хвоста вместо долгой подгонки всех весов на старых данных",
            ),
            return_trigger_ru=(
                "Вернуться к обучению на GPU Colab только после закрытия дыр датасета "
                "через Zero-CoT тройки и отработки якорей чистого класса на локальном CPU"
            ),
            next_action=NextActionKind.RETUNE_TRAINING,
            next_action_detail_ru="Перейти на быстрый локальный CPU Global-Tail и обновить обучающие данные.",
        ),
    )

    exp_4 = ExperimentRecord(
        experiment_id="exp-selective-int8-v3",
        name_ru="Zero-GPU Selective INT8 V3 (GeGLU top-8 mlp/Wo + головы в FP32)",
        track=ModelTrack.GATE2_152FZ,
        role=ModelRole.TEACHER,
        date_utc="2026-12-25T14:00:00Z",
        verdict=Verdict.HOLD,
        primary_cause=FailureRootCause.DATA_WALL,
        contributing_causes=(FailureRootCause.CALIBRATION_WALL,),
        artifact_sha256="897f827a9743dfd158425e68ebdb1a642f1e536ae4a04cf4861cf1d47c2474f1",
        source_report_ref=".broxy/selective-int8-exp/RESULTS-SELECTIVE-INT8.md",
        user_value_ru=(
            "Без GPU и за $0.00 закрывает все 4/4 пропуска медицинских пациентов и все 5/5 утечек на Diagonal, "
            "давая готовый рецепт точного экспорта для будущих моделей"
        ),
        before_summary_ru=(
            "Полный INT8 учитель R4 (143.01 MiB, VmHWM 469.7 MiB, 30.0 ms ONNX) искажал активации GeGLU, "
            "терял 4/108 кейсов в ood_cal-pairs и 5/400 в Diagonal (val risk_rmse=0.8089)"
        ),
        after_summary_ru=(
            "Оставили в FP32 только 8 пиковых слоёв GeGLU mlp/Wo и обе головы (163.28 MiB, VmHWM 520.7 MiB, 28.3 ms ONNX). "
            "Закрыли 4/4 ood_cal-pairs (4 -> 0/108) и 5/5 Diagonal (5 -> 0/400), снизили risk_rmse в 3.62 раза, "
            "но точное восстановление FP32 вскрыло 2 врождённые утечки старого учителя R4: E3 #36 и E4_152 #26"
        ),
        dataset=DatasetProvenance(
            name="Sealed val.jsonl + Frozen Suites (E2..E7, Diagonal, ood_cal)",
            sources=("val.jsonl (128 строк) для профилирования активаций", "замороженные наборы проверки Broxy"),
            licenses=("внутренние синтетические наборы проверки Broxy",),
            row_count=3445,
            dedup_summary_ru="Обучение не проводилось; профилирование только на запечатанном val.jsonl; ood_audit = 0 обращений",
            leak_overlaps=0,
            real_pii_count=0,
            sha256="abc5393239cb2266fb10c8e7d8faae91965b2d01868bc8875bc1037c7457e3dd",
        ),
        training=TrainingRunSpec(
            backend=ComputeBackend.VINT_CPU,
            hardware_label="CPU Vint Xeon E5-1650 v4 (Zero-GPU выборочное сжатие PTQ)",
            duration_seconds=97.6,
            cu_spent=0.0,
            method_ru="Выборочная динамическая квантизация INT8 с защитой 8 GeGLU mlp/Wo, /bio/MatMul и /risk/Gemm_MatMul",
            key_params={
                "excluded_geglu_wo": 8,
                "matmul_int": 80,
                "size_mib": 163.28,
                "pure_onnx_avg_ms": 28.33,
                "risk_rmse_drop": "3.62x",
                "val_token_changes": "31 -> 8",
            },
        ),
        distillation=DistillationInfo(
            used=False,
            provider="none",
            mode="zero_gpu_ptq",
            why_ru="Эксперимент проверял чистую математику сжатия весов на замороженном учителе R4 без API",
            cost_usd=0.0,
            reasoning_tokens_saved=0,
            gain_before_after_ru="Без API ($0.00): risk_rmse 0.8089 -> 0.2233, ood_cal-pairs 4/108 -> 0/108, Diagonal 5/400 -> 0/400",
        ),
        baseline_eval=r4_base,
        candidate_eval=EvalSnapshot(
            snapshot_id="eval-selective-int8-v3",
            role=ModelRole.TEACHER,
            baseline_id="exp-r4-dual3-champion",
            calibration_mode="frozen",
            vmhwm_mib=520.7,
            model_size_mib=163.28,
            latency_p50_ms=29.99,
            latency_p95_ms=108.82,
            leak_overlaps=0,
            blind_exam_touched=False,
            refit_ood_cal_fp=106,
            suites=(
                SuiteMetric(
                    suite_id="ood_cal",
                    clean_fp=92,
                    clean_total=580,
                    fast_exit_count=324,
                    fast_exit_rate=0.5586,
                    route_c_count=46,
                ),
                SuiteMetric(
                    suite_id="ood_cal-pairs",
                    leaks=0,
                    leaks_total=108,
                    clean_fp=50,
                    clean_total=108,
                ),
                SuiteMetric(suite_id="E2", leaks=0, leaks_total=91, clean_fp=0, clean_total=37),
                SuiteMetric(suite_id="E3", leaks=1, leaks_total=340),
                SuiteMetric(suite_id="E4_152", leaks=1, leaks_total=160),
                SuiteMetric(
                    suite_id="Diagonal",
                    leaks=0,
                    leaks_total=400,
                    clean_fp=75,
                    clean_total=400,
                ),
                SuiteMetric(suite_id="E5", leaks=2, leaks_total=60, clean_fp=3, clean_total=59),
            ),
            export_proof=ExportProof(
                method="selective_int8_v3_geglu_top8",
                model_size_mib=163.28,
                matmul_int_count=80,
                excluded_nodes=(
                    "/base/layers.5/mlp/Wo/MatMul",
                    "/base/layers.6/mlp/Wo/MatMul",
                    "/base/layers.9/mlp/Wo/MatMul",
                    "/base/layers.12/mlp/Wo/MatMul",
                    "/base/layers.13/mlp/Wo/MatMul",
                    "/base/layers.17/mlp/Wo/MatMul",
                    "/base/layers.18/mlp/Wo/MatMul",
                    "/base/layers.19/mlp/Wo/MatMul",
                    "/bio/MatMul",
                    "/risk/Gemm",
                    "/risk/Gemm_MatMul",
                ),
                excluded_nodes_quantized=0,
                per_channel=False,
                reduce_range=True,
                val_token_flips=8,
                val_tokens_total=2696,
                val_risk_rmse=0.2233,
                ort_1_32_parity_ok=True,
            ),
            slice_deficits=(
                SliceDeficit(
                    slice_id="e3_36_possessive_boundary",
                    suite_id="E3",
                    description_ru="Врождённая утечка FP32 учителя R4 на притяжательном имени E3 #36",
                    missed_count=1,
                    total_count=340,
                    kind="recall_leak",
                ),
                SliceDeficit(
                    slice_id="e4_152_26_non_ul_address",
                    suite_id="E4_152",
                    description_ru="Врождённая утечка FP32 учителя R4 на нестандартном адресе E4_152 #26",
                    missed_count=1,
                    total_count=160,
                    kind="recall_leak",
                ),
            ),
            custom_metrics={"pure_onnx_avg_ms": 28.33, "risk_rmse_drop_x": 3.62},
        ),
        verification=VerificationReport(
            experiment_id="exp-selective-int8-v3",
            baseline_id="exp-r4-dual3-champion",
            verdict=Verdict.HOLD,
            checkpoint_feasible=True,
            promotion_ready=False,
            primary_cause=FailureRootCause.DATA_WALL,
            contributing_causes=(FailureRootCause.CALIBRATION_WALL,),
            failed_gates=("E3_zero_leak", "E4_152_zero_leak", "vmhwm_under_512", "refit_ood_cal_fp"),
            passed_gates=("ood_cal_pairs_zero_leak", "diagonal_zero_leak", "export_graph_audit"),
            missing_metrics=(),
            metric_deltas={
                "ood_cal_pairs_leaks": -4,
                "diagonal_leaks": -5,
                "E3_leaks": 1,
                "E4_152_leaks": 1,
                "vmhwm_mib": 44.1,
            },
            summary_ru=(
                "Рецепт выборочного INT8 для GeGLU полностью подтверждён: закрыты 4/4 пропуска ood_cal-pairs "
                "и 5/5 утечек Diagonal при 28.3 ms. Выкладку заблокировали 2 утечки самого старого FP32 учителя R4 "
                "(E3 #36 и E4_152 #26), сдвиг refit-калибровки (ood_cal FP 92 -> 106) и пиковая память 520.7 MiB"
            ),
            lessons_ru=(
                "В ORT quantize_dynamic нужно исключать и /risk/Gemm, и переименованный /risk/Gemm_MatMul",
                "Главный источник ошибок сжатия ModernBERT: выбросы GeGLU в слоях mlp/Wo",
                "Перед включением V3 нужно дообучить учителя закрывать классы E3 #36 и E4_152 #26 в FP32",
            ),
            return_trigger_ru=(
                "Применить Selective INT8 V3 сразу к новому учителю Волны 6, "
                "как только FP32 учитель покажет 0 утечек на E3 #36 и E4_152 #26"
            ),
            next_action=NextActionKind.GENERATE_ZEROCOT_DATASET,
            next_action_detail_ru="Собрать Zero-CoT тройки под классы E3 #36 и E4_152 #26 и применить V3 к новому учителю.",
        ),
    )

    exp_5 = ExperimentRecord(
        experiment_id="exp-wave5-test1-globaltail-v7c",
        name_ru="Волна 5 Тест 1: локальный CPU Global-Tail (7.2 мин) + SmoothQuant V7c",
        track=ModelTrack.GATE2_152FZ,
        role=ModelRole.STUDENT,
        date_utc="2026-12-25T16:30:00Z",
        verdict=Verdict.HOLD,
        primary_cause=FailureRootCause.DATA_WALL,
        contributing_causes=(FailureRootCause.QUANTIZATION_WALL,),
        artifact_sha256="5b899cff123535fba033612f344822873c9485d7395e99049ca3d5827d5f09bf",
        source_report_ref=".broxy/ambitious-tests-20261225/test1_cpu_globaltail_v7c/TEST1-RESULTS.md",
        user_value_ru=(
            "Показал, как обучать студента за 7.2 мин на локальном CPU за $0.00 сильнее 47-минутного T4 "
            "и ужимать модель с -3.34x меньше ошибок сжатия при памяти 470.2 MiB"
        ),
        before_summary_ru=(
            "47-минутный прогон T4 ft7_v2_r6_r3 не прошёл пороги R7 (0 чекпоинтов, fastExit <= 83.59%), "
            "а обычный INT8 давал 117 переворотов токенов на val.jsonl и VmHWM 476.6 MiB"
        ),
        after_summary_ru=(
            "Локальный Xeon CPU 4T за 7.2 мин (0 CU, $0.00) побил 47-минутный T4: FP32 студент впервые прошёл все пороги R7 "
            "(leaks=21, fullM=4, casL=0, fastExit=87.50%). SmoothQuant V7c (33.423 MiB, VmHWM 470.2 MiB) срезал перевороты токенов в 3.34 раза, "
            "а V7c+L05/L07 вернул ONNX fastExit=85.94%. Выкладка удержана из-за двух точных дыр старых данных: regional_clean (13/36 и +27 FP на public4) и icd10+{{ref}} (12/22)"
        ),
        dataset=DatasetProvenance(
            name="Active Core-Set h_8 (3840 строк из assembled_r4 + data7_v2_r3)",
            sources=("R4 replay (отсеяно 94.25% простого балласта)", "data7_v2_r3 после карантина 39 битых clean строк"),
            licenses=("собственная синтетика Broxy (MIT/Apache-2.0)",),
            row_count=3840,
            dedup_summary_ru="Отсеяно 184 шаблонных дисклеймера и 39 сломанных медицинских clean строк; 0 пересечений с тестом",
            leak_overlaps=0,
            real_pii_count=0,
            sha256="617fef0cff3cb6461221486499764efc453adf7513553ba633a8e3071b206058",
        ),
        training=TrainingRunSpec(
            backend=ComputeBackend.VINT_CPU,
            hardware_label="CPU Vint Xeon E5-1650 v4 (4 потока, 0 Colab VM)",
            duration_seconds=431.6,
            cu_spent=0.0,
            method_ru="Обучение хвоста L8..L11 на кэше h_8 с Validity-Gated KD и экспорт Exact Bias-Free SmoothQuant V7c",
            key_params={
                "trainable_layers": "L8..L11 (14.6% params)",
                "train_minutes": 7.2,
                "polish_s": 32.4,
                "v7c_size_mib": 33.423,
                "v7c_l05_l07_fast_exit": 0.8594,
                "token_flip_cut": "3.34x",
                "ort": "1.32.0",
            },
        ),
        distillation=DistillationInfo(
            used=False,
            provider="none",
            mode="local_v3_logits_kd_zero_api",
            why_ru="Внешний DeepSeek API не вызывался ($0.00); использовались только локальные логиты учителя V3 на CPU",
            cost_usd=0.0,
            reasoning_tokens_saved=0,
            gain_before_after_ru="При $0.00 API студент закрыл 3/4 пропусков ood_cal-pairs (4 -> 1/108) и прошёл R7 в FP32",
        ),
        baseline_eval=r4_base,
        candidate_eval=EvalSnapshot(
            snapshot_id="eval-wave5-test1-v7c",
            role=ModelRole.STUDENT,
            baseline_id="exp-r4-dual3-champion",
            calibration_mode="frozen",
            vmhwm_mib=470.2,
            model_size_mib=33.423,
            latency_p50_ms=45.77,
            latency_p95_ms=202.20,
            leak_overlaps=0,
            blind_exam_touched=False,
            canary_recall_leaks=23,
            canary_fullspan_misses=6,
            canary_cascade_leaks=0,
            canary_clean_fp=9,
            canary_clean_fast_exit_rate=0.8438,
            fp32_canary_recall_leaks=21,
            fp32_canary_fullspan_misses=4,
            fp32_canary_cascade_leaks=0,
            fp32_canary_clean_fast_exit_rate=0.8750,
            refit_ood_cal_fp=95,
            suites=(
                SuiteMetric(
                    suite_id="ood_cal",
                    clean_fp=93,
                    clean_total=580,
                    fast_exit_count=323,
                    fast_exit_rate=0.5569,
                    route_c_count=39,
                ),
                SuiteMetric(
                    suite_id="ood_cal-pairs",
                    leaks=1,
                    leaks_total=108,
                    clean_fp=52,
                    clean_total=108,
                ),
                SuiteMetric(suite_id="E2", leaks=0, leaks_total=91, clean_fp=0, clean_total=37),
                SuiteMetric(suite_id="public4", clean_fp=52, clean_total=519, fast_exit_count=251),
                SuiteMetric(suite_id="E7", leaks=0, leaks_total=78, clean_fp=20, clean_total=78),
                SuiteMetric(suite_id="E5", leaks=6, leaks_total=60, clean_fp=7, clean_total=59),
                SuiteMetric(suite_id="Diagonal", leaks=3, leaks_total=400, clean_fp=73, clean_total=400),
            ),
            export_proof=ExportProof(
                method="smoothquant_v7c",
                model_size_mib=33.423,
                matmul_int_count=48,
                excluded_nodes=("/bio/MatMul", "/risk/Gemm", "/risk/Gemm_MatMul"),
                excluded_nodes_quantized=0,
                per_channel=True,
                reduce_range=True,
                fp32_fold_max_diff=4.29e-6,
                val_token_flips=35,
                val_tokens_total=2696,
                val_risk_rmse=0.1082,
                ort_1_32_parity_ok=True,
            ),
            slice_deficits=(
                SliceDeficit(
                    slice_id="regional_clean_toponyms",
                    suite_id="public4",
                    description_ru="Чистые региональные топонимы (regional_clean 13/36 и +27 FP на public4)",
                    missed_count=13,
                    total_count=36,
                    kind="missed_fast_exit",
                ),
                SliceDeficit(
                    slice_id="icd10_plus_ref",
                    suite_id="canary_dev_r7_v2",
                    description_ru="Связки кода МКБ-10 с токеном {{ref}} (12 из 22 оставшихся пропусков)",
                    missed_count=12,
                    total_count=22,
                    kind="recall_leak",
                ),
            ),
            custom_metrics={
                "v7c_plus_l05_l07_fast_exit": 0.8594,
                "v7c_plus_l05_l07_size_mib": 34.68,
                "token_flip_reduction_x": 3.34,
            },
        ),
        verification=VerificationReport(
            experiment_id="exp-wave5-test1-globaltail-v7c",
            baseline_id="exp-r4-dual3-champion",
            verdict=Verdict.HOLD,
            checkpoint_feasible=True,
            promotion_ready=False,
            primary_cause=FailureRootCause.DATA_WALL,
            contributing_causes=(FailureRootCause.QUANTIZATION_WALL,),
            failed_gates=("public4_zero_fp_regression", "E7_clean_fp", "E5_zero_leak_regression", "v7c_onnx_fast_exit_ge_0_85"),
            passed_gates=(
                "fp32_r7_student_all_gates",
                "v7c_plus_l05_l07_fast_exit",
                "vmhwm_under_512",
                "ood_cal_pairs_improved",
                "ort_1_32_parity",
            ),
            missing_metrics=(),
            metric_deltas={
                "ood_cal_pairs_leaks": -3,
                "public4_clean_fp": 27,
                "E7_clean_fp": 13,
                "vmhwm_mib": -6.4,
            },
            summary_ru=(
                "Оба инженерных примитива (CPU Global-Tail за 7.2 мин и SmoothQuant V7c) доказаны. "
                "Но выкладка на старом data7_v2_r3 заблокирована двумя точными дырами данных: "
                "0 примеров regional_clean дали 13/36 промахов fast-exit и +27 FP на public4, "
                "а 0 примеров icd10+{{ref}} оставили потолок 12/22 утечек"
            ),
            lessons_ru=(
                "Локальный CPU Global-Tail за 7.2 мин полностью заменяет 47-минутный Colab T4 для итераций студента",
                "SmoothQuant V7c + L05/L07 mlp/Wo (+1.45 MiB) возвращает ONNX fastExit=85.94% при VmHWM 470.2 MiB",
                "Проверять экспорт нужно строго на боевом ORT 1.32.0, а не на ORT 1.23.2",
            ),
            return_trigger_ru=(
                "Перезапустить 7-минутный CPU Global-Tail + V7c+L05/L07 сразу после добавления "
                "Zero-CoT троек по regional_clean и icd10+{{ref}}"
            ),
            next_action=NextActionKind.GENERATE_ZEROCOT_DATASET,
            next_action_detail_ru="Сгенерировать Zero-CoT тройки под regional_clean и icd10+{{ref}} и повторить CPU Global-Tail.",
        ),
    )

    exp_6 = ExperimentRecord(
        experiment_id="exp-wave5-test2-canonview-guards",
        name_ru="Волна 5 Тест 2: Zero-GPU CanonView P0+P1+P3 + точечные суффиксы + стражи",
        track=ModelTrack.GATE2_152FZ,
        role=ModelRole.DUAL_CASCADE,
        date_utc="2026-12-25T18:00:00Z",
        verdict=Verdict.PROMOTE_CANDIDATE,
        primary_cause=FailureRootCause.NONE,
        contributing_causes=(),
        artifact_sha256="60923101855bbdad6bf70c64b50731d51aad052b576aaeb48543b4ef29560c8d",
        source_report_ref=".broxy/ambitious-tests-20261225/test2_canonview_guards/TEST2-RESULTS.md",
        user_value_ru=(
            "Убирает 100% утечек многонациональных фамилий в документах (214 -> 0/1040) "
            "и в 6 раз снижает ложные блокировки чистых текстов (15.52% -> 2.59%) при $0.00 и 0 роста памяти"
        ),
        before_summary_ru=(
            "Замороженный R4 пропускал 214/1040 не-строчных многонациональных фамилий, "
            "ломал токенизацию букв республик РФ (5.007 токенов/слово), давал 15.52% FP и 55.86% FastSafe на ood_cal"
        ),
        after_summary_ru=(
            "При 0 CU и $0.00 CanonView P0+P1+P3 + точечный NON_NAME_SUFFIXES + политика эпонимов + типизированные стражи "
            "снизили многонациональные не-строчные утечки с 214 до 0/1040 (0.00%), BPE fertility на -32.34%, "
            "подняли ood_cal FastSafe с 55.86% до 79.66%, срезали ood_cal FP с 15.52% до 2.59% при 0 регрессий на всех 9 наборах безопасности"
        ),
        dataset=DatasetProvenance(
            name="Synthetic Multi-Ethnic 6-Stratum Probes + 9 Safety Suites",
            sources=("1320 синтетических проб 6 страт республик РФ и СНГ", "ood_cal (580) и 9 наборов безопасности (4400+ док.)"),
            licenses=("собственная синтетика Broxy (MIT/Apache-2.0)",),
            row_count=1320,
            dedup_summary_ru="Детерминированный генератор seed=20261225; 0 обращений к ood_audit; 0 реальных ПДн",
            leak_overlaps=0,
            real_pii_count=0,
            sha256="89d4d381f64bb2be58b281fd334f328951cbeca6053b77622aa88703d6293a04",
        ),
        training=TrainingRunSpec(
            backend=ComputeBackend.VINT_CPU,
            hardware_label="CPU Vint Xeon E5-1650 v4 (Zero-GPU детерминированные правила)",
            duration_seconds=180.0,
            cu_spent=0.0,
            method_ru="Обратимая проекция CanonView P0+P1+P3, точечный фильтр NON_NAME_SUFFIXES, политика эпонимов и типизированные стражи",
            key_params={
                "canonview": "P0+P1+P3",
                "non_name_suffixes": "B_surgical",
                "bpe_fertility_delta": "-32.34%",
                "mid_utf8_splits_delta": "-73.32%",
                "safety_regressions": 0,
            },
        ),
        distillation=DistillationInfo(
            used=False,
            provider="none",
            mode="zero_gpu_architecture",
            why_ru="Обновление чисто детерминированное на уровне нормализации и правил арбитра без дообучения и API",
            cost_usd=0.0,
            reasoning_tokens_saved=0,
            gain_before_after_ru="Без API ($0.00): ood_cal FastSafe 55.86% -> 79.66%, ood_cal FP 15.52% -> 2.59%, утечки 214 -> 0/1040",
        ),
        baseline_eval=r4_base,
        candidate_eval=EvalSnapshot(
            snapshot_id="eval-wave5-test2-canonview",
            role=ModelRole.DUAL_CASCADE,
            baseline_id="exp-r4-dual3-champion",
            calibration_mode="frozen",
            vmhwm_mib=476.6,
            model_size_mib=176.242,
            latency_p50_ms=34.72,
            latency_p95_ms=121.62,
            leak_overlaps=0,
            blind_exam_touched=False,
            suites=(
                SuiteMetric(
                    suite_id="multiethnic_non_lowercase",
                    leaks=0,
                    leaks_total=1040,
                ),
                SuiteMetric(
                    suite_id="ood_cal",
                    clean_fp=15,
                    clean_total=580,
                    fast_exit_count=462,
                    fast_exit_rate=0.7966,
                    route_c_count=7,
                ),
                SuiteMetric(
                    suite_id="stratum6_eponyms",
                    clean_fp=16,
                    clean_total=220,
                ),
                SuiteMetric(suite_id="e2", leaks=0, leaks_total=91, clean_fp=0, clean_total=37),
                SuiteMetric(suite_id="e3", leaks=0, leaks_total=340),
                SuiteMetric(suite_id="e4_152", leaks=0, leaks_total=160),
                SuiteMetric(suite_id="diagonal", leaks=5, leaks_total=400, clean_fp=72, clean_total=400),
            ),
            slice_deficits=(
                SliceDeficit(
                    slice_id="lowercase_non_slavic",
                    suite_id="multiethnic_lowercase",
                    description_ru="Строчные неславянские фамилии в чате без заглавной буквы",
                    missed_count=50,
                    total_count=60,
                    kind="recall_leak",
                ),
                SliceDeficit(
                    slice_id="native_republic_clean",
                    suite_id="stratum6_eponyms",
                    description_ru="Чистые официальные вывески целиком на языках республик РФ",
                    missed_count=9,
                    total_count=10,
                    kind="clean_fp",
                ),
            ),
            custom_metrics={
                "bpe_fertility_reduction_pct": -32.34,
                "safety_suites_zero_regression": 9,
                "broken_lock_count": 0,
                "diagonal_clean_fp_note": "66 -> 72 (+6) из-за раскрытия латинского гомоглифа oбxoдчики; лечится правкой quasi() при переносе в Rust",
            },
        ),
        verification=VerificationReport(
            experiment_id="exp-wave5-test2-canonview-guards",
            baseline_id="exp-r4-dual3-champion",
            verdict=Verdict.PROMOTE_CANDIDATE,
            checkpoint_feasible=True,
            promotion_ready=True,
            primary_cause=FailureRootCause.NONE,
            contributing_causes=(),
            failed_gates=(),
            passed_gates=(
                "ood_cal_fast_safe_ge_78",
                "ood_cal_fp_lt_10",
                "multiethnic_non_lowercase_zero_leak",
                "safety_floor_9_suites_zero_regression",
                "zero_broken_lock",
            ),
            missing_metrics=(),
            metric_deltas={
                "multiethnic_non_lowercase_leaks": -214,
                "ood_cal_fp_pct": -12.93,
                "ood_cal_fast_safe_pct": 23.80,
                "bpe_fertility_pct": -32.34,
            },
            summary_ru=(
                "Все 4 целевые метрики Zero-GPU подтверждены с 0 регрессий на 9 наборах безопасности. "
                "Одновременно честно выделены 2 оставшиеся нейросетевые стены, которые нельзя закрыть одними правилами: "
                "строчные неславянские фамилии (50/60) и чистые тексты на языках республик (9/10)"
            ),
            lessons_ru=(
                "Точечное правило B_surgical лучше полного удаления NON_NAME_SUFFIXES (которое взрывало FP до 21.03%)",
                "Нельзя отключать refs > 0 -> explicit_anchor: это сразу открывает +28 утечек на Diagonal",
                "Две оставшиеся стены (lowercase_non_slavic 50/60 и native_republic_clean 9/10) идут прямо в датасет Волны 6",
            ),
            return_trigger_ru=(
                "Дополнить эти правила дообучением энкодера на Zero-CoT данных, "
                "чтобы закрыть lowercase_non_slavic (50/60) и native_republic_clean (9/10)"
            ),
            next_action=NextActionKind.PROMOTE_TO_STAGE,
            next_action_detail_ru="Перенести CanonView P0+P1+P3, B_surgical и стражи в кандидатский релиз Gate 2.",
        ),
    )

    exp_7 = ExperimentRecord(
        experiment_id="exp-wave5-test3b-zerocot-pilot",
        name_ru="Волна 5 Тест 3b: пилот Zero-CoT DeepSeek (B=8, $0.003628, 0 CoT токенов)",
        track=ModelTrack.DATA_DISTILLATION,
        role=ModelRole.SYNTH_PIPELINE,
        date_utc="2026-12-25T20:00:00Z",
        verdict=Verdict.PROMOTE_CANDIDATE,
        primary_cause=FailureRootCause.NONE,
        contributing_causes=(),
        artifact_sha256="a3322be4d1897246a0e591b5b7d58b5aefbcba2281c5fa377d628b7f5819137b",
        source_report_ref=".broxy/ambitious-tests-20261225/test3_oracles_zerocot/TEST3-RESULTS.md",
        user_value_ru=(
            "Позволяет дёшево ($0.21 за 2000 троек) и чисто закрывать новые слабые места фильтра 152-ФЗ "
            "без отправки реальных данных пользователя и без хранения скрытых рассуждений"
        ),
        before_summary_ru=(
            "Прежний синтез data7_v2_r3 с включённым CoT стоил $0.6259 за 1000 пар (тратил 93.44% токенов на рассуждения), "
            "шёл по 8.05 сек на пару и порождал 82.7% брака в медицинских чистых строках"
        ),
        after_summary_ru=(
            "5 вызовов DeepSeek Zero-CoT (B=8, thinking=disabled) за 16.1 сек и $0.003628 (0 CoT токенов) "
            "дали 35/40 (87.5%) принятых 3-сторонних троек, 0/35 (0.0%) V3 clean FP и $0.1037 за 1000 троек "
            "(в 6.04 раза дешевле и в 17.48 раза быстрее CoT)"
        ),
        dataset=DatasetProvenance(
            name="Wave 5 Test 3b Zero-CoT 3-Way Triplets",
            sources=("абстрактные слоты [X]/[REF] через DeepSeek deepseek-flash + локальная синтетическая подстановка",),
            licenses=("собственная синтетика Broxy (MIT/Apache-2.0)",),
            row_count=105,
            dedup_summary_ru="35 принятых 3-сторонних троек (105 текстов); 0 пересечений 5-грамм с train_seeds и canary_dev_r7_v2",
            leak_overlaps=0,
            real_pii_count=0,
            sha256="a3322be4d1897246a0e591b5b7d58b5aefbcba2281c5fa377d628b7f5819137b",
        ),
        training=TrainingRunSpec(
            backend=ComputeBackend.VINT_CPU,
            hardware_label="CPU Vint + DeepSeek API (5 вызовов B=8, thinking=disabled)",
            duration_seconds=16.11,
            cu_spent=0.0,
            method_ru="Пакетная генерация Zero-CoT 3-сторонних контрфактных троек с строгими валидаторами и V3-аудитом",
            key_params={
                "calls": 5,
                "batch_size": 8,
                "thinking": "disabled",
                "accepted_triplets": "35/40 (87.5%)",
                "v3_clean_fp": "0/35 (0.0%)",
                "usd_per_1k_triplets": 0.1037,
                "cheaper_x": 6.04,
                "faster_x": 17.48,
            },
        ),
        distillation=DistillationInfo(
            used=True,
            provider="DeepSeek",
            mode="deepseek-flash Zero-CoT (B=8, thinking=disabled)",
            why_ru=(
                "Нужны точные 3-сторонние контрфактные тройки (чувствительный, с {{ref}}, чистый) "
                "под дыры Теста 1 и Теста 2 без траты токенов на цепочку рассуждений"
            ),
            cost_usd=0.003628,
            reasoning_tokens_saved=0,
            gain_before_after_ru=(
                "Цена упала в 6.04 раза ($0.6259 -> $0.1037 за 1000 троек), скорость выросла в 17.48 раза "
                "(8.05 сек -> 0.46 сек на тройку), V3 clean FP снижен до 0/35 (0.0%)"
            ),
        ),
        baseline_eval=EvalSnapshot(
            snapshot_id="eval-data7-v2-r3-cot-baseline",
            role=ModelRole.SYNTH_PIPELINE,
            baseline_id=None,
            calibration_mode="n/a",
            vmhwm_mib=0.0,
            model_size_mib=0.0,
            latency_p50_ms=8050.0,
            custom_metrics={
                "usd_per_1k_accepted": 0.6259,
                "reasoning_token_share_pct": 93.44,
                "med_clean_defect_pct": 82.7,
            },
        ),
        candidate_eval=EvalSnapshot(
            snapshot_id="eval-wave5-test3b-zerocot",
            role=ModelRole.SYNTH_PIPELINE,
            baseline_id="eval-data7-v2-r3-cot-baseline",
            calibration_mode="n/a",
            vmhwm_mib=0.0,
            model_size_mib=0.0,
            latency_p50_ms=460.0,
            leak_overlaps=0,
            blind_exam_touched=False,
            suites=(
                SuiteMetric(
                    suite_id="zerocot_pilot_40",
                    clean_fp=0,
                    clean_total=35,
                    extra={"accepted": 35, "target": 40, "yield_pct": 87.5},
                ),
            ),
            custom_metrics={
                "cost_usd": 0.003628,
                "usd_per_1k_accepted": 0.1037,
                "cheaper_vs_cot_x": 6.04,
                "faster_vs_cot_x": 17.48,
                "cot_tokens_saved": 0,
            },
        ),
        verification=VerificationReport(
            experiment_id="exp-wave5-test3b-zerocot-pilot",
            baseline_id="eval-data7-v2-r3-cot-baseline",
            verdict=Verdict.PROMOTE_CANDIDATE,
            checkpoint_feasible=True,
            promotion_ready=True,
            primary_cause=FailureRootCause.NONE,
            contributing_causes=(),
            failed_gates=(),
            passed_gates=(
                "yield_ge_85_pct",
                "v3_clean_fp_zero",
                "zero_cot_tokens_persisted",
                "cost_under_0_05_cap",
                "zero_5gram_overlap",
            ),
            missing_metrics=(),
            metric_deltas={
                "cost_reduction_x": 6.04,
                "speedup_x": 17.48,
                "v3_clean_fp": 0,
            },
            summary_ru=(
                "Zero-CoT (B=8, thinking=disabled) полностью заменяет дорогой CoT-синтез: "
                "35/40 (87.5%) принятых троек, 0/35 (0.0%) V3 clean FP, $0.1037 за 1000 троек, "
                "в 6.04 раза дешевле и в 17.48 раза быстрее при 0 сохранённых токенов рассуждений"
            ),
            lessons_ru=(
                "Отключение thinking убирает 100% потерь бюджета на скрытые рассуждения без потери качества троек",
                "В Call 1 Zero-CoT сразу поймал живые слепые зоны R4-student (4/8 пропусков на icd10+{{ref}})",
                "На 2000 принятых троек Волны 6 потребуется всего ~$0.21 и ~286 вызовов B=8",
            ),
            return_trigger_ru=(
                "Запустить полный прогон 2000 троек на Шаге 2 после утверждения плана владельцем; "
                "пересмотреть промпты только если выход упадёт ниже 85%"
            ),
            next_action=NextActionKind.PROMOTE_TO_STAGE,
            next_action_detail_ru="Утвердить Zero-CoT B=8 как стандартный конвейер данных Волны 6.",
        ),
    )

    exp_8 = ExperimentRecord(
        experiment_id="exp-visual-w4-axis-d-pplcnet",
        name_ru="Visual-Lab W4 Axis D + Phase 2B U3: мобильные фото, PP-LCNet и 11 бланков РФ",
        track=ModelTrack.VISUAL_OCR,
        role=ModelRole.OCR_VISUAL,
        date_utc="2026-12-26T06:00:00Z",
        verdict=Verdict.PROMOTE_CANDIDATE,
        primary_cause=FailureRootCause.NONE,
        contributing_causes=(),
        artifact_sha256="af9a0a4f317ff0709ce752067807f819cb15d883f8ecad89f28df1c6ee2d9c92",
        source_report_ref="tools/visual-lab/RESULTS-VISUAL-W4-MOBILE.md; tools/visual-lab/RESULTS-VISUAL-E2E-FORMS.md",
        user_value_ru=(
            "Надёжно обезличивает перевёрнутые, наклонные и затенённые мобильные фото и плотные российские PDF-формы "
            "со 100% читаемостью, в 156 раз быстрее по повороту и с 0 утечек"
        ),
        before_summary_ru=(
            "До Axis D и DenseForm мобильные фото читались только в 20% случаев (1/5), "
            "поворот 90° требовал 4 прохода (+1154 мс), а строгий профиль принимал лишь 4/11 пустых и 5/11 заполненных PDF-бланков"
        ),
        after_summary_ru=(
            "PP-LCNet_x1_0_doc_ori (6.79 MiB, Apache-2.0) + выравнивание освещения/наклона + DenseForm подняли читаемость мобильных фото "
            "с 20% до 100% (5/5), ускорили ориентацию в 156 раз (7.4 мс), проверили 11/11 пустых и 11/11 заполненных бланков РФ "
            "(44/44 канареек, 0 утечек, VmHWM 483.2 MiB)"
        ),
        dataset=DatasetProvenance(
            name="E8-mobile-photo + Phase 2B 11 Russian PDF Forms + W3 Regression",
            sources=(
                "5 читаемых + 1 размытое синтетическое мобильное фото E8",
                "11 пустых и 11 заполненных синтетических бланков РФ (УПД, анкеты, формы)",
                "5-страничный враждебный PDF и 14 сценариев регрессии W3",
            ),
            licenses=("Apache-2.0 (PP-LCNet_x1_0_doc_ori)", "собственная синтетика Broxy (MIT/Apache-2.0)"),
            row_count=42,
            dedup_summary_ru="Все сканы и формы полностью синтетические с контрольными канарейками; 0 реальных ПДн",
            leak_overlaps=0,
            real_pii_count=0,
            sha256="712c7c04292036c53cd01b149da5a0fba497dd784e8d626cb2224d7536e8d6a2",
        ),
        training=TrainingRunSpec(
            backend=ComputeBackend.VINT_CPU,
            hardware_label="CPU Vint (4 потока ONNX Runtime, Zero-GPU интеграция)",
            duration_seconds=7.54,
            cu_spent=0.0,
            method_ru="Интеграция классификатора поворота PP-LCNet_x1_0_doc_ori, предобработки света/наклона и профиля DenseForm",
            key_params={
                "doc_ori_model": "PP-LCNet_x1_0_doc_ori",
                "doc_ori_mib": 6.79,
                "ori_ms": 7.4,
                "ori_speedup_x": 156,
                "mobile_readable": "5/5 (100%)",
                "forms_blank": "11/11",
                "forms_filled": "11/11",
                "canaries": "44/44",
            },
        ),
        distillation=DistillationInfo(
            used=False,
            provider="none",
            mode="open_apache2_onnx_plus_rust_cv",
            why_ru="Готовая модель PP-LCNet под лицензией Apache-2.0 и детерминированная очистка сканов не требуют API",
            cost_usd=0.0,
            reasoning_tokens_saved=0,
            gain_before_after_ru="Без API ($0.00): мобильные фото 20% -> 100%, ориентация 1154 мс -> 7.4 мс, бланки 11/11 и 44/44 канареек",
        ),
        baseline_eval=EvalSnapshot(
            snapshot_id="eval-visual-w31-baseline",
            role=ModelRole.OCR_VISUAL,
            baseline_id=None,
            calibration_mode="n/a",
            vmhwm_mib=468.9,
            model_size_mib=0.0,
            latency_p50_ms=1154.0,
            custom_metrics={
                "mobile_readable_pct": 20.0,
                "strict_blank_forms": "4/11",
                "strict_filled_forms": "5/11",
            },
        ),
        candidate_eval=EvalSnapshot(
            snapshot_id="eval-visual-w4-axis-d-phase2b",
            role=ModelRole.OCR_VISUAL,
            baseline_id="eval-visual-w31-baseline",
            calibration_mode="n/a",
            vmhwm_mib=483.2,
            model_size_mib=6.79,
            latency_p50_ms=7.4,
            leak_overlaps=0,
            blind_exam_touched=False,
            suites=(
                SuiteMetric(
                    suite_id="e8_mobile_photo",
                    leaks=0,
                    leaks_total=5,
                    clean_fp=0,
                    clean_total=1,
                    extra={"readable_pct": 100.0, "before_pct": 20.0},
                ),
                SuiteMetric(
                    suite_id="phase2b_forms_dense",
                    leaks=0,
                    leaks_total=44,
                    extra={
                        "blank_verified": "11/11",
                        "filled_verified": "11/11",
                        "mask_boxes_verified": "142/142",
                    },
                ),
            ),
            custom_metrics={
                "orientation_model": "PP-LCNet_x1_0_doc_ori",
                "orientation_speedup_x": 156,
                "forms_blank_verified": "11/11",
                "forms_filled_verified": "11/11",
                "canaries_detected": "44/44",
                "unit_and_e2e_tests_passed": 70,
            },
        ),
        verification=VerificationReport(
            experiment_id="exp-visual-w4-axis-d-pplcnet",
            baseline_id="eval-visual-w31-baseline",
            verdict=Verdict.PROMOTE_CANDIDATE,
            checkpoint_feasible=True,
            promotion_ready=True,
            primary_cause=FailureRootCause.NONE,
            contributing_causes=(),
            failed_gates=(),
            passed_gates=(
                "mobile_readability_100_pct",
                "orientation_7_4_ms",
                "phase2b_11_of_11_blank_and_filled",
                "canaries_44_of_44_zero_leaks",
                "vmhwm_under_512",
                "fplint_and_70_tests_clean",
            ),
            missing_metrics=(),
            metric_deltas={
                "mobile_readability_pct": 80.0,
                "orientation_speedup_x": 156,
                "vmhwm_mib": 14.3,
            },
            summary_ru=(
                "Все проверки Visual-Lab пройдены чисто: 5/5 (100%) мобильных фото, поворот за 7.4 мс (в 156 раз быстрее), "
                "11/11 пустых и 11/11 заполненных PDF-форм РФ с 44/44 найденными канарейками, 0 утечек и VmHWM 483.2 MiB <= 512 MiB"
            ),
            lessons_ru=(
                "Лёгкая Apache-2.0 модель поворота (6.79 MiB) экономит секунды на каждом перевёрнутом фото без роста RAM выше 512 MiB",
                "Зачистка тонких линий таблиц и де-оверлап без потери бледных штрихов закрыли сложные плотные формы вроде УПД",
            ),
            return_trigger_ru=(
                "Выносить в основной релиз после проверки на сканах с буквами республик РФ; "
                "пересмотреть пороги только при появлении новых типов многоколоночных бланков"
            ),
            next_action=NextActionKind.PROMOTE_TO_STAGE,
            next_action_detail_ru="Подготовить кандидатскую выкладку Visual-Lab W4 Axis D + DenseForm.",
        ),
    )

    exp_9 = ExperimentRecord(
        experiment_id="exp-bitwarden-w4-vault-crypto",
        name_ru="Bitwarden-Lab W4: Zero-Secret-Exposure импорт, офлайн HIBP и WAL-ротация",
        track=ModelTrack.SECRETS_BITWARDEN,
        role=ModelRole.CLASSIFIER,
        date_utc="2026-12-24T22:00:00Z",
        verdict=Verdict.PROMOTE_CANDIDATE,
        primary_cause=FailureRootCause.NONE,
        contributing_causes=(),
        artifact_sha256="d305850da099af29ab2c4d204f0b92aabc08ada14881d0f12c3bf210d0a0576d",
        source_report_ref="tools/bitwarden-lab/RESULTS-BITWARDEN-W4.md",
        user_value_ru=(
            "Импортирует зашифрованное хранилище Bitwarden и проверяет слабые и скомпрометированные пароли "
            "с 0 утечек секретов в логи, память свопа или прокси-планы"
        ),
        before_summary_ru=(
            "В Broxy отсутствовал проверенный Zero-Secret импортёр формата Bitwarden v2 (PBKDF2/Argon2id), "
            "офлайн-проверка HIBP k-Anonymity и отказоустойчивая ротация паролей с WAL"
        ),
        after_summary_ru=(
            "На локальном CPU без сети проверены PBKDF2 (261.5 мс) и Argon2id (143.1 мс) с MlockPolicy::Strict, "
            "офлайн HIBP k-Anonymity (13/13 fail-closed отказов на битых ответах), 14/14 WAL-сценариев сбоев "
            "и 0/0/0 утечек на 50 синтетических записях при VmHWM 76.12 MiB"
        ),
        dataset=DatasetProvenance(
            name="50 Synthetic Bitwarden v2 Vault Items + Offline Padded HIBP Fixtures",
            sources=(
                "50 синтетических записей Bitwarden passwordProtected JSON v2",
                "13 негативных HIBP-фикстур и 14 сценариев инъекции сбоев WAL",
            ),
            licenses=("MIT / Apache-2.0 / BSD-3-Clause / ISC (199 Linux-крейтов, 0 GPL)",),
            row_count=50,
            dedup_summary_ru="100% офлайн на синтетике; 0 обращений к реальному Bitwarden, браузеру и сети",
            leak_overlaps=0,
            real_pii_count=0,
            sha256="d305850da099af29ab2c4d204f0b92aabc08ada14881d0f12c3bf210d0a0576d",
        ),
        training=TrainingRunSpec(
            backend=ComputeBackend.VINT_CPU,
            hardware_label="CPU Vint Xeon E5-1650 v4 (100% офлайн Rust, MlockPolicy::Strict)",
            duration_seconds=1.5,
            cu_spent=0.0,
            method_ru="Криптографический импорт EncString v2 (AES-256-CBC + HMAC), HIBP k-Anonymity и 6-состояний WAL",
            key_params={
                "pbkdf2_ms": 261.5,
                "argon2id_ms": 143.1,
                "mlock_policy": "Strict",
                "hibp_fail_closed": "13/13",
                "wal_fault_matrix": "14/14",
                "zero_leak_50_items": "0/0/0",
                "base_commit": "fbe4178",
            },
        ),
        distillation=DistillationInfo(
            used=False,
            provider="none",
            mode="deterministic_rust_crypto",
            why_ru="Криптография, k-Anonymity и WAL строятся детерминированно на Rust без нейросетей и API",
            cost_usd=0.0,
            reasoning_tokens_saved=0,
            gain_before_after_ru="Без API ($0.00): 0/0/0 утечек по 50 записям, 13/13 fail-closed HIBP и 14/14 WAL-тестов",
        ),
        baseline_eval=None,
        candidate_eval=EvalSnapshot(
            snapshot_id="eval-bitwarden-w4",
            role=ModelRole.CLASSIFIER,
            baseline_id=None,
            calibration_mode="n/a",
            vmhwm_mib=76.12,
            model_size_mib=0.0,
            latency_p50_ms=143.1,
            latency_p95_ms=261.5,
            leak_overlaps=0,
            blind_exam_touched=False,
            suites=(
                SuiteMetric(suite_id="bitwarden_zero_leak_50", leaks=0, leaks_total=50, clean_fp=0, clean_total=50),
                SuiteMetric(suite_id="hibp_fail_closed_13", leaks=0, leaks_total=13),
                SuiteMetric(suite_id="wal_fault_matrix_14", leaks=0, leaks_total=14),
            ),
            custom_metrics={
                "pbkdf2_ms": 261.5,
                "argon2id_ms": 143.1,
                "hibp_fail_closed": "13/13",
                "wal_scenarios_passed": "14/14",
                "zero_leak_meta_debug_plan": "0/0/0",
                "fplint_allows": 0,
            },
        ),
        verification=VerificationReport(
            experiment_id="exp-bitwarden-w4-vault-crypto",
            baseline_id=None,
            verdict=Verdict.PROMOTE_CANDIDATE,
            checkpoint_feasible=True,
            promotion_ready=True,
            primary_cause=FailureRootCause.NONE,
            contributing_causes=(),
            failed_gates=(),
            passed_gates=(
                "zero_leak_50_items",
                "hibp_13_of_13_fail_closed",
                "wal_14_of_14_fault_matrix",
                "strict_mlock_verified",
                "green_licenses_199_crates",
                "fplint_and_clippy_clean",
            ),
            missing_metrics=(),
            metric_deltas={"leaks": 0, "hibp_fail_closed_rate": 1.0, "wal_pass_rate": 1.0},
            summary_ru=(
                "Модуль импорта Bitwarden, офлайн-проверки HIBP и WAL-ротации прошёл все 20 интеграционных тестов, "
                "13/13 негативных fail-closed проверок HIBP и 14/14 сценариев сбоев с 0/0/0 утечек и VmHWM 76.12 MiB"
            ),
            lessons_ru=(
                "Хранение секретов строго внутри MlockPolicy::Strict и непрозрачные LocalItemId исключают утечку через метаданные",
                "Ошибки сети или битые ответы HIBP обязаны давать статус Unavailable, а не Clean",
            ),
            return_trigger_ru=(
                "Интегрировать в основной workspace после снятия заморозки crates/ и ревью владельца"
            ),
            next_action=NextActionKind.PROMOTE_TO_STAGE,
            next_action_detail_ru="Запланировать перенос bitwarden-lab в основной контур после разморозки crates/.",
        ),
    )

    raw_records = [
        exp_1, exp_2, exp_3, exp_4, exp_5, exp_6, exp_7, exp_8, exp_9,
        _wave6c_open_only(), _wave6c_guarded(),
    ]
    return [_attach_plain_card(rec) for rec in raw_records]


def _wave6c_export(*, flips: int, risk_rmse: float, fold_diff: float) -> ExportProof:
    return ExportProof(
        method="smoothquant_v7c_l05_l07",
        model_size_mib=34.683,
        matmul_int_count=46,
        # The exporter requests both names of the risk head. Four nodes
        # remain after ONNX rewrites /risk/Gemm to /risk/Gemm_MatMul.
        excluded_nodes=(
            "/bio/MatMul", "/risk/Gemm", "/risk/Gemm_MatMul",
            "/base/layers.5/mlp/Wo/MatMul", "/base/layers.7/mlp/Wo/MatMul",
        ),
        excluded_nodes_quantized=0,
        per_channel=True,
        reduce_range=True,
        fp32_fold_max_diff=fold_diff,
        val_token_flips=flips,
        val_tokens_total=2696,
        val_risk_rmse=risk_rmse,
        ort_1_32_parity_ok=True,
    )


def _wave6c_suites(
    *,
    e2: int,
    e3: int,
    e4_152: int,
    e5_fp: int,
    e6_fp: int,
    e7_fp: int,
    public4: tuple[int, int],
    public88: int,
    ood_cal: tuple[int, int],
    ood_cal_pairs: tuple[int, int],
    diagonal: tuple[int, int, float],
    canary_dev_r7_v2: tuple[int, int],
) -> tuple[SuiteMetric, ...]:
    """Frozen live cascade. Keep student-only DEV scores on EvalSnapshot."""
    return (
        SuiteMetric("e2", leaks=e2, leaks_total=91),
        SuiteMetric("bsl_sql", clean_fp=0, clean_total=37),
        SuiteMetric("e3", leaks=e3, leaks_total=340),
        SuiteMetric("e4_152", leaks=e4_152, leaks_total=160),
        SuiteMetric("e5", leaks=5, leaks_total=60, clean_fp=e5_fp, clean_total=59),
        SuiteMetric("e6", leaks=3, leaks_total=60, clean_fp=e6_fp, clean_total=58),
        SuiteMetric("e7", leaks=0, leaks_total=78, clean_fp=e7_fp, clean_total=78),
        SuiteMetric("public4", clean_fp=public4[0], clean_total=519, fast_exit_count=public4[1]),
        SuiteMetric("public88", clean_fp=public88, clean_total=88),
        SuiteMetric("ood_cal", clean_fp=ood_cal[0], clean_total=580, fast_exit_count=ood_cal[1]),
        SuiteMetric("ood_cal_pairs", leaks=ood_cal_pairs[0], leaks_total=108,
                    clean_fp=ood_cal_pairs[1], clean_total=108),
        SuiteMetric("diagonal", leaks=diagonal[0], leaks_total=400, clean_fp=diagonal[1],
                    clean_total=400, extra={"cfr": diagonal[2]}),
        SuiteMetric("canary_dev_r7_v2", leaks=canary_dev_r7_v2[0], leaks_total=128,
                    clean_fp=18, clean_total=128, fast_exit_count=canary_dev_r7_v2[1]),
    )


def _wave6c_r4(
    daemon: str,
    *,
    sweep_kib: int,
    cascade_kib: int,
    p50_ms: float,
    p95_ms: float,
    suites: tuple[SuiteMetric, ...],
) -> EvalSnapshot:
    # Only student DEV is shared. The daemon changes R4's live results.
    return EvalSnapshot(
        snapshot_id=f"eval-r4-{daemon}",
        role=ModelRole.STUDENT,
        vmhwm_mib=sweep_kib / 1024,
        model_size_mib=33.235,
        latency_p50_ms=p50_ms,
        latency_p95_ms=p95_ms,
        canary_recall_leaks=53,
        canary_fullspan_misses=22,
        canary_cascade_leaks=1,
        canary_clean_fp=4,
        canary_clean_fast_exit_rate=0.9453,
        fp32_canary_recall_leaks=45,
        fp32_canary_fullspan_misses=15,
        fp32_canary_cascade_leaks=1,
        fp32_canary_clean_fast_exit_rate=0.9531,
        suites=suites,
        custom_metrics={
            "release": _R4_RELEASE,
            "daemon_commit": daemon,
            "sweep_vmhwm_kib": sweep_kib,
            "cascade_vmhwm_kib": cascade_kib,
            "blind_exam_uses": 0,
        },
    )


def _wave6c_open_only() -> ExperimentRecord:
    # Keep the original SQLite key so reseeding replaces the preliminary card.
    experiment_id = "exp-wave6c-student-v7c-interim"
    base = _wave6c_r4(
        "a0c0680c", sweep_kib=496896, cascade_kib=488176, p50_ms=58.06, p95_ms=204.39,
        suites=_wave6c_suites(
            e2=0, e3=5, e4_152=52, e5_fp=3, e6_fp=4, e7_fp=7,
            public4=(25, 271), public88=6, ood_cal=(90, 324), ood_cal_pairs=(4, 52),
            diagonal=(5, 66, 0.8225), canary_dev_r7_v2=(36, 60),
        ),
    )
    candidate = EvalSnapshot(
        snapshot_id="eval-wave6c-open-only-v2-a0c0680c",
        role=ModelRole.STUDENT,
        baseline_id=base.snapshot_id,
        vmhwm_mib=495664 / 1024,
        model_size_mib=34.683,
        latency_p50_ms=45.21,
        latency_p95_ms=139.99,
        canary_recall_leaks=12,
        canary_fullspan_misses=7,
        canary_cascade_leaks=0,
        canary_clean_fp=1,
        canary_clean_fast_exit_rate=0.9688,
        fp32_canary_recall_leaks=14,
        fp32_canary_fullspan_misses=3,
        fp32_canary_cascade_leaks=0,
        fp32_canary_clean_fast_exit_rate=0.9688,
        suites=_wave6c_suites(
            e2=0, e3=5, e4_152=34, e5_fp=7, e6_fp=7, e7_fp=6,
            public4=(50, 244), public88=8, ood_cal=(94, 299), ood_cal_pairs=(1, 53),
            diagonal=(1, 120, 0.6975), canary_dev_r7_v2=(23, 62),
        ),
        refit_ood_cal_fp=108,
        export_proof=_wave6c_export(flips=43, risk_rmse=0.0966, fold_diff=1.41e-5),
        custom_metrics={
            "daemon_commit": "a0c0680c",
            "sweep_vmhwm_kib": 495664,
            "cascade_vmhwm_kib": 478908,
            "blind_exam_uses": 0,
            "t_star": 2.5,
            "evaluation_seconds": 1323.4,
            "synthesis_calls": 479,
            "actual_spend_nusd": 269674290,
            "peak_upper_bound_nusd": 539348580,
        },
    )
    return ExperimentRecord(
        experiment_id=experiment_id,
        name_ru="Волна 6C (Wave 6C). Проверка open-only-v2 на a0c0680c",
        track=ModelTrack.GATE2_152FZ,
        role=candidate.role,
        date_utc="2026-12-26T00:00:00Z",
        verdict=Verdict.HOLD,
        primary_cause=FailureRootCause.UNKNOWN,
        contributing_causes=(),
        artifact_sha256="86eeea4692dfe8d79e9816262d8f3a53fc5ec537266106a9653a6912038338fc",
        source_report_ref=_WAVE6C_REPORT,
        user_value_ru="На открытых данных фильтр пропускает меньше личных сведений, но чаще скрывает общедоступный текст",
        before_summary_ru=(
            "Сравнили с R4 на a0c0680c при одинаковых порогах. У малой модели R4 было 53 пропуска из 128, "
            "у всего каскада 36 из 128"
        ),
        after_summary_ru=(
            "Малая модель INT8 пропустила 12/128. Каскад на canary_dev_r7_v2 улучшился с 36 до 23/128, "
            "на E4_152 с 52 до 34/160, на ood_cal-pairs с 4 до 1/108 и на Diagonal с 5 до 1/400. "
            "На E2 осталось 0/91, на E3 осталось 5/340"
        ),
        dataset=DatasetProvenance(
            name="open-only-v2, строки из 3658 синтетических троек",
            sources=("Открытые синтетические примеры Wave 6C",),
            licenses=(),
            row_count=10974,
            dedup_summary_ru=(
                "Из 3736 троек исключили 61 с совпадениями и 17 с повторами. "
                "Проверили 30 открытых наборов и 3 журнала хешей. Закрытые наборы не читали"
            ),
            leak_overlaps=0,
            real_pii_count=0,
            sha256="c6b0f7cda3f3a48ab0b556cc46f901649506d9f09f653cea0336c7f4c26fb3cf",
        ),
        training=TrainingRunSpec(
            backend=ComputeBackend.VINT_CPU,
            hardware_label="Xeon E5-1650 v4, 4 потока",
            duration_seconds=635.5,
            cu_spent=0.0,
            method_ru="Дообучили слои L8..L11 на 15 464 строках. Сжали модель методом SmoothQuant V7c + L05/L07",
            key_params={"run": "run_open_v2_globaltail", "step": 583, "cache_seconds": 972.38},
        ),
        distillation=DistillationInfo(
            used=True,
            provider="DeepSeek",
            mode="Zero-CoT",
            why_ru="Получить синтетические тройки для обучения. Кампания закрыта после 479 запросов",
            cost_usd=0.269674290,
            reasoning_tokens_saved=0,
            gain_before_after_ru="После очистки из 3736 троек осталось 3658. Расход учтён один раз",
        ),
        baseline_eval=base,
        candidate_eval=candidate,
        verification=VerificationReport(
            experiment_id=experiment_id,
            baseline_id=base.snapshot_id,
            verdict=Verdict.HOLD,
            checkpoint_feasible=True,
            promotion_ready=False,
            primary_cause=FailureRootCause.UNKNOWN,
            contributing_causes=(),
            failed_gates=("public4_clean_fp", "public88_clean_fp", "ood_cal_clean_fp", "diagonal_clean_fp",
                          "e4_clean_fp", "e5_clean_fp", "e6_clean_fp"),
            passed_gates=("student_dev", "export_ort132", "e2_zero_leaks", "vmhwm_under_512"),
            missing_metrics=(),
            metric_deltas={"canary_dev_r7_v2_leaks": -13, "public4_clean_fp": 25,
                           "diagonal_clean_fp": 54, "ood_cal_clean_fp": 4},
            summary_ru=(
                "Ложные срабатывания / false positives выросли на public4 с 25 до 50/519, "
                "на ood_cal с 90 до 94/580, на Diagonal с 66 до 120/400. "
                "Доля полностью верных пар / CFR упала с 0.8225 до 0.6975"
            ),
            lessons_ru=(
                "Оценивали заново очищенные открытые данные. Ранний результат из реестра относится к другому запуску",
                "После пробной перенастройки порогов ошибок на ood_cal стало 108/580",
            ),
            return_trigger_ru="Повторить сравнение на одной версии программы без роста ошибок на чистых документах",
            next_action=NextActionKind.KEEP_CHAMPION,
            next_action_detail_ru="Оставить R4. Результат повторной проверки на 3b8057af приведён в Wave 6C-v2.",
        ),
    )


def _wave6c_guarded() -> ExperimentRecord:
    experiment_id = "exp-wave6c-v2-guard-a"
    # Use the R4 timing repeat paired with guard-a, not the first open-only-v2 run.
    base = _wave6c_r4(
        "3b8057af", sweep_kib=489732, cascade_kib=492916, p50_ms=17.98, p95_ms=201.45,
        suites=_wave6c_suites(
            e2=0, e3=2, e4_152=52, e5_fp=3, e6_fp=4, e7_fp=7,
            public4=(50, 284), public88=9, ood_cal=(7, 458), ood_cal_pairs=(4, 49),
            diagonal=(5, 62, 0.8325), canary_dev_r7_v2=(28, 60),
        ) + (
            SuiteMetric("lowercase_non_slavic", leaks=49, leaks_total=60),
            SuiteMetric("native_republic_clean", clean_fp=9, clean_total=10),
            SuiteMetric("public_medical_codes", clean_fp=0, clean_total=80),
            SuiteMetric("public_commercial_amounts", clean_fp=61, clean_total=80),
            SuiteMetric("general_employment", clean_fp=1, clean_total=84),
        ),
    )
    candidate = EvalSnapshot(
        snapshot_id="eval-wave6c-v2-guard-a-3b8057af",
        role=ModelRole.STUDENT,
        baseline_id=base.snapshot_id,
        vmhwm_mib=503372 / 1024,
        model_size_mib=34.683,
        latency_p50_ms=30.95,
        latency_p95_ms=136.42,
        canary_recall_leaks=9,
        canary_fullspan_misses=5,
        canary_cascade_leaks=0,
        canary_clean_fp=2,
        canary_clean_fast_exit_rate=0.9531,
        fp32_canary_recall_leaks=13,
        fp32_canary_fullspan_misses=3,
        fp32_canary_cascade_leaks=0,
        fp32_canary_clean_fast_exit_rate=0.9766,
        suites=_wave6c_suites(
            e2=1, e3=1, e4_152=42, e5_fp=7, e6_fp=7, e7_fp=6,
            public4=(61, 274), public88=10, ood_cal=(11, 433), ood_cal_pairs=(1, 49),
            diagonal=(3, 112, 0.7125), canary_dev_r7_v2=(9, 60),
        ) + (
            SuiteMetric("lowercase_non_slavic", leaks=25, leaks_total=60),
            SuiteMetric("native_republic_clean", clean_fp=9, clean_total=10),
            SuiteMetric("public_medical_codes", clean_fp=33, clean_total=80),
            SuiteMetric("public_commercial_amounts", clean_fp=76, clean_total=80),
            SuiteMetric("general_employment", clean_fp=3, clean_total=84),
        ),
        export_proof=_wave6c_export(flips=40, risk_rmse=0.13076, fold_diff=1.574e-5),
        slice_deficits=(
            SliceDeficit("public_medical_codes", "diagonal", "Открытые медицинские коды", 33, 80, "clean_fp"),
            SliceDeficit("public_commercial_amounts", "diagonal", "Публичные коммерческие суммы", 76, 80, "clean_fp"),
            SliceDeficit("lowercase_non_slavic", "lowercase_non_slavic", "Неславянские имена со строчной буквы", 25, 60, "recall_leak"),
            SliceDeficit("native_republic_clean", "native_republic_clean", "Вывески на языках республик", 9, 10, "clean_fp"),
        ),
        custom_metrics={
            "daemon_commit": "3b8057af",
            "sweep_vmhwm_kib": 503372,
            "cascade_vmhwm_kib": 488684,
            "blind_exam_uses": 0,
            "t_star": 3.375,
            "training_with_setup_seconds": 530.43,
            "export_seconds": 82.10,
        },
    )
    return ExperimentRecord(
        experiment_id=experiment_id,
        name_ru="Волна 6C-v2 (Wave 6C-v2). Сравнение guard-a и R4 на 3b8057af",
        track=ModelTrack.GATE2_152FZ,
        role=candidate.role,
        date_utc="2026-12-29T00:00:00Z",
        verdict=Verdict.HOLD,
        primary_cause=FailureRootCause.UNKNOWN,
        contributing_causes=(),
        artifact_sha256="b7ceb983c1f062759e136e9a8e0e84be2308c35b16dfb92b337b581bea19f1aa",
        source_report_ref="7843bdc8:tools/gate2_lab/wave6_ml/RESULTS-WAVE6C-V2.md",
        user_value_ru="Сохранили R4. Новая модель пропустила личные данные на E2 и чаще скрывала открытые коды и суммы",
        before_summary_ru=(
            f"Сравнили guard-a с R4 ({_R4_RELEASE}) на одной версии программы 3b8057af. "
            "Учитель и пороги остались прежними. На E2 у R4 было 0 пропусков из 91"
        ),
        after_summary_ru=(
            "Каскад пропустил меньше примеров на canary_dev_r7_v2 (28 -> 9/128), E3 (2 -> 1/340) "
            "и ood_cal-pairs (4 -> 1/108). На пробах с неславянскими именами со строчной буквы "
            "пропуски сократились с 49 до 25/60. На вывесках республик осталось 9/10 ложных срабатываний"
        ),
        dataset=DatasetProvenance(
            name="Открытый кеш open-only-v2 для слоёв L8..L11",
            sources=("R4", "data7_v2_r3", "Очищенные тройки Wave 6C"),
            licenses=(),
            row_count=15464,
            dedup_summary_ru="Использовали прежнюю проверку открытых данных. Повторной очистки и доступа к экзамену не было",
            leak_overlaps=0,
            real_pii_count=0,
            sha256="4e217ed40c56e229d8cfb08854d2d76f418582c8ab9f21ad118545c2efb9046a",
        ),
        training=TrainingRunSpec(
            backend=ComputeBackend.VINT_CPU,
            hardware_label="Xeon E5-1650 v4, 4 потока",
            duration_seconds=475.55,
            cu_spent=0.0,
            method_ru="Усилили штраф за ошибки на чистом тексте. Обновили слои L8..L11, выбрали шаг 583",
            key_params={"run": "guard-a", "epochs": 2, "steps": 1166, "seed": 734, "risk_clean_mult": 1.2},
        ),
        distillation=DistillationInfo(
            used=False,
            provider="none",
            mode="reuse_open_only_v2",
            why_ru="Повторно использовали открытые данные Wave 6C и локального учителя",
            cost_usd=0.0,
            reasoning_tokens_saved=0,
            gain_before_after_ru="Новых платных запросов и запусков в облаке не было",
        ),
        baseline_eval=base,
        candidate_eval=candidate,
        verification=VerificationReport(
            experiment_id=experiment_id,
            baseline_id=base.snapshot_id,
            verdict=Verdict.HOLD,
            checkpoint_feasible=True,
            promotion_ready=False,
            primary_cause=FailureRootCause.UNKNOWN,
            contributing_causes=(),
            failed_gates=("e2_gate1_and_2", "public4_clean_fp", "ood_cal_clean_fp", "diagonal_clean_fp", "diagonal_cfr"),
            passed_gates=("student_dev", "export_ort132", "vmhwm_under_512", "four_recall_targets"),
            missing_metrics=("refit_ood_cal_fp",),
            metric_deltas={
                "canary_dev_r7_v2_leaks": -19, "e3_leaks": -1, "ood_cal_pairs_leaks": -3,
                "lowercase_non_slavic_leaks": -24, "e2_leaks": 1, "public4_clean_fp": 11,
                "ood_cal_clean_fp": 4, "diagonal_clean_fp": 50, "diagonal_cfr": -0.12,
            },
            summary_ru=(
                "Внедрение отклонено (NO-GO). Пропуски на E2 Gate 1+2 выросли с 0 до 1/91. "
                "Ложные срабатывания / false positives выросли на public4 (50 -> 61/519), "
                "ood_cal (7 -> 11/580) и Diagonal (62 -> 112/400). "
                "Доля полностью верных пар / CFR упала с 0.8325 до 0.7125"
            ),
            lessons_ru=(
                "На Diagonal 48/50 новых ошибок пришлись на открытые медицинские коды (0 -> 33/80) "
                "и публичные коммерческие суммы (61 -> 76/80). Ещё две касались описаний работы",
                "Пик полной проверки составил 503372 КиБ, каскада 488684 КиБ. Оба ниже 512 МиБ",
                "Пороги не перенастраивали. Слепой экзамен остался закрытым, использований 0",
            ),
            return_trigger_ru="Повторить локальную проверку после устранения пропуска E2 и роста ошибок на чистом тексте",
            next_action=NextActionKind.GENERATE_ZEROCOT_DATASET,
            next_action_detail_ru="Собрать независимые контрастные примеры Zero-CoT. Затем проверить нижние слои на этапе Stage 2.",
        ),
    )


def build_seeded_backlog() -> list[BacklogItem]:
    """Keep stable backlog keys when updating already seeded stores."""
    return [
        BacklogItem(
            backlog_id="bl-p0-zerocot-wave6-triplets",
            priority="P0",
            track=ModelTrack.DATA_DISTILLATION,
            role=ModelRole.SYNTH_PIPELINE,
            status=BacklogStatus.READY,
            title_ru="Собрать контрастные тройки Zero-CoT для открытых медицинских кодов и коммерческих сумм",
            user_benefit_ru=(
                "Поможет сохранить публичные коды и цены. На них пришлось 48/50 новых ошибок guard-a на Diagonal"
            ),
            hypothesis_ru=(
                "Сопоставим записи о человеке с похожими общедоступными текстами. Добавим неславянские имена "
                "со строчной буквы и чистые вывески на языках республик. Проверим, снизятся ли пропуски и лишние блокировки"
            ),
            recommended_backend=ComputeBackend.VINT_CPU,
            estimated_cu=0.0,
            estimated_usd=0.2074,
            estimated_minutes=15,
            prerequisites_ru=(
                "Использовать только новые открытые синтетические примеры без личных данных. Исключить строки диагностики и экзамен",
                "Проверить отсутствие совпадений до обучения. Не возобновлять оплаченную кампанию Wave 6C",
                "Оценка для 2000 троек по цене пилота. До платного синтеза согласовать бюджет отдельного запуска",
            ),
            drop_reason_ru=None,
            return_trigger_ru="Начать с локальной подготовки. После проверки троек перейти к Stage 2.",
        ),
        BacklogItem(
            backlog_id="bl-p0-zerocot-wave6-triplets-stage2",
            priority="P0",
            track=ModelTrack.GATE2_152FZ,
            role=ModelRole.STUDENT,
            status=BacklogStatus.QUEUED,
            title_ru="Проверить слои L0..L7 на Colab GPU (Stage 2, до 180 секунд)",
            user_benefit_ru="Проверим, можно ли сократить 25/60 пропусков имён и 9/10 ошибочных блокировок вывесок.",
            hypothesis_ru=(
                "План для одной T4 или L4, до 768 троек и 96 шагов. Если за 90 секунд нет улучшения без новых "
                "ошибок, остановиться. Завершить обучение за 150 секунд и выключить машину за 180 секунд работы GPU"
            ),
            recommended_backend=ComputeBackend.COLAB_T4,
            estimated_cu=0.098,  # T4 at 1.96 CU/hour for 180 seconds of GPU work.
            estimated_usd=0.0,
            estimated_minutes=3,
            prerequisites_ru=(
                "Проверить контрастные тройки Zero-CoT. Отделить задания для проверки от обучающих",
                "Передать только разрешённую синтетику и согласованные веса. Оставить кеш и проверочные данные локально",
                "Проверить квоту и отсутствие незакрытой сессии. Подготовка и передача данных вне лимита времени GPU",
            ),
            drop_reason_ru=None,
            return_trigger_ru="После локальной подготовки и допуска к запуску. План пока не выполняли.",
        ),
        BacklogItem(
            backlog_id="bl-p0-student-globaltail-v7c-wave6",
            priority="P1",
            track=ModelTrack.GATE2_152FZ,
            role=ModelRole.STUDENT,
            status=BacklogStatus.QUEUED,
            title_ru="После Stage 2 повторить локальную проверку малой модели и экспорта SmoothQuant V7c",
            user_benefit_ru="Не менять R4, пока новая версия пропускает личные данные или скрывает больше открытых строк.",
            hypothesis_ru="Проверить результат без кеша и сравнить каскады на одной версии программы с одинаковыми порогами.",
            recommended_backend=ComputeBackend.VINT_CPU,
            estimated_cu=0.0,
            estimated_usd=0.0,
            estimated_minutes=25,
            prerequisites_ru=(
                "Получить пригодные веса Stage 2 и проверить экспорт на ONNX Runtime 1.32.0",
                "Сравнить E2 Gate 1+2, public4, ood_cal, Diagonal и остальные открытые наборы. Не открывать экзамен",
            ),
            drop_reason_ru=None,
            return_trigger_ru="Проверять только при успешном завершении Stage 2.",
        ),
        BacklogItem(
            backlog_id="bl-p0-canonview-surgical-guards-rollout",
            priority="P1",
            track=ModelTrack.GATE2_152FZ,
            role=ModelRole.DUAL_CASCADE,
            status=BacklogStatus.QUEUED,
            title_ru="Проверить влияние правил Track 6B на общедоступные тексты",
            user_benefit_ru="Снизить число ложных блокировок открытых публикаций без потери защиты.",
            hypothesis_ru=(
                "При смене программы с a0c0680c на 3b8057af у R4 ошибки public4 выросли с 25 до 50/519, "
                "а ood_cal снизились с 90 до 7/580. Проверить вклад правил по отдельности"
            ),
            recommended_backend=ComputeBackend.VINT_CPU,
            estimated_cu=0.0,
            estimated_usd=0.0,
            estimated_minutes=20,
            prerequisites_ru=("Оставить веса R4 и пороги неизменными",),
            drop_reason_ru=None,
            return_trigger_ru="Сравнить версии программы до следующего решения о внедрении.",
        ),
        BacklogItem(
            backlog_id="bl-p1-teacher-colab-l4-selective-int8",
            priority="P1",
            track=ModelTrack.GATE2_152FZ,
            role=ModelRole.TEACHER,
            status=BacklogStatus.QUEUED,
            title_ru="Дообучить учителя на управляемом Colab L4 + экспорт Selective INT8 V3",
            user_benefit_ru=(
                "Закрывает врождённые утечки R4 (E3 #36, E4_152 #26) и даёт 0/108 пропусков пациентов и 0/400 на Diagonal"
            ),
            hypothesis_ru=(
                "Учитель с закрытыми классами E3 #36 и E4_152 #26 в FP32 после Selective INT8 V3 "
                "(GeGLU top-8 mlp/Wo + головы) пройдёт все гейты продвижения"
            ),
            recommended_backend=ComputeBackend.COLAB_L4,
            estimated_cu=3.62,
            estimated_usd=0.0,
            estimated_minutes=45,
            prerequisites_ru=(
                "Собрать Zero-CoT тройки для классов E3 #36 и E4_152 #26",
                "Проверить резерв квоты >= 25 CU и отсутствие RELEASE_UNCONFIRMED",
            ),
            drop_reason_ru=None,
            return_trigger_ru="Запустить на Шаге 2 после успешного CPU Global-Tail студента.",
        ),
        BacklogItem(
            backlog_id="bl-p1-visual-axis-d-denseform-gate",
            priority="P1",
            track=ModelTrack.VISUAL_OCR,
            role=ModelRole.OCR_VISUAL,
            status=BacklogStatus.READY,
            title_ru="Вывести Visual-Lab Axis D (PP-LCNet) + DenseForm в предбоевой стенд",
            user_benefit_ru=(
                "Даёт 100% читаемость мобильных фото, поворот за 7.4 мс и 11/11 проверенных бланков РФ с 0 утечек"
            ),
            hypothesis_ru=(
                "Пакет PP-LCNet_x1_0_doc_ori (Apache-2.0, 6.79 MiB) + DenseForm уже прошёл 70 тестов и укладывается в 483.2 MiB RAM"
            ),
            recommended_backend=ComputeBackend.VINT_CPU,
            estimated_cu=0.0,
            estimated_usd=0.0,
            estimated_minutes=15,
            prerequisites_ru=(
                "Проверить SHA-256 манифест весов PP-LCNet и E2E с живым proxy",
            ),
            drop_reason_ru=None,
            return_trigger_ru="Готово к выкладке на предбоевой стенд по команде владельца.",
        ),
        BacklogItem(
            backlog_id="bl-p2-bitwarden-w4-vault-integration",
            priority="P2",
            track=ModelTrack.SECRETS_BITWARDEN,
            role=ModelRole.CLASSIFIER,
            status=BacklogStatus.QUEUED,
            title_ru="Подключить Zero-Secret импорт Bitwarden, HIBP и WAL-ротацию в основной контур",
            user_benefit_ru=(
                "Позволяет безопасно проверять и ротировать пароли пользователя без риска их утечки на диск или в сеть"
            ),
            hypothesis_ru=(
                "Готовый модуль bitwarden-lab уже прошёл 13/13 fail-closed HIBP, 14/14 WAL-сбоев и 0/0/0 утечек"
            ),
            recommended_backend=ComputeBackend.VINT_CPU,
            estimated_cu=0.0,
            estimated_usd=0.0,
            estimated_minutes=25,
            prerequisites_ru=(
                "Провести ревью владельцем и открыть отдельный PR в основной workspace",
            ),
            drop_reason_ru=None,
            return_trigger_ru="Выполнить после завершения приоритетных задач P0 и P1.",
        ),
        BacklogItem(
            backlog_id="bl-p2-multilingual-republic-ocr-eval",
            priority="P2",
            track=ModelTrack.VISUAL_OCR,
            role=ModelRole.OCR_VISUAL,
            status=BacklogStatus.QUEUED,
            title_ru="Добавить синтетические сканы с буквами республик РФ в проверку Visual-Lab",
            user_benefit_ru=(
                "Снижает риск пропусков ФИО на национальных документах Татарстана, Башкортостана, Якутии и др."
            ),
            hypothesis_ru=(
                "Связка OCR + CanonView P1 сохранит 0 утечек на сканах с расширенной кириллицей"
            ),
            recommended_backend=ComputeBackend.VINT_CPU,
            estimated_cu=0.0,
            estimated_usd=0.0,
            estimated_minutes=30,
            prerequisites_ru=(
                "Подготовить синтетические сканы без реальных ПДн",
                "Перенести CanonView P1 в общий модуль нормализации",
            ),
            drop_reason_ru=None,
            return_trigger_ru="Запустить после переноса CanonView и вывода Axis D в предбоевой стенд.",
        ),
        BacklogItem(
            backlog_id="bl-p2-phase2-10l-teacher-biocrf",
            priority="P2",
            track=ModelTrack.GATE2_152FZ,
            role=ModelRole.TEACHER,
            status=BacklogStatus.QUEUED,
            title_ru="Фаза 2: урезанный учитель 10..12 слоёв (~89M) + BIO-CRF для пробития потолка p95 <= 45 мс",
            user_benefit_ru=(
                "Снизит пиковую память Gate 2 до 320..360 MiB и ускорит обработку сложных документов вдвое на Broadwell CPU"
            ),
            hypothesis_ru=(
                "22-слойный RuModernBERT-base упирается в физический пол 45.5 мс на Broadwell; "
                "дистилляция в 10..12 слоёв с BIO-CRF (121 параметр) удержит 0 утечек при p95 38..52 мс"
            ),
            recommended_backend=ComputeBackend.COLAB_L4,
            estimated_cu=6.0,
            estimated_usd=0.35,
            estimated_minutes=75,
            prerequisites_ru=(
                "Завершить релиз Волны 6 (Student V7c+L05/L07 + CanonView + чистый корпус Zero-CoT)",
                "Иметь проверенного FP32 учителя с 0 утечек на E3 #36 и E4_152 #26",
            ),
            drop_reason_ru=None,
            return_trigger_ru="Запустить в Фазе 2 после стабилизации релизной ветки Волны 6.",
        ),
        BacklogItem(
            backlog_id="bl-drop-generative-llm-cpu-gate2",
            priority="ARCHIVED",
            track=ModelTrack.GATE2_152FZ,
            role=ModelRole.DUAL_CASCADE,
            status=BacklogStatus.DROPPED,
            title_ru="Архив (PR #14): генеративные LLM на CPU Vint для Gate 2 и Bitwarden (Qwen3.5-0.8B/2B, Muse 30B)",
            user_benefit_ru="Непригодны для онлайн-прокси на CPU без GPU: нарушают SLA скорости и лимит памяти в 2..4 раза",
            hypothesis_ru="Компактные генеративные модели 0.8B..2B могли бы рассуждать в серой зоне и сортировать хранилище",
            recommended_backend=ComputeBackend.VINT_CPU,
            estimated_cu=0.0,
            estimated_usd=0.0,
            estimated_minutes=0,
            prerequisites_ru=(),
            drop_reason_ru=(
                "Измерено в R1/R2 (реестр PR #14 A1..A6): Qwen3.5-0.8B дал p95=3578 мс (лимит 1500 мс), "
                "11/35 утечек, 930..1037 MiB RSS и 0/9 закрытых блоков; Qwen3.5-2B провалил 48/48 (p95=6916 мс, "
                "20/35 утечек, 2.1 GiB RSS); в Bitwarden проиграли Rust в 900000 раз (64..99 с против 0.071 мс)"
            ),
            return_trigger_ru=(
                "Вернуться только при появлении выделенного GPU (>= 6..24 GiB VRAM) или отдельного офлайн-продукта "
                "без ограничений 1500 мс и 512 MiB"
            ),
        ),
        BacklogItem(
            backlog_id="bl-drop-heavy-weak-encoders",
            priority="ARCHIVED",
            track=ModelTrack.GATE2_152FZ,
            role=ModelRole.TEACHER,
            status=BacklogStatus.DROPPED,
            title_ru="Архив (PR #14): тяжёлые и слабые энкодеры (rubert-tiny2, mmBERT, mDeBERTa, GLiNER2.5, OEG)",
            user_benefit_ru="Либо превышают лимит 512 MiB в 2..3 раза, либо пропускают десятки утечек 152-ФЗ",
            hypothesis_ru="Сторонние открытые NER/PII энкодеры могли бы заменить или дополнить RuModernBERT",
            recommended_backend=ComputeBackend.VINT_CPU,
            estimated_cu=0.0,
            estimated_usd=0.0,
            estimated_minutes=0,
            prerequisites_ru=(),
            drop_reason_ru=(
                "Измерено в R1..R5 (реестр PR #14 B1..B6): GLiNER2.5 занял 1545 MiB (17/91 E2, 53/340 E3); "
                "mmBERT-base 981..1064 MiB; mDeBERTa+mmBERT 1.70 GiB и 85.3% полных блоков; "
                "rubert-tiny2 дал 42/91 E2; OEG-pii-ru-lite дал 47/340 E3 и лишь 2/35 в серой зоне"
            ),
            return_trigger_ru=(
                "Для mmBERT: массовый некириллический трафик и RAM >= 1.2 GiB. "
                "Для GLiNER: появление русского ModernBERT-бэкбона <= 500 MiB под динамические пользовательские схемы"
            ),
        ),
        BacklogItem(
            backlog_id="bl-drop-static-qdq-and-qat",
            priority="ARCHIVED",
            track=ModelTrack.GATE2_152FZ,
            role=ModelRole.STUDENT,
            status=BacklogStatus.DROPPED,
            title_ru="Архив (PR #14): Static INT8 QDQ, reduce_range=False на AVX2 и GeGLU QAT",
            user_benefit_ru="Ухудшают точность, скорость и память на процессоре Broadwell без VNNI",
            hypothesis_ru="Статическая квантизация QDQ или штрафы QAT могли бы сжать ONNX сильнее Dynamic INT8",
            recommended_backend=ComputeBackend.VINT_CPU,
            estimated_cu=0.0,
            estimated_usd=0.0,
            estimated_minutes=0,
            prerequisites_ru=(),
            drop_reason_ru=(
                "Измерено в R3..Wave 5 (реестр PR #14 C2..C4): QDQ дал 581 сбой токенов на Small, "
                "28.1% ошибок риска, p95=950.9 мс и 921.9 MiB RSS; reduce_range=False переполнил vpmaddubsw "
                "(119 -> 288 ошибок); GeGLU QAT испортил FP32 на 250..301 токене против 0 дрейфа у SmoothQuant V7c"
            ),
            return_trigger_ru=(
                "Для QDQ/reduce_range=False: переезд на CPU с AVX-512 VNNI/AMX или ARM64 i8mm. "
                "Для QAT: только при переходе на сверхнизкую разрядность INT4 / W4A8"
            ),
        ),
        BacklogItem(
            backlog_id="bl-drop-full-fp32-teacher",
            priority="ARCHIVED",
            track=ModelTrack.GATE2_152FZ,
            role=ModelRole.TEACHER,
            status=BacklogStatus.DROPPED,
            title_ru="Архив: полный FP32 учитель ONNX (569 MiB / 1550 MiB RSS)",
            user_benefit_ru="Не подходит для локального контура из-за трёхкратного перерасхода памяти",
            hypothesis_ru="Отказ от квантизации учителя мог бы убрать все искажения сжатия сразу",
            recommended_backend=ComputeBackend.VINT_CPU,
            estimated_cu=0.0,
            estimated_usd=0.0,
            estimated_minutes=0,
            prerequisites_ru=(),
            drop_reason_ru=(
                "Весит 568.99 MiB на диске и требует 1550.4 MiB пиковой памяти VmHWM (в 3 раза выше лимита 512 MiB), "
                "при этом всё равно допускает утечки E3 #36 (2/340) и E4_152 #26 (1/160). "
                "Selective INT8 V3 даёт те же 0/108 на ood_cal-pairs за 163.28 MiB"
            ),
            return_trigger_ru=(
                "Вернуться только если лимит RAM сервера вырастет выше 2048 MiB, "
                "а новый учитель в FP32 пройдёт все гейты и одновременно сломается при Selective INT8 V3"
            ),
        ),
        BacklogItem(
            backlog_id="bl-drop-naive-full-delete-non-name-suffixes",
            priority="ARCHIVED",
            track=ModelTrack.GATE2_152FZ,
            role=ModelRole.DUAL_CASCADE,
            status=BacklogStatus.DROPPED,
            title_ru="Архив: наивное полное удаление всех 68 правил NON_NAME_SUFFIXES",
            user_benefit_ru="Ухудшает опыт пользователя из-за резкого роста ложных блокировок деловых текстов",
            hypothesis_ru="Полное удаление списка суффиксов могло бы закрыть пропуски неславянских фамилий проще",
            recommended_backend=ComputeBackend.VINT_CPU,
            estimated_cu=0.0,
            estimated_usd=0.0,
            estimated_minutes=0,
            prerequisites_ru=(),
            drop_reason_ru=(
                "Опровергнуто в Тесте 2: полное удаление поднимает ood_cal FP с 15.00% до 21.03% (+35 FP), "
                "роняет FastSafe с 56.55% до 51.38%, ухудшает public4 FastSafe (271 -> 228) и даёт +1 утечку на E4_152. "
                "Точечное правило B_surgical закрывает те же -48 утечек при FastSafe 79.66% и FP 2.59%"
            ),
            return_trigger_ru=(
                "Вернуться только если новый энкодер полностью заменит эвристику суффиксов NameScanState "
                "и удержит ood_cal FP < 3% и FastSafe >= 80% без таблицы суффиксов"
            ),
        ),
        BacklogItem(
            backlog_id="bl-drop-cot-enabled-deepseek-synthesis",
            priority="ARCHIVED",
            track=ModelTrack.DATA_DISTILLATION,
            role=ModelRole.SYNTH_PIPELINE,
            status=BacklogStatus.DROPPED,
            title_ru="Архив: синтез датасетов через DeepSeek с включённым CoT",
            user_benefit_ru="Невыгоден по деньгам и скорости и создаёт лишний риск утечки цепочек рассуждений",
            hypothesis_ru="Включённый режим рассуждений CoT мог бы повышать качество сложных контрфактных пар",
            recommended_backend=ComputeBackend.VINT_CPU,
            estimated_cu=0.0,
            estimated_usd=0.0,
            estimated_minutes=0,
            prerequisites_ru=(),
            drop_reason_ru=(
                "Опровергнуто в Тесте 3b: CoT сжигал 93.44% выходных токенов (805477 токенов) и 83.55% бюджета, "
                "обходился в 6.04 раза дороже ($0.6259 против $0.1037 за 1000 троек) и в 17.48 раза медленнее Zero-CoT"
            ),
            return_trigger_ru=(
                "Вернуться только если для новой сложной страты выход Zero-CoT B=8 упадёт ниже 70% "
                "или семантический брак превысит 15% после правки промпта, строго при 0 сохранённых CoT токенов"
            ),
        ),
    ]


def seed_store(
    store: FactoryStore,
    *,
    initial_quota: ColabQuotaSnapshot | None = None,
) -> dict[str, int]:
    """Atomically upsert history, backlog and the optional quota snapshot."""
    store.initialize()
    experiments = build_seeded_experiments()
    backlog_items = build_seeded_backlog()
    return store.seed_atomic(experiments, backlog_items, initial_quota=initial_quota)


def _sync_markdown(
    store: FactoryStore,
    repo_root: Path,
    synced_at_utc: str,
    *,
    source_name: str,
    relative_path: str,
) -> dict[str, Any]:
    """Record the exact byte digest and structural counts, never source text."""
    resolved = assert_path_allowed_for_read(repo_root / relative_path, [repo_root])
    summary: dict[str, Any] = {"source_name": source_name, "synced_at_utc": synced_at_utc}
    if not resolved.is_file():
        status = "unavailable"
        detail = "Файл отчёта отсутствует или не является обычным файлом."
    else:
        with resolved.open("rb") as stream:
            raw = stream.read(_MAX_READONLY_SCAN_BYTES + 1)
        if len(raw) > _MAX_READONLY_SCAN_BYTES:
            status = "unavailable"
            detail = "Размер отчёта превышает лимит проверки."
        else:
            text = raw.decode("utf-8")
            assert_clean_text(text, location=source_name)
            lines = text.splitlines()
            summary["lines"] = len(lines)
            summary["headings"] = sum(line.lstrip().startswith("#") for line in lines)
            if relative_path == _LEDGER:
                for label in ("DROP", "KEEP", "PUSH"):
                    summary[f"{label.lower()}_rows"] = sum(f"| `{label}`" in line for line in lines)
            summary["sha256"] = hashlib.sha256(raw).hexdigest()
            status = "synced"
            detail = ", ".join(
                f"{key}={value}" for key, value in summary.items()
                if key not in ("source_name", "synced_at_utc")
            )
    store.record_sync_status(source_name, status, detail, synced_at_utc)
    return {**summary, "status": status, "detail": detail}


def _sync_wave6_dir(
    store: FactoryStore,
    repo_root: Path,
    synced_at_utc: str,
) -> dict[str, Any]:
    source_name = "wave6_ml"
    target = repo_root / ".broxy" / "wave6-ml"
    resolved = assert_path_allowed_for_read(target, [repo_root])
    if not resolved.exists():
        detail = "External .broxy/wave6-ml directory not present in this worktree (read-only check)."
        store.record_sync_status(source_name, "unavailable", detail, synced_at_utc)
        return {
            "source_name": source_name,
            "status": "unavailable",
            "detail": detail,
            "synced_at_utc": synced_at_utc,
        }
    if not resolved.is_dir():
        detail = "External .broxy/wave6-ml path exists but is not a directory."
        store.record_sync_status(source_name, "unavailable", detail, synced_at_utc)
        return {
            "source_name": source_name,
            "status": "unavailable",
            "detail": detail,
            "synced_at_utc": synced_at_utc,
        }
    file_count = 0
    report_count = 0
    for entry in sorted(resolved.iterdir(), key=lambda item: item.name):
        entry_resolved = assert_path_allowed_for_read(entry, [resolved])
        if entry_resolved.is_file():
            file_count += 1
            if entry_resolved.suffix.lower() in (".md", ".json"):
                report_count += 1
                raw = entry_resolved.read_bytes()
                if len(raw) <= _MAX_READONLY_SCAN_BYTES:
                    assert_clean_text(
                        raw.decode("utf-8"),
                        location=f"{source_name}:{entry_resolved.name}",
                    )
    detail = f"Read-only wave6-ml synced: files={file_count}, reports={report_count}"
    store.record_sync_status(source_name, "synced", detail, synced_at_utc)
    return {
        "source_name": source_name,
        "status": "synced",
        "detail": detail,
        "synced_at_utc": synced_at_utc,
        "files": file_count,
        "reports": report_count,
    }


def sync_external_sources(
    store: FactoryStore,
    repo_root: Path,
    *,
    synced_at_utc: str,
) -> dict[str, Any]:
    """Prefer checked-in reports. Support legacy Wave 6 directories when absent."""
    root = Path(repo_root)
    ledger = _sync_markdown(
        store, root, synced_at_utc, source_name="model_experiments_ledger", relative_path=_LEDGER,
    )
    wave_path = assert_path_allowed_for_read(root / _WAVE6C_REPORT, [root])
    if wave_path.exists():
        wave = _sync_markdown(
            store, root, synced_at_utc, source_name="wave6_ml", relative_path=_WAVE6C_REPORT,
        )
    else:
        wave = _sync_wave6_dir(store, root, synced_at_utc)
    return {"model_experiments_ledger": ledger, "wave6_ml": wave}

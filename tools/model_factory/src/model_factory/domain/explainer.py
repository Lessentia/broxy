"""Pure Sans-I/O plain-Russian card generator and style/privacy linter.

Follows the `plain` style contract strictly:
- Short clear Russian sentences without em-dashes or bureaucratic filler.
- Key technical terms paired in `RU / EN` form.
- Explicit `Что это даёт пользователю Broxy: ...` benefit in Section 1.
- Zero-Trace privacy validation via `privacy_guard.scan_payload`.
- Zero `assert` statements and zero I/O.
"""

from __future__ import annotations

import re
from typing import Mapping

from model_factory.domain.privacy_guard import scan_payload
from model_factory.domain.types import (
    ComputeBackend,
    ExperimentRecord,
    FailureRootCause,
    ModelRole,
    ModelTrack,
    PlainCard,
    Verdict,
)


EM_DASH = "\u2014"
USER_BENEFIT_MARKER = "Что это даёт пользователю Broxy"
_RU_EN_PAIR_RE = re.compile(
    r"[А-Яа-яЁё][А-Яа-яЁё0-9\s-]{1,48}\s/\s[A-Za-z][A-Za-z0-9_.\s-]{1,48}"
)

_VERDICT_BADGE_RU: Mapping[Verdict, str] = {
    Verdict.BASELINE_CHAMPION: "Текущий чемпион в работе (базовая линия / baseline)",
    Verdict.PROMOTE_CANDIDATE: "Готово к проверке на выкладку (кандидат / promote candidate)",
    Verdict.HOLD: "Оставили чемпиона (удержание / hold)",
    Verdict.DROP: "Гипотеза закрыта (отказ / drop)",
}

_TRACK_DESC_RU: Mapping[ModelTrack, str] = {
    ModelTrack.GATE2_152FZ: (
        "нейросетевой фильтр персональных данных по 152-ФЗ "
        "(контур Gate 2 / neural PII filter)"
    ),
    ModelTrack.SECRETS_BITWARDEN: (
        "локальный модуль защиты паролей и секретов "
        "(хранилище секретов / Bitwarden Vault + HIBP)"
    ),
    ModelTrack.VISUAL_OCR: (
        "визуальный фильтр сканов, фото и PDF "
        "(оптическое распознавание / Visual OCR + CDR)"
    ),
    ModelTrack.DATA_DISTILLATION: (
        "конвейер генерации обучающих примеров "
        "(дистилляция знаний / knowledge distillation)"
    ),
}

_ROLE_DESC_RU: Mapping[ModelRole, str] = {
    ModelRole.STUDENT: "быстрая малая модель (студент / student)",
    ModelRole.TEACHER: "точная тяжёлая модель (учитель / teacher)",
    ModelRole.DUAL_CASCADE: "двухступенчатый каскад моделей (каскад / dual cascade)",
    ModelRole.CLASSIFIER: "детерминированный защитный модуль (классификатор / crypto guard)",
    ModelRole.OCR_VISUAL: "конвейер распознавания изображений и PDF (визуальный конвейер / visual OCR)",
    ModelRole.SYNTH_PIPELINE: "конвейер синтетических троек (генератор данных / synthetic pipeline)",
}

_BACKEND_LABEL_RU: Mapping[ComputeBackend, str] = {
    ComputeBackend.VINT_CPU: "CPU Vint",
    ComputeBackend.COLAB_T4: "Colab T4",
    ComputeBackend.COLAB_L4: "Colab L4",
    ComputeBackend.COLAB_A100: "Colab A100",
}

_CAUSE_EXPLAIN_RU: Mapping[FailureRootCause, str] = {
    FailureRootCause.NONE: "критичных стен не выявлено (успех / NONE)",
    FailureRootCause.DATA_WALL: (
        "не хватило нужных примеров и контрфактных пар в датасете "
        "(стена данных / DATA_WALL)"
    ),
    FailureRootCause.QUANTIZATION_WALL: (
        "потеря точности после сжатия весов "
        "(квантизация / quantization, QUANTIZATION_WALL)"
    ),
    FailureRootCause.ARCHITECTURE_WALL: (
        "упор в устройство самой модели "
        "(ограничение архитектуры / ARCHITECTURE_WALL)"
    ),
    FailureRootCause.HYPERPARAM_WALL: (
        "настройки обучения не дали пройти пороги качества "
        "(гиперпараметры / HYPERPARAM_WALL)"
    ),
    FailureRootCause.CALIBRATION_WALL: (
        "сдвиг порогов принятия решения при калибровке "
        "(калибровка / CALIBRATION_WALL)"
    ),
    FailureRootCause.INFRA_ABORT: (
        "остановка или сбой внешней среды запуска "
        "(сбой инфраструктуры / INFRA_ABORT)"
    ),
    FailureRootCause.UNKNOWN: (
        "причина требует отдельного разбора "
        "(неизвестная причина / UNKNOWN)"
    ),
}


def sanitize_plain_ru(text: str) -> str:
    """Remove em-dashes and normalize whitespace for clean plain-Russian text."""
    cleaned = text.replace(f" {EM_DASH} ", ": ").replace(EM_DASH, "-")
    cleaned = re.sub(r"[ \t]+", " ", cleaned).strip()
    return cleaned


def _format_duration_ru(seconds: float) -> str:
    if seconds <= 0.0:
        return "не зафиксирована (промежуточный или статический этап)"
    if seconds < 60.0:
        return f"{seconds:.1f} сек"
    total_sec = int(round(seconds))
    hours, rem = divmod(total_sec, 3600)
    minutes, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours} ч {minutes} мин {secs} сек"
    if secs == 0:
        return f"{minutes} мин"
    return f"{minutes} мин {secs} сек"


def _format_usd(amount: float) -> str:
    if amount <= 0.0:
        return "$0.00"
    if amount < 0.01:
        return f"${amount:.6f}"
    return f"${amount:.4f}"


def _format_key_params(params: Mapping[str, object]) -> str:
    if not params:
        return "базовые параметры по умолчанию"
    parts: list[str] = []
    for key in sorted(params.keys()):
        value = params[key]
        if isinstance(value, (list, tuple)):
            rendered = ", ".join(str(item) for item in value[:4])
            if len(value) > 4:
                rendered = f"{rendered}, ..."
            parts.append(f"{key}=[{rendered}]")
        else:
            parts.append(f"{key}={value}")
    return sanitize_plain_ru("; ".join(parts[:8]))


def _build_section_1(record: ExperimentRecord) -> str:
    track_desc = _TRACK_DESC_RU[record.track]
    role_desc = _ROLE_DESC_RU[record.role]
    benefit = sanitize_plain_ru(record.user_value_ru).rstrip(".")
    return (
        f"Это {role_desc} для направления: {track_desc}. "
        f"Система работает локально и не выпускает лишнее наружу. "
        f"{USER_BENEFIT_MARKER}: {benefit}."
    )


def _build_section_2(record: ExperimentRecord) -> str:
    ref_eval = record.baseline_eval if record.baseline_eval is not None else record.candidate_eval
    lines: list[str] = [f"Исходное состояние: {sanitize_plain_ru(record.before_summary_ru).rstrip('.')}."]
    metrics_bits: list[str] = []
    if ref_eval.model_size_mib > 0.0:
        metrics_bits.append(f"размер модели {ref_eval.model_size_mib:.3f} MiB")
    if ref_eval.vmhwm_mib > 0.0:
        metrics_bits.append(f"пиковая память / VmHWM {ref_eval.vmhwm_mib:.1f} MiB")
    if ref_eval.latency_p50_ms is not None and ref_eval.latency_p95_ms is not None:
        metrics_bits.append(
            f"задержка / latency p50={ref_eval.latency_p50_ms:.2f} мс, "
            f"p95={ref_eval.latency_p95_ms:.2f} мс"
        )
    elif ref_eval.latency_p50_ms is not None:
        metrics_bits.append(f"задержка / latency p50={ref_eval.latency_p50_ms:.2f} мс")
    if ref_eval.canary_recall_leaks is not None:
        metrics_bits.append(
            f"пропуск утечки / recall leak = {ref_eval.canary_recall_leaks}"
        )
    if ref_eval.canary_clean_fp is not None:
        metrics_bits.append(
            f"ложное срабатывание / false positive = {ref_eval.canary_clean_fp}"
        )
    if ref_eval.canary_clean_fast_exit_rate is not None:
        pct = ref_eval.canary_clean_fast_exit_rate * 100.0
        metrics_bits.append(f"быстрый выход / fast-exit = {pct:.2f}%")
    if metrics_bits:
        lines.append("Опорные цифры до старта: " + ", ".join(metrics_bits) + ".")
    else:
        lines.append(
            "Опорные метрики до старта зафиксированы по пропускам утечек "
            "(пропуск утечки / recall leak) и ложным срабатываниям "
            "(ложное срабатывание / false positive) из базового отчёта."
        )
    if ref_eval.slice_deficits:
        weak = "; ".join(
            f"{sanitize_plain_ru(item.description_ru)} ({item.missed_count}/{item.total_count})"
            for item in ref_eval.slice_deficits[:3]
        )
        lines.append(f"Главные слабые места до старта: {weak}.")
    return " ".join(lines)


def _build_section_3(record: ExperimentRecord) -> str:
    ds = record.dataset
    sources_text = ", ".join(sanitize_plain_ru(src) for src in ds.sources) if ds.sources else "синтетический набор"
    licenses_text = ", ".join(sanitize_plain_ru(lic) for lic in ds.licenses) if ds.licenses else "разрешённые открытые лицензии"
    sha_note = f" Контрольная сумма / SHA-256: {ds.sha256[:12]}." if ds.sha256 else ""
    volume_text = (
        f"{ds.row_count} записей"
        if ds.row_count > 0
        else "не зафиксирован в промежуточном отчёте"
    )
    return (
        f"Набор данных: {sanitize_plain_ru(ds.name)}. "
        f"Источники: {sources_text}. "
        f"Зелёные лицензии / green licenses: {licenses_text}. "
        f"Объём: {volume_text} (контрфактные пары / counterfactual pairs и контрольные срезы). "
        f"Дедупликация и чистота: {sanitize_plain_ru(ds.dedup_summary_ru).rstrip('.')}. "
        f"Пересечение с тестом / leak overlap = {ds.leak_overlaps}. "
        f"Реальные персональные данные / real PII = {ds.real_pii_count}.{sha_note}"
    )


def _build_section_4(record: ExperimentRecord) -> str:
    tr = record.training
    backend_short = _BACKEND_LABEL_RU[tr.backend]
    duration_text = _format_duration_ru(tr.duration_seconds)
    params_text = _format_key_params(tr.key_params)
    text = (
        f"Железо: {backend_short} ({sanitize_plain_ru(tr.hardware_label)}). "
        f"Длительность: {duration_text}. "
        f"Расход вычислений / CU: {tr.cu_spent:.2f} CU. "
        f"Метод: {sanitize_plain_ru(tr.method_ru).rstrip('.')}. "
        f"Ключевые параметры: {params_text}."
    )
    proof = record.candidate_eval.export_proof
    if proof is not None:
        quant_bits = [
            f"метод {sanitize_plain_ru(proof.method)}",
            f"размер {proof.model_size_mib:.3f} MiB",
            f"per_channel={proof.per_channel}",
            f"reduce_range={proof.reduce_range}",
        ]
        if proof.matmul_int_count is not None:
            quant_bits.append(f"MatMulInteger={proof.matmul_int_count}")
        if proof.val_token_flips is not None and proof.val_tokens_total is not None:
            quant_bits.append(f"перевороты токенов {proof.val_token_flips}/{proof.val_tokens_total}")
        text += " Квантизация / quantization: " + ", ".join(quant_bits) + "."
    return text


def _build_section_5(record: ExperimentRecord) -> str:
    dist = record.distillation
    cost_str = _format_usd(dist.cost_usd)
    if dist.used:
        return (
            f"Дистилляция знаний / knowledge distillation через {sanitize_plain_ru(dist.provider)} "
            f"({sanitize_plain_ru(dist.mode)}) использовалась. "
            f"Зачем: {sanitize_plain_ru(dist.why_ru).rstrip('.')}. "
            f"Точный расход API: {cost_str}. "
            f"Сохранённые токены рассуждений / CoT tokens = {dist.reasoning_tokens_saved}. "
            f"Эффект до -> после: {sanitize_plain_ru(dist.gain_before_after_ru).rstrip('.')}."
        )
    return (
        f"Дистилляция знаний / knowledge distillation через DeepSeek в этом запуске не применялась. "
        f"Почему нет: {sanitize_plain_ru(dist.why_ru).rstrip('.')}. "
        f"Расход API: {cost_str}. "
        f"Сохранённые токены рассуждений / CoT tokens = {dist.reasoning_tokens_saved}. "
        f"Итог без API: {sanitize_plain_ru(dist.gain_before_after_ru).rstrip('.')}."
    )


def _build_section_6(record: ExperimentRecord) -> str:
    ver = record.verification
    badge = _VERDICT_BADGE_RU[record.verdict]
    primary_ru = _CAUSE_EXPLAIN_RU[record.primary_cause]
    contrib_parts = [_CAUSE_EXPLAIN_RU[item] for item in record.contributing_causes]
    contrib_text = (
        f" Сопутствующие факторы: {'; '.join(contrib_parts)}."
        if contrib_parts
        else ""
    )
    cand = record.candidate_eval
    cand_bits: list[str] = []
    if cand.model_size_mib > 0.0:
        cand_bits.append(f"размер {cand.model_size_mib:.3f} MiB")
    if cand.vmhwm_mib > 0.0:
        cand_bits.append(f"пиковая память / VmHWM {cand.vmhwm_mib:.1f} MiB")
    if cand.canary_recall_leaks is not None:
        cand_bits.append(f"пропуск утечки / recall leak = {cand.canary_recall_leaks}")
    if cand.canary_clean_fast_exit_rate is not None:
        cand_bits.append(
            f"быстрый выход / fast-exit = {cand.canary_clean_fast_exit_rate * 100.0:.2f}%"
        )
    cand_line = f" Итоговые замеры: {', '.join(cand_bits)}." if cand_bits else ""
    lessons_text = (
        " Главные уроки: "
        + " ".join(
            f"{idx}. {sanitize_plain_ru(lesson).rstrip('.')}."
            for idx, lesson in enumerate(ver.lessons_ru, start=1)
        )
        if ver.lessons_ru
        else ""
    )
    trigger = sanitize_plain_ru(ver.return_trigger_ru).rstrip(".")
    return (
        f"Решение: {badge}. "
        f"Что получилось: {sanitize_plain_ru(record.after_summary_ru).rstrip('.')}. "
        f"Разбор: {sanitize_plain_ru(ver.summary_ru).rstrip('.')}.{cand_line} "
        f"Корневая причина: {primary_ru}.{contrib_text}{lessons_text} "
        f"Когда есть смысл вернуться: {trigger}."
    )


def lint_plain_card(card: PlainCard) -> tuple[bool, tuple[str, ...]]:
    """Verify PlainCard follows plain-Russian style rules and Zero-Trace privacy rules."""
    warnings: list[str] = []

    required_fields: tuple[tuple[str, str], ...] = (
        ("title_ru", card.title_ru),
        ("verdict_badge_ru", card.verdict_badge_ru),
        ("user_benefit_ru", card.user_benefit_ru),
        ("section_1_model_role_ru", card.section_1_model_role_ru),
        ("section_2_before_state_ru", card.section_2_before_state_ru),
        ("section_3_dataset_ru", card.section_3_dataset_ru),
        ("section_4_training_ru", card.section_4_training_ru),
        ("section_5_distillation_ru", card.section_5_distillation_ru),
        ("section_6_result_explainer_ru", card.section_6_result_explainer_ru),
        ("return_trigger_ru", card.return_trigger_ru),
        ("next_step_ru", card.next_step_ru),
    )

    for field_name, value in required_fields:
        if not value or not value.strip():
            warnings.append(f"empty_field:{field_name}")
        if EM_DASH in value:
            warnings.append(f"em_dash_found:{field_name}")

    for idx, lesson in enumerate(card.lessons_ru):
        if not lesson.strip():
            warnings.append(f"empty_lesson:{idx}")
        if EM_DASH in lesson:
            warnings.append(f"em_dash_found:lessons_ru[{idx}]")

    if USER_BENEFIT_MARKER not in card.section_1_model_role_ru:
        warnings.append("missing_user_benefit_marker")

    combined_sections = "\n".join(
        (
            card.section_1_model_role_ru,
            card.section_2_before_state_ru,
            card.section_3_dataset_ru,
            card.section_4_training_ru,
            card.section_5_distillation_ru,
            card.section_6_result_explainer_ru,
        )
    )
    if _RU_EN_PAIR_RE.search(combined_sections) is None:
        warnings.append("missing_ru_en_term_pair")

    payload = card.to_dict()
    findings = scan_payload(payload, location=f"plain_card:{card.experiment_id}")
    for finding in findings:
        warnings.append(f"privacy_violation:{finding.code}:{finding.location}")

    return (len(warnings) == 0, tuple(warnings))


def build_plain_card(record: ExperimentRecord) -> PlainCard:
    """Generate and lint all 6 owner sections for an ExperimentRecord."""
    ver = record.verification
    lessons_clean = tuple(sanitize_plain_ru(item) for item in ver.lessons_ru)
    draft = PlainCard(
        experiment_id=record.experiment_id,
        title_ru=sanitize_plain_ru(record.name_ru),
        verdict_badge_ru=_VERDICT_BADGE_RU[record.verdict],
        user_benefit_ru=sanitize_plain_ru(record.user_value_ru),
        section_1_model_role_ru=_build_section_1(record),
        section_2_before_state_ru=_build_section_2(record),
        section_3_dataset_ru=_build_section_3(record),
        section_4_training_ru=_build_section_4(record),
        section_5_distillation_ru=_build_section_5(record),
        section_6_result_explainer_ru=_build_section_6(record),
        lessons_ru=lessons_clean,
        return_trigger_ru=sanitize_plain_ru(ver.return_trigger_ru),
        next_step_ru=sanitize_plain_ru(ver.next_action_detail_ru),
        style_lint_passed=False,
        style_lint_warnings=(),
    )
    passed, warnings = lint_plain_card(draft)
    return PlainCard(
        experiment_id=draft.experiment_id,
        title_ru=draft.title_ru,
        verdict_badge_ru=draft.verdict_badge_ru,
        user_benefit_ru=draft.user_benefit_ru,
        section_1_model_role_ru=draft.section_1_model_role_ru,
        section_2_before_state_ru=draft.section_2_before_state_ru,
        section_3_dataset_ru=draft.section_3_dataset_ru,
        section_4_training_ru=draft.section_4_training_ru,
        section_5_distillation_ru=draft.section_5_distillation_ru,
        section_6_result_explainer_ru=draft.section_6_result_explainer_ru,
        lessons_ru=draft.lessons_ru,
        return_trigger_ru=draft.return_trigger_ru,
        next_step_ru=draft.next_step_ru,
        style_lint_passed=passed,
        style_lint_warnings=warnings,
    )

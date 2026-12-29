"""Zero-CoT dataset specification and nightly budget policy builders (pure Sans-I/O).

Sole owner of ``ZeroCotDatasetSpec`` and ``NightlyBudgetPolicy`` construction and
budget estimation based on empirically measured Wave 5 Test 3b economics:
- Model: ``deepseek-flash`` with ``thinking_mode="disabled"``
- Zero persisted reasoning tokens and zero real PII allowed
- Yield: 87.5% (35 / 40 accepted triplets) at batch size B=8
- Cost: $0.1037 per 1,000 accepted triplets ($0.2074 per 2,000 accepted triplets)
"""

from __future__ import annotations

import math
from typing import Any, Sequence

from model_factory.domain.types import (
    NightlyBudgetPolicy,
    SliceDeficit,
    ValidationError,
    ZeroCotDatasetSpec,
    ZeroCotStratumTarget,
    require_float,
    require_int,
    require_str,
)


DEFAULT_ZEROCOT_MODEL: str = "deepseek-flash"
DEFAULT_BATCH_SIZE: int = 8
DEFAULT_EXPECTED_YIELD: float = 0.875
DEFAULT_USD_PER_1K_ACCEPTED: float = 0.1037
DEFAULT_GREEN_LICENSES: tuple[str, ...] = (
    "CC0-1.0 / synthetic-zero-pii",
    "Apache-2.0",
)

_PRIMARY_GREEN_LICENSE: str = DEFAULT_GREEN_LICENSES[0]
_TRIPLETS_PER_MISS_UNIT: int = 40

KNOWN_SLICE_PROMPT_FOCUS_RU: dict[str, str] = {
    "regional_clean": (
        "Чистые региональные тексты и обращения без ПДн (топонимы, названия областей, "
        "ведомств и организаций) для снижения ложных срабатываний (false positive / FP)"
    ),
    "icd10_plus_ref": (
        "Медицинские тексты с кодами МКБ-10 (ICD-10) и номерами направлений, карточек "
        "или лабораторных ссылок (reference ID), где нужно отличать ПДн от служебных кодов"
    ),
    "lowercase_non_slavic": (
        "Строчные (lowercase) неславянские ФИО и фамилии народов России и СНГ "
        "в неформальных сообщениях для закрытия пропусков ПДн (recall leaks)"
    ),
    "native_republic_clean": (
        "Чистые тексты с названиями национальных республик, топонимами и местными "
        "учреждениями без ПДн для снижения ложных тревог (clean FP)"
    ),
    "e3_36_possessive": (
        "Притяжательные формы от фамилий, имен и названий (possessive forms) "
        "в деловом и бытовом контексте для точного отделения ПДн от обычных определений"
    ),
    "e4_152_non_ul_address": (
        "Нестандартные адреса без префикса 'ул.' (non-ul addresses: проспекты, проезды, "
        "микрорайоны, кварталы, корпуса, сельские адреса) по требованиям 152-ФЗ"
    ),
    "business_numeric_clean": (
        "Чистые деловые и финансовые тексты с числовыми реквизитами (номера заказов, "
        "артикулы, счета-фактуры, КПП, ОГРН и суммы) без ПДн физлиц для снижения ложных тревог (clean FP)"
    ),
}

_KIND_LABEL_RU: dict[str, str] = {
    "recall_leak": "пропуски ПДн / recall leaks",
    "clean_fp": "ложные срабатывания / clean FP",
    "missed_fast_exit": "потеря быстрого выхода / missed fast-exit",
}


def _sanitize_plain_ru(text: str) -> str:
    """Replace em-dashes with commas/colons to keep Russian text cleanly formatted."""
    return text.replace("\u2014", ",").strip()


def _prompt_focus_for_slice(deficit: SliceDeficit) -> str:
    known = KNOWN_SLICE_PROMPT_FOCUS_RU.get(deficit.slice_id)
    if known is not None:
        return known
    kind_ru = _KIND_LABEL_RU.get(deficit.kind, deficit.kind)
    desc = _sanitize_plain_ru(deficit.description_ru)
    return (
        f"Синтетические Zero-PII триплеты для среза '{deficit.slice_id}' "
        f"(набор {deficit.suite_id}, тип проблемы: {kind_ru}): {desc}"
    )


def _aggregate_deficits(deficits: Sequence[SliceDeficit]) -> list[SliceDeficit]:
    if not isinstance(deficits, Sequence) or isinstance(deficits, (str, bytes)):
        raise ValidationError("deficits must be a sequence of SliceDeficit")
    if not deficits:
        raise ValidationError("deficits must be non-empty to build a ZeroCotDatasetSpec")

    order: list[str] = []
    grouped: dict[str, SliceDeficit] = {}
    for idx, item in enumerate(deficits):
        if not isinstance(item, SliceDeficit):
            raise ValidationError(f"deficits[{idx}] must be a SliceDeficit instance")
        if item.missed_count == 0:
            continue
        existing = grouped.get(item.slice_id)
        if existing is None:
            order.append(item.slice_id)
            grouped[item.slice_id] = item
        else:
            grouped[item.slice_id] = SliceDeficit(
                slice_id=existing.slice_id,
                suite_id=existing.suite_id,
                description_ru=existing.description_ru,
                missed_count=existing.missed_count + item.missed_count,
                total_count=existing.total_count + item.total_count,
                kind=existing.kind,
            )

    result = [grouped[slice_id] for slice_id in order]
    if not result:
        raise ValidationError("deficits must contain at least one slice with missed_count > 0")
    return result


def _usd_for_accepted(accepted_triplets: int, usd_per_1k: float = DEFAULT_USD_PER_1K_ACCEPTED) -> float:
    return round((accepted_triplets / 1000.0) * usd_per_1k, 6)


def _raw_and_calls(
    accepted_triplets: int,
    *,
    expected_yield: float = DEFAULT_EXPECTED_YIELD,
    batch_size: int = DEFAULT_BATCH_SIZE,
) -> tuple[int, int]:
    raw_triplets = math.ceil(accepted_triplets / expected_yield)
    batch_calls = math.ceil(raw_triplets / batch_size)
    return raw_triplets, batch_calls


def _initial_slice_target(
    deficit: SliceDeficit,
    *,
    min_triplets: int,
    max_triplets: int,
) -> int:
    by_count = deficit.missed_count * _TRIPLETS_PER_MISS_UNIT
    miss_rate = deficit.missed_count / deficit.total_count
    by_rate = int(round(miss_rate * max_triplets))
    raw_target = max(by_count, by_rate)
    if raw_target < min_triplets:
        return min_triplets
    if raw_target > max_triplets:
        return max_triplets
    return raw_target


def _scale_targets_to_budget(
    initial_targets: list[int],
    *,
    hard_usd_cap: float,
    usd_per_1k: float = DEFAULT_USD_PER_1K_ACCEPTED,
) -> list[int]:
    total_initial = sum(initial_targets)
    if _usd_for_accepted(total_initial, usd_per_1k) <= hard_usd_cap:
        return list(initial_targets)

    max_affordable = int(math.floor((hard_usd_cap * 1000.0) / usd_per_1k + 1e-9))
    while max_affordable > 0 and _usd_for_accepted(max_affordable, usd_per_1k) > hard_usd_cap:
        max_affordable -= 1

    if max_affordable < len(initial_targets):
        raise ValidationError(
            f"hard_usd_cap ({hard_usd_cap:.6f} USD) is too small to allocate at least "
            f"1 accepted triplet for each of {len(initial_targets)} slices"
        )

    scale = max_affordable / total_initial
    exact_floats = [target * scale for target in initial_targets]
    scaled = [max(1, int(math.floor(val))) for val in exact_floats]

    while sum(scaled) > max_affordable:
        largest_idx = max(range(len(scaled)), key=lambda i: (scaled[i], initial_targets[i]))
        if scaled[largest_idx] <= 1:
            raise ValidationError(
                f"hard_usd_cap ({hard_usd_cap:.6f} USD) cannot fit minimum slice allocation"
            )
        scaled[largest_idx] -= 1

    remainder = max_affordable - sum(scaled)
    if remainder > 0:
        ranked_indices = sorted(
            range(len(scaled)),
            key=lambda i: (exact_floats[i] - math.floor(exact_floats[i]), initial_targets[i]),
            reverse=True,
        )
        for offset in range(remainder):
            scaled[ranked_indices[offset % len(ranked_indices)]] += 1

    while sum(scaled) > 0 and _usd_for_accepted(sum(scaled), usd_per_1k) > hard_usd_cap:
        largest_idx = max(range(len(scaled)), key=lambda i: scaled[i])
        if scaled[largest_idx] <= 1:
            raise ValidationError(
                f"hard_usd_cap ({hard_usd_cap:.6f} USD) exceeded after minimum scaling"
            )
        scaled[largest_idx] -= 1

    return scaled


def build_zerocot_spec_from_deficits(
    experiment_id: str,
    deficits: Sequence[SliceDeficit],
    *,
    created_at_utc: str,
    hard_usd_cap: float = 0.50,
    min_triplets_per_slice: int = 200,
    max_triplets_per_slice: int = 800,
    safety_buffer_multiplier: float = 1.25,
) -> ZeroCotDatasetSpec:
    """Build a Zero-CoT DeepSeek dataset spec from measured evaluation slice deficits.

    Enforces:
    - Non-empty measured deficits with ``missed_count > 0``
    - ``thinking_mode="disabled"``, ``reasoning_tokens_persisted=0``, ``real_pii_allowed=False``
    - Green licenses only (``CC0-1.0 / synthetic-zero-pii``, ``Apache-2.0``)
    - ``estimated_total_usd <= hard_usd_cap`` (scales proportionally if needed, or raises)
    """
    clean_experiment_id = require_str(experiment_id, "experiment_id")
    clean_created_at = require_str(created_at_utc, "created_at_utc")
    cap_usd = require_float(hard_usd_cap, "hard_usd_cap", minimum=0.0)
    min_per_slice = require_int(min_triplets_per_slice, "min_triplets_per_slice", minimum=1)
    max_per_slice = require_int(max_triplets_per_slice, "max_triplets_per_slice", minimum=1)
    if max_per_slice < min_per_slice:
        raise ValidationError("max_triplets_per_slice must be >= min_triplets_per_slice")
    buffer_mult = require_float(safety_buffer_multiplier, "safety_buffer_multiplier", minimum=1.0)

    aggregated = _aggregate_deficits(deficits)
    initial_targets = [
        _initial_slice_target(item, min_triplets=min_per_slice, max_triplets=max_per_slice)
        for item in aggregated
    ]
    final_targets = _scale_targets_to_budget(
        initial_targets,
        hard_usd_cap=cap_usd,
        usd_per_1k=DEFAULT_USD_PER_1K_ACCEPTED,
    )

    strata: list[ZeroCotStratumTarget] = []
    for idx, (deficit, accepted) in enumerate(zip(aggregated, final_targets), start=1):
        raw_count, calls_b8 = _raw_and_calls(
            accepted,
            expected_yield=DEFAULT_EXPECTED_YIELD,
            batch_size=DEFAULT_BATCH_SIZE,
        )
        stratum_usd = _usd_for_accepted(accepted, DEFAULT_USD_PER_1K_ACCEPTED)
        strata.append(
            ZeroCotStratumTarget(
                stratum_id=f"zc_{idx:02d}_{deficit.slice_id}",
                source_slice_id=deficit.slice_id,
                target_accepted_triplets=accepted,
                target_raw_triplets=raw_count,
                batch_calls_b8=calls_b8,
                estimated_usd=stratum_usd,
                prompt_focus_ru=_prompt_focus_for_slice(deficit),
                green_license_source=_PRIMARY_GREEN_LICENSE,
            )
        )

    total_accepted = sum(item.target_accepted_triplets for item in strata)
    total_raw = sum(item.target_raw_triplets for item in strata)
    total_calls = sum(item.batch_calls_b8 for item in strata)
    estimated_total_usd = _usd_for_accepted(total_accepted, DEFAULT_USD_PER_1K_ACCEPTED)
    if estimated_total_usd > cap_usd:
        raise ValidationError(
            f"estimated_total_usd ({estimated_total_usd:.6f}) exceeds hard_usd_cap ({cap_usd:.6f})"
        )

    raw_per_call_reserve = (estimated_total_usd / total_calls) * buffer_mult
    per_call_reserve_usd = round(max(1e-6, raw_per_call_reserve), 6)
    if per_call_reserve_usd > cap_usd and cap_usd > 0.0:
        per_call_reserve_usd = round(cap_usd, 6)

    return ZeroCotDatasetSpec(
        spec_id=f"zerocot-{clean_experiment_id}",
        source_experiment_id=clean_experiment_id,
        created_at_utc=clean_created_at,
        model=DEFAULT_ZEROCOT_MODEL,
        batch_size=DEFAULT_BATCH_SIZE,
        thinking_mode="disabled",
        reasoning_tokens_persisted=0,
        real_pii_allowed=False,
        expected_yield_rate=DEFAULT_EXPECTED_YIELD,
        usd_per_1k_accepted=DEFAULT_USD_PER_1K_ACCEPTED,
        total_target_accepted_triplets=total_accepted,
        total_raw_triplets=total_raw,
        total_calls_b8=total_calls,
        estimated_total_usd=estimated_total_usd,
        hard_usd_cap=round(cap_usd, 6),
        per_call_reserve_usd=per_call_reserve_usd,
        targets=tuple(strata),
        green_licenses=DEFAULT_GREEN_LICENSES,
    )


def build_default_nightly_policy() -> NightlyBudgetPolicy:
    """Return the Step 1 default nightly policy (disabled, owner approval required)."""
    return NightlyBudgetPolicy(
        enabled=False,
        requires_owner_approval=True,
        step1_ready=True,
        step2_ready=False,
        step3_enabled=False,
        max_cu_per_day=8.0,
        max_usd_per_day=0.50,
        min_reserve_cu=25.0,
        typical_cycle_t4_cu=1.47,
        typical_cycle_l4_cu=3.62,
        typical_cycle_usd=0.2074,
        typical_cycle_accepted_triplets=2000,
    )


def estimate_nightly_cycle_budget(
    balance_cu: float,
    policy: NightlyBudgetPolicy,
) -> dict[str, Any]:
    """Estimate usable Colab CU and how many T4/L4 Zero-CoT cycles fit above the reserve."""
    cu_balance = require_float(balance_cu, "balance_cu", minimum=0.0)
    if not isinstance(policy, NightlyBudgetPolicy):
        raise ValidationError("policy must be a NightlyBudgetPolicy instance")

    min_reserve = require_float(policy.min_reserve_cu, "policy.min_reserve_cu", minimum=0.0)
    t4_cu = require_float(policy.typical_cycle_t4_cu, "policy.typical_cycle_t4_cu", minimum=0.0)
    l4_cu = require_float(policy.typical_cycle_l4_cu, "policy.typical_cycle_l4_cu", minimum=0.0)
    cycle_usd = require_float(policy.typical_cycle_usd, "policy.typical_cycle_usd", minimum=0.0)
    max_cu_day = require_float(policy.max_cu_per_day, "policy.max_cu_per_day", minimum=0.0)
    max_usd_day = require_float(policy.max_usd_per_day, "policy.max_usd_per_day", minimum=0.0)
    cycle_triplets = require_int(
        policy.typical_cycle_accepted_triplets,
        "policy.typical_cycle_accepted_triplets",
        minimum=1,
    )

    usable_cu = round(max(0.0, cu_balance - min_reserve), 4)
    max_t4_cycles = int(math.floor(usable_cu / t4_cu)) if t4_cu > 0.0 else 0
    max_l4_cycles = int(math.floor(usable_cu / l4_cu)) if l4_cu > 0.0 else 0
    daily_max_t4_cycles = int(math.floor(max_cu_day / t4_cu)) if t4_cu > 0.0 else 0
    daily_max_l4_cycles = int(math.floor(max_cu_day / l4_cu)) if l4_cu > 0.0 else 0
    daily_max_usd_cycles = int(math.floor(max_usd_day / cycle_usd)) if cycle_usd > 0.0 else 0

    typical_raw, typical_calls = _raw_and_calls(
        cycle_triplets,
        expected_yield=DEFAULT_EXPECTED_YIELD,
        batch_size=DEFAULT_BATCH_SIZE,
    )

    return {
        "balance_cu": round(cu_balance, 4),
        "min_reserve_cu": min_reserve,
        "usable_cu": usable_cu,
        "max_t4_cycles": max_t4_cycles,
        "max_l4_cycles": max_l4_cycles,
        "daily_max_t4_cycles": daily_max_t4_cycles,
        "daily_max_l4_cycles": daily_max_l4_cycles,
        "daily_max_usd_cycles": daily_max_usd_cycles,
        "typical_cycle_t4_cu": t4_cu,
        "typical_cycle_l4_cu": l4_cu,
        "typical_cycle_usd": cycle_usd,
        "typical_cycle_accepted_triplets": cycle_triplets,
        "typical_cycle_raw_triplets": typical_raw,
        "typical_cycle_calls_b8": typical_calls,
        "estimated_total_usd_t4_horizon": round(max_t4_cycles * cycle_usd, 4),
        "estimated_total_usd_l4_horizon": round(max_l4_cycles * cycle_usd, 4),
        "max_cu_per_day": max_cu_day,
        "max_usd_per_day": max_usd_day,
        "nightly_enabled": policy.enabled,
        "requires_owner_approval": policy.requires_owner_approval,
    }

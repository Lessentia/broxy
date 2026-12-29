"""Pure 24/7 admission and accounting. All time and quota data come from the caller."""

from __future__ import annotations

from dataclasses import asdict, dataclass, fields, replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from enum import Enum
from typing import Any, Literal, Sequence, Self

from model_factory.domain.types import (
    BacklogItem, BacklogStatus, ColabQuotaSnapshot, ComputeBackend, ValidationError,
    optional_str, require_bool, require_float, require_int, require_mapping, require_str,
)


class AutopilotMode(str, Enum):
    DISARMED = "DISARMED"
    ARMED_DRY_RUN = "ARMED_DRY_RUN"
    ARMED_LIVE = "ARMED_LIVE"


class AutopilotStatus(str, Enum):
    DISARMED = "DISARMED"
    READY = "READY"
    RUNNING = "RUNNING"
    PAUSED_BUDGET = "PAUSED_BUDGET"
    PAUSED_COOLDOWN = "PAUSED_COOLDOWN"
    TRIPPED_CIRCUIT_BREAKER = "TRIPPED_CIRCUIT_BREAKER"
    BLOCKED_UNCONFIRMED_RELEASE = "BLOCKED_UNCONFIRMED_RELEASE"
    BLOCKED_ACTIVE_VM = "BLOCKED_ACTIVE_VM"
    BLOCKED_LOW_RESERVE = "BLOCKED_LOW_RESERVE"
    IDLE_NO_TASKS = "IDLE_NO_TASKS"


_OFF = "Автопилот 24/7 выключен (DISARMED)."
Window = Literal["day", "night"]
Outcome = Literal["succeeded", "failed", "aborted", "dry_run"]


def _object(cls, data: Any) -> dict[str, Any]:
    obj = dict(require_mapping(data, cls.__name__))
    if obj.keys() - {f.name for f in fields(cls)}:
        raise ValidationError(f"Unknown field in {cls.__name__}")
    return obj


def _utc(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValidationError("Expected a timezone-aware datetime")
    return value.astimezone(UTC)


def _timestamp(raw: str) -> datetime:
    try:
        return _utc(datetime.fromisoformat(require_str(raw, "timestamp_utc")))
    except (ValueError, OverflowError) as exc:
        raise ValidationError("Invalid timestamp with UTC offset") from exc


def _amount(value: float, name: str) -> Decimal:
    # Use the decimal representation of JSON amounts, including at exact cap equality.
    try:
        return Decimal(str(require_float(value, name, minimum=0.0)))
    except OverflowError as exc:
        raise ValidationError(f"{name} must be finite") from exc


@dataclass(frozen=True)
class AutopilotConfig:
    mode: AutopilotMode = AutopilotMode.DISARMED
    owner_approved_steps_1_2: bool = False
    day_start_hour_utc: int = 6
    day_end_hour_utc: int = 22
    day_cu_cap: float = 4.0
    night_cu_cap: float = 8.0
    daily_cu_cap: float = 10.0
    day_usd_cap: float = 0.25
    night_usd_cap: float = 0.50
    daily_usd_cap: float = 0.60
    min_reserve_cu: float = 25.0
    max_consecutive_failures: int = 2
    cooldown_minutes_after_cycle: int = 30
    cooldown_minutes_after_failure: int = 120
    timer_interval_minutes: int = 30
    allow_colab_in_day: bool = True
    allow_colab_in_night: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.mode, AutopilotMode):
            raise ValidationError("Invalid autopilot mode")
        for key in ("owner_approved_steps_1_2", "allow_colab_in_day", "allow_colab_in_night"):
            require_bool(getattr(self, key), key)
        if self.mode is AutopilotMode.ARMED_LIVE and self.owner_approved_steps_1_2 is not True:
            raise ValidationError("ARMED_LIVE requires owner_approved_steps_1_2=true")
        for key in ("day_start_hour_utc", "day_end_hour_utc"):
            if require_int(getattr(self, key), key, minimum=0) > 23:
                raise ValidationError(f"{key} must be <= 23")
        if self.day_start_hour_utc == self.day_end_hour_utc:
            raise ValidationError("Day and night must have distinct start hours")
        for key in ("day_cu_cap", "night_cu_cap", "daily_cu_cap", "day_usd_cap",
                    "night_usd_cap", "daily_usd_cap", "min_reserve_cu"):
            _amount(getattr(self, key), key)
        require_int(self.max_consecutive_failures, "max_consecutive_failures", minimum=1)
        require_int(self.cooldown_minutes_after_cycle, "cooldown_minutes_after_cycle", minimum=0)
        require_int(self.cooldown_minutes_after_failure, "cooldown_minutes_after_failure", minimum=0)
        require_int(self.timer_interval_minutes, "timer_interval_minutes", minimum=5)

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "mode": self.mode.value}

    @classmethod
    def from_dict(cls, data: Any) -> Self:
        obj = _object(cls, data)
        try:
            obj["mode"] = AutopilotMode(obj.get("mode", cls.mode))
        except ValueError as exc:
            raise ValidationError("Invalid autopilot mode") from exc
        return cls(**obj)


@dataclass(frozen=True)
class AutopilotSpendEntry:
    timestamp_utc: str
    window: Window
    cu_spent: float
    usd_spent: float
    cycle_id: str
    outcome: Outcome

    def __post_init__(self) -> None:
        _timestamp(self.timestamp_utc)
        require_str(self.cycle_id, "cycle_id")
        if self.window not in ("day", "night"):
            raise ValidationError("Invalid spend window")
        if self.outcome not in ("succeeded", "failed", "aborted", "dry_run"):
            raise ValidationError("Invalid cycle outcome")
        _amount(self.cu_spent, "cu_spent")
        _amount(self.usd_spent, "usd_spent")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> Self:
        obj = _object(cls, data)
        if len(obj) != len(fields(cls)):
            raise ValidationError("Incomplete spend entry")
        return cls(**obj)


@dataclass(frozen=True)
class AutopilotState:
    consecutive_failures: int = 0
    circuit_breaker_tripped: bool = False
    circuit_breaker_reason_ru: str | None = None
    last_tick_at_utc: str | None = None
    last_tick_status: AutopilotStatus = AutopilotStatus.DISARMED
    last_tick_reason_ru: str = _OFF
    last_cycle_finished_at_utc: str | None = None
    last_failure_at_utc: str | None = None
    total_ticks: int = 0
    total_live_cycles: int = 0
    total_dry_run_ticks: int = 0
    spend_history: tuple[AutopilotSpendEntry, ...] = ()

    def __post_init__(self) -> None:
        for key in ("consecutive_failures", "total_ticks", "total_live_cycles", "total_dry_run_ticks"):
            require_int(getattr(self, key), key, minimum=0)
        require_bool(self.circuit_breaker_tripped, "circuit_breaker_tripped")
        optional_str(self.circuit_breaker_reason_ru, "circuit_breaker_reason_ru")
        require_str(self.last_tick_reason_ru, "last_tick_reason_ru")
        if not isinstance(self.last_tick_status, AutopilotStatus):
            raise ValidationError("Invalid last_tick_status")
        for value in (self.last_tick_at_utc, self.last_cycle_finished_at_utc, self.last_failure_at_utc):
            if value is not None:
                _timestamp(value)
        if not isinstance(self.spend_history, tuple) or any(
            not isinstance(entry, AutopilotSpendEntry) for entry in self.spend_history
        ):
            raise ValidationError("Invalid spend_history")

    def to_dict(self) -> dict[str, Any]:
        obj = asdict(self)
        obj["last_tick_status"] = self.last_tick_status.value
        obj["spend_history"] = list(obj["spend_history"])
        return obj

    @classmethod
    def from_dict(cls, data: Any) -> Self:
        obj = _object(cls, data)
        try:
            obj["last_tick_status"] = AutopilotStatus(obj.get("last_tick_status", cls.last_tick_status))
        except ValueError as exc:
            raise ValidationError("Invalid last_tick_status") from exc
        history = obj.get("spend_history", ())
        if not isinstance(history, (list, tuple)):
            raise ValidationError("spend_history must be an array")
        obj["spend_history"] = tuple(AutopilotSpendEntry.from_dict(entry) for entry in history)
        return cls(**obj)


@dataclass(frozen=True)
class AutopilotTickDecision:
    should_run: bool
    effective_dry_run: bool
    status: AutopilotStatus
    active_window: Window
    selected_backlog_id: str | None
    estimated_cu: float
    estimated_usd: float
    window_cu_used: float
    window_cu_cap: float
    daily_cu_used: float
    daily_cu_cap: float
    window_usd_used: float
    window_usd_cap: float
    daily_usd_used: float
    daily_usd_cap: float
    reason_code: str
    reason_ru: str

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "status": self.status.value}


def classify_utc_window(now_utc: datetime, config: AutopilotConfig) -> Window:
    start = config.day_start_hour_utc
    elapsed = (_utc(now_utc).hour - start) % 24
    return "day" if elapsed < (config.day_end_hour_utc - start) % 24 else "night"


def _totals(history: Sequence[AutopilotSpendEntry], now: datetime,
            config: AutopilotConfig) -> dict[str, Decimal]:
    window = classify_utc_window(now, config)
    hour = config.day_start_hour_utc if window == "day" else config.day_end_hour_utc
    start = now.replace(hour=hour, minute=0, second=0, microsecond=0)
    if start > now:
        start -= timedelta(days=1)
    cutoff = now - timedelta(hours=24)
    totals = dict.fromkeys(("window_cu_used", "daily_cu_used", "window_usd_used", "daily_usd_used"),
                           Decimal(0))
    for entry in history:
        timestamp = _timestamp(entry.timestamp_utc)
        if entry.outcome == "dry_run" or not cutoff < timestamp <= now:
            continue
        cu = _amount(entry.cu_spent, "cu_spent")
        usd = _amount(entry.usd_spent, "usd_spent")
        totals["daily_cu_used"] += cu
        totals["daily_usd_used"] += usd
        if timestamp >= start and entry.window == window:
            totals["window_cu_used"] += cu
            totals["window_usd_used"] += usd
    return totals


def compute_rolling_spend(spend_history: Sequence[AutopilotSpendEntry], now_utc: datetime,
                          config: AutopilotConfig) -> dict[str, float]:
    """Current contiguous window and (now - 24 hours, now], excluding simulations."""
    return {key: float(value) for key, value in _totals(spend_history, _utc(now_utc), config).items()}


def evaluate_autopilot_tick(
    config: AutopilotConfig, state: AutopilotState, quota: ColabQuotaSnapshot | None, *,
    has_unconfirmed_release: bool, backlog_items: Sequence[BacklogItem], now_utc: datetime,
    max_quota_age_s: int = 1800, live_executor_configured: bool = True,
) -> AutopilotTickDecision:
    now = _utc(now_utc)
    window = classify_utc_window(now, config)
    totals = _totals(state.spend_history, now, config)
    day = window == "day"
    caps = {
        "window_cu_cap": config.day_cu_cap if day else config.night_cu_cap,
        "window_usd_cap": config.day_usd_cap if day else config.night_usd_cap,
        "daily_cu_cap": config.daily_cu_cap,
        "daily_usd_cap": config.daily_usd_cap,
    }

    def decision(status: AutopilotStatus, reason: str,
                 item: BacklogItem | None = None, *, reason_code: str | None = None) -> AutopilotTickDecision:
        return AutopilotTickDecision(
            should_run=item is not None, effective_dry_run=config.mode is not AutopilotMode.ARMED_LIVE,
            status=status, active_window=window, selected_backlog_id=item.backlog_id if item else None,
            estimated_cu=item.estimated_cu if item else 0.0, estimated_usd=item.estimated_usd if item else 0.0,
            **{key: float(value) for key, value in totals.items()}, **caps,
            reason_code=reason_code or status.value, reason_ru=reason,
        )

    if config.mode is AutopilotMode.DISARMED:
        return decision(AutopilotStatus.DISARMED, _OFF)
    if state.circuit_breaker_tripped:
        return decision(AutopilotStatus.TRIPPED_CIRCUIT_BREAKER, state.circuit_breaker_reason_ru or
                        "Сработала защита от повторных сбоев (circuit breaker).")
    if require_bool(has_unconfirmed_release, "has_unconfirmed_release"):
        return decision(AutopilotStatus.BLOCKED_UNCONFIRMED_RELEASE,
                        "Освобождение машины Colab не подтверждено (RELEASE_UNCONFIRMED).")
    if config.mode is AutopilotMode.ARMED_LIVE and not require_bool(live_executor_configured, "live_executor_configured"):
        return decision(
            AutopilotStatus.IDLE_NO_TASKS,
            "Боевой исполнитель цикла не настроен (отсутствует live_recipe.json / LIVE_RECIPE_UNCONFIGURED). Живой запуск заблокирован.",
            reason_code="LIVE_RECIPE_UNCONFIGURED",
        )
    if not isinstance(quota, ColabQuotaSnapshot):
        raise ValidationError("A current Colab quota snapshot is required")
    if quota.source == "unavailable":
        return decision(
            AutopilotStatus.BLOCKED_LOW_RESERVE,
            "Баланс Google Colab ещё не проверен (обновите квоту Colab / quota unavailable).",
            reason_code="QUOTA_UNAVAILABLE",
        )
    if config.mode is AutopilotMode.ARMED_LIVE:
        quota_age_s = (now - _timestamp(quota.captured_at_utc)).total_seconds()
        if quota_age_s > max_quota_age_s or quota_age_s < -300:
            return decision(
                AutopilotStatus.BLOCKED_LOW_RESERVE,
                "Снимок квоты Google Colab устарел (требуется свежая проверка / quota stale).",
                reason_code="QUOTA_STALE",
            )
    if require_int(quota.active_assignments, "active_assignments", minimum=0) or quota.active_session_names:
        return decision(AutopilotStatus.BLOCKED_ACTIVE_VM, "В Colab уже занята виртуальная машина (VM).")

    balance = _amount(quota.balance_cu, "balance_cu")
    reserve = _amount(config.min_reserve_cu, "min_reserve_cu")
    allow_colab = config.allow_colab_in_day if day else config.allow_colab_in_night
    candidates = [
        item for item in backlog_items
        if item.status in (BacklogStatus.READY, BacklogStatus.QUEUED)
        and item.priority in ("P0", "P1", "P2")
        and (allow_colab or item.recommended_backend == ComputeBackend.VINT_CPU)
    ]
    low_reserve = "После запуска не останется нужного запаса вычислительных единиц (CU)."
    if balance <= reserve and candidates and all(
        item.recommended_backend != ComputeBackend.VINT_CPU for item in candidates
    ):
        return decision(AutopilotStatus.BLOCKED_LOW_RESERVE, low_reserve)
    for since, minutes, cause in (
        (state.last_failure_at_utc, config.cooldown_minutes_after_failure, "сбоя"),
        (state.last_cycle_finished_at_utc, config.cooldown_minutes_after_cycle, "цикла"),
    ):
        if since and (now - _timestamp(since)).total_seconds() < minutes * 60:
            return decision(AutopilotStatus.PAUSED_COOLDOWN, f"Идёт пауза (cooldown) после {cause}.")
    if not candidates:
        return decision(AutopilotStatus.IDLE_NO_TASKS, "В очереди (backlog) нет доступных задач.")

    remaining_cu = min(
        _amount(caps["window_cu_cap"], "window_cu_cap") - totals["window_cu_used"],
        _amount(config.daily_cu_cap, "daily_cu_cap") - totals["daily_cu_used"],
    )
    remaining_usd = min(
        _amount(caps["window_usd_cap"], "window_usd_cap") - totals["window_usd_used"],
        _amount(config.daily_usd_cap, "daily_usd_cap") - totals["daily_usd_used"],
    )
    within_reserve = False
    for item in sorted(candidates, key=lambda task: (task.priority, task.backlog_id)):
        cu = _amount(item.estimated_cu, "estimated_cu")
        usd = _amount(item.estimated_usd, "estimated_usd")
        if item.recommended_backend != ComputeBackend.VINT_CPU or cu:
            if balance <= reserve or balance - cu < reserve:
                continue
        within_reserve = True
        if cu > remaining_cu or usd > remaining_usd:
            continue
        reason = ("Задача проходит проверку без затрат (dry run)."
                  if config.mode is AutopilotMode.ARMED_DRY_RUN else "Задача готова к запуску (live).")
        return decision(AutopilotStatus.READY, reason, item)
    if not within_reserve:
        return decision(AutopilotStatus.BLOCKED_LOW_RESERVE, low_reserve)
    return decision(AutopilotStatus.PAUSED_BUDGET,
                    "Задачи превышают лимит затрат (CU или USD) за текущий период или за 24 часа.")


def apply_tick_outcome(
    state: AutopilotState, config: AutopilotConfig, *, decision: AutopilotTickDecision,
    outcome: Outcome | Literal["skipped"], cu_spent: float, usd_spent: float,
    cycle_id: str | None, now_utc: datetime,
) -> AutopilotState:
    """Record a completed tick. A skipped tick or simulation never resets live failure history."""
    now = _utc(now_utc)
    stamp = now.isoformat().replace("+00:00", "Z")
    cutoff = now - timedelta(hours=48)
    history = tuple(entry for entry in state.spend_history if _timestamp(entry.timestamp_utc) >= cutoff)
    updated = replace(state, total_ticks=state.total_ticks + 1, last_tick_at_utc=stamp,
                      last_tick_status=decision.status, last_tick_reason_ru=decision.reason_ru,
                      spend_history=history)
    if not decision.should_run or decision.effective_dry_run:
        expected = "dry_run" if decision.should_run else "skipped"
        if outcome != expected or cu_spent != 0 or usd_spent != 0:
            raise ValidationError("A blocked or simulated tick cannot incur spend")
        return replace(updated, total_dry_run_ticks=state.total_dry_run_ticks + int(outcome == "dry_run"))
    if config.mode is not AutopilotMode.ARMED_LIVE or outcome not in ("succeeded", "failed", "aborted"):
        raise ValidationError("Invalid live outcome")
    entry = AutopilotSpendEntry(stamp, decision.active_window, cu_spent, usd_spent,
                                require_str(cycle_id, "cycle_id"), outcome)
    failures = state.consecutive_failures
    if outcome == "failed":
        failures += 1
    elif outcome == "succeeded":
        failures = 0
    tripped = state.circuit_breaker_tripped or failures >= config.max_consecutive_failures
    reason = state.circuit_breaker_reason_ru
    if tripped and not reason:
        reason = f"После {failures} сбоев подряд сработала защита (circuit breaker). Нужна проверка владельца."
    return replace(
        updated, total_live_cycles=state.total_live_cycles + 1, spend_history=history + (entry,),
        consecutive_failures=failures, last_cycle_finished_at_utc=stamp,
        last_failure_at_utc=stamp if outcome == "failed" else state.last_failure_at_utc,
        circuit_breaker_tripped=tripped, circuit_breaker_reason_ru=reason,
        last_tick_status=AutopilotStatus.TRIPPED_CIRCUIT_BREAKER if tripped else decision.status,
        last_tick_reason_ru=reason if tripped else {
            "succeeded": "Цикл завершён успешно (succeeded).",
            "failed": "Цикл завершился с ошибкой (failed).",
            "aborted": "Цикл прерван (aborted).",
        }[outcome],
    )

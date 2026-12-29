"""One bounded tick per invocation. The owner arms and resets the autopilot explicitly.

The persistent RUNNING checkpoint reserves estimated spend before a live call.
Finding it after acquiring the lock means the last caller never committed its result.
The owner must reconcile that cycle before resetting the breaker. No automatic retry.
"""

from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime
import fcntl
import json
import os
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence
from uuid import uuid4

from model_factory.domain.autopilot import (
    AutopilotConfig, AutopilotMode, AutopilotState, AutopilotStatus, AutopilotTickDecision,
    apply_tick_outcome, evaluate_autopilot_tick,
)
from model_factory.domain.privacy_guard import (
    assert_clean_payload, assert_path_allowed_for_write,
)
from model_factory.domain.types import (
    BacklogItem, ColabQuotaSnapshot, PrivacyViolationError, ValidationError,
    require_bool, require_int, require_mapping, require_str,
)
from model_factory.shell.colab_runner import _atomic_write_text
from model_factory.shell.store import FactoryStore


_TICK_LIMIT = 256
_UNCERTAIN = "Итог платного цикла неизвестен. Сверьте расходы до сброса защиты (circuit breaker)."


def _json_line(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n"


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValidationError("Duplicate JSON key")
    return obj


def _trip_uncertain(state: AutopilotState) -> AutopilotState:
    return replace(state, last_tick_status=AutopilotStatus.TRIPPED_CIRCUIT_BREAKER,
                   circuit_breaker_tripped=True, circuit_breaker_reason_ru=_UNCERTAIN,
                   last_tick_reason_ru=_UNCERTAIN)


class AutopilotDaemon:
    def __init__(self, state_dir: Path, *, allowed_write_roots: Sequence[Path],
                 repo_root: Path | None = None) -> None:
        self._roots = tuple(allowed_write_roots)
        self._repo_root = repo_root
        self.state_dir = assert_path_allowed_for_write(state_dir, self._roots, repo_root=repo_root)
        if self.state_dir in (Path("/"), Path("/tmp"), Path("/dev/shm"), Path.home()):
            raise PrivacyViolationError("A dedicated private state directory is required")
        self.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.state_dir.chmod(0o700)

    def _path(self, name: str) -> Path:
        path = assert_path_allowed_for_write(self.state_dir / name, self._roots, repo_root=self._repo_root)
        if path.parent != self.state_dir:
            raise PrivacyViolationError("Autopilot directory moved")
        return path

    @contextmanager
    def _lock(self, *, skip_overlap: bool = False) -> Iterator[bool]:
        fd = os.open(self._path("tick.lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                if not skip_overlap:
                    raise
                yield False
                return
            os.fchmod(fd, 0o600)
            yield True
        finally:
            os.close(fd)

    def _load[T: (AutopilotConfig, AutopilotState)](self, name: str, cls: type[T]) -> T:
        path = self._path(name)
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            if cls is AutopilotState and (
                self._path("ticks.jsonl").exists() or self.load_config().mode is AutopilotMode.ARMED_LIVE
            ):
                raise ValidationError("Missing autopilot accounting state. Reconcile before resuming.")
            return cls()
        try:
            data = json.loads(text, object_pairs_hook=_unique_keys)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"Malformed {name}") from exc
        assert_clean_payload(data, location=name)
        obj = cls.from_dict(data)
        if data.keys() != obj.to_dict().keys():
            raise ValidationError(f"Incomplete {name}")
        return obj

    def _save(self, name: str, record: AutopilotConfig | AutopilotState) -> None:
        data = record.to_dict()
        assert_clean_payload(data, location=name)
        _atomic_write_text(self._path(name), _json_line(data))

    def load_config(self) -> AutopilotConfig:
        return self._load("config.json", AutopilotConfig)

    def _commit_config(self, config: AutopilotConfig) -> AutopilotConfig:
        # A live config must never exist without a durable accounting baseline.
        if config.mode is AutopilotMode.ARMED_LIVE and not self._path("state.json").exists():
            self._save("state.json", self.load_state())
        self._save("config.json", config)
        return config

    def save_config(self, config: AutopilotConfig) -> AutopilotConfig:
        with self._lock():
            return self._commit_config(AutopilotConfig.from_dict(config.to_dict()))

    def load_state(self) -> AutopilotState:
        return self._load("state.json", AutopilotState)

    def arm(
        self, mode: AutopilotMode | str, *, owner_approved_steps_1_2: bool = False,
        day_cu_cap: float | None = None, night_cu_cap: float | None = None,
        daily_cu_cap: float | None = None, day_usd_cap: float | None = None,
        night_usd_cap: float | None = None, daily_usd_cap: float | None = None,
        min_reserve_cu: float | None = None,
    ) -> AutopilotConfig:
        overrides = {
            "day_cu_cap": day_cu_cap, "night_cu_cap": night_cu_cap, "daily_cu_cap": daily_cu_cap,
            "day_usd_cap": day_usd_cap, "night_usd_cap": night_usd_cap, "daily_usd_cap": daily_usd_cap,
            "min_reserve_cu": min_reserve_cu,
        }
        with self._lock():
            data = self.load_config().to_dict()
            data.update(mode=mode, owner_approved_steps_1_2=owner_approved_steps_1_2)
            data.update({key: value for key, value in overrides.items() if value is not None})
            config = AutopilotConfig.from_dict(data)
            if config.mode is AutopilotMode.DISARMED:
                raise ValidationError("arm requires ARMED_DRY_RUN or ARMED_LIVE")
            return self._commit_config(config)

    def disarm(self, reason_ru: str = "Остановлено владельцем") -> AutopilotConfig:
        with self._lock():
            config = replace(self.load_config(), mode=AutopilotMode.DISARMED, owner_approved_steps_1_2=False)
            self._save("config.json", config)
            state = self.load_state()
            if state.last_tick_status is AutopilotStatus.RUNNING:
                state = _trip_uncertain(state)
            self._save("state.json", replace(state, last_tick_status=AutopilotStatus.DISARMED,
                                             last_tick_reason_ru=reason_ru))
            return config

    def reset_circuit_breaker(self, reason_ru: str = "Сброшено владельцем") -> AutopilotState:
        with self._lock():
            off = self.load_config().mode is AutopilotMode.DISARMED
            state = replace(self.load_state(), consecutive_failures=0, circuit_breaker_tripped=False,
                            circuit_breaker_reason_ru=None, last_tick_reason_ru=reason_ru,
                            last_tick_status=AutopilotStatus.DISARMED if off else AutopilotStatus.READY)
            self._save("state.json", state)
            return state

    def recent_ticks(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return newest first. The journal keeps only the latest 256 ticks."""
        require_int(limit, "limit", minimum=0)
        try:
            with self._path("ticks.jsonl").open(encoding="utf-8") as handle:
                lines = deque(handle, maxlen=min(limit, _TICK_LIMIT))
        except FileNotFoundError:
            return []
        result = [dict(require_mapping(json.loads(line), "tick")) for line in reversed(lines)]
        assert_clean_payload(result, location="recent_ticks")
        return result

    def get_snapshot(self, quota: ColabQuotaSnapshot | None, *, has_unconfirmed_release: bool,
                     backlog_items: Sequence[BacklogItem], now_utc: datetime | None = None,
                     live_executor_configured: bool = True) -> dict[str, Any]:
        config, state = self.load_config(), self.load_state()
        decision = evaluate_autopilot_tick(
            config, state, quota, has_unconfirmed_release=has_unconfirmed_release,
            backlog_items=backlog_items, now_utc=now_utc or datetime.now(UTC),
            live_executor_configured=live_executor_configured,
        )
        if state.last_tick_status is AutopilotStatus.RUNNING:
            decision = replace(decision, status=AutopilotStatus.RUNNING, should_run=False,
                               selected_backlog_id=None, estimated_cu=0.0, estimated_usd=0.0,
                               reason_code="RUNNING", reason_ru=state.last_tick_reason_ru)
        result = {"config": config.to_dict(), "state": state.to_dict(),
                  "decision": decision.to_dict(), "recent_ticks": self.recent_ticks(),
                  "live_executor_configured": bool(live_executor_configured)}
        assert_clean_payload(result, location="autopilot_snapshot")
        return result

    def run_tick(
        self, *, store: FactoryStore, quota_probe_fn: Callable[[], ColabQuotaSnapshot],
        cycle_executor_fn: Callable[..., Mapping[str, Any]], force_dry_run: bool = False,
        has_unconfirmed_release_fn: Callable[[], bool] | None = None,
        live_executor_configured: bool = True,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Call executor(backlog_id=..., dry_run=...) at most once, never retry on TypeError.

        A live reply supplies outcome, cycle_id, cu_spent and usd_spent. A dry reply is
        discarded. Only the validated accounting fields reach the private journal.
        """
        with self._lock(skip_overlap=True) as acquired:
            if not acquired:
                return {"skipped_overlap": True}
            config = self.load_config()
            if require_bool(force_dry_run, "force_dry_run") and config.mode is AutopilotMode.ARMED_LIVE:
                config = replace(config, mode=AutopilotMode.ARMED_DRY_RUN)
            state = self.load_state()
            if state.last_tick_status is AutopilotStatus.RUNNING:
                state = _trip_uncertain(state)
                self._save("state.json", state)

            armed = config.mode is not AutopilotMode.DISARMED and not state.circuit_breaker_tripped
            disk_unconfirmed = bool(has_unconfirmed_release_fn()) if (armed and has_unconfirmed_release_fn is not None) else False
            unconfirmed = armed and (bool(store.has_unconfirmed_release()) or disk_unconfirmed)
            missing_live_exec = config.mode is AutopilotMode.ARMED_LIVE and not require_bool(
                live_executor_configured, "live_executor_configured"
            )
            probe = armed and not unconfirmed and not missing_live_exec
            quota = quota_probe_fn() if probe else None
            backlog = store.list_backlog() if probe else ()
            now = now_utc or datetime.now(UTC)
            decision = evaluate_autopilot_tick(
                config, state, quota, has_unconfirmed_release=unconfirmed, backlog_items=backlog, now_utc=now,
                live_executor_configured=live_executor_configured,
            )
            assert_clean_payload(decision.to_dict(), location="decision")
            if decision.should_run and not decision.effective_dry_run:
                updated = self._execute_live(state, config, decision, cycle_executor_fn, now, now_utc)
                entry = updated.spend_history[-1]
                accounting = entry.to_dict()
            else:
                outcome = "dry_run" if decision.should_run else "skipped"
                if decision.should_run:
                    cycle_executor_fn(backlog_id=decision.selected_backlog_id, dry_run=True)
                updated = apply_tick_outcome(state, config, decision=decision, now_utc=now, outcome=outcome,
                                             cycle_id=None, cu_spent=0.0, usd_spent=0.0)
                accounting = {"timestamp_utc": updated.last_tick_at_utc, "window": decision.active_window,
                              "cycle_id": None, "outcome": outcome, "cu_spent": 0.0, "usd_spent": 0.0}

            self._save("state.json", updated)
            event = {**accounting, "decision": decision.to_dict(), "skipped_overlap": False,
                     "status": updated.last_tick_status.value, "reason_ru": updated.last_tick_reason_ru}
            events = [*reversed(self.recent_ticks(_TICK_LIMIT - 1)), event]
            assert_clean_payload(events, location="ticks.jsonl")
            _atomic_write_text(self._path("ticks.jsonl"), "".join(map(_json_line, events)))
            return {**event, "state": updated.to_dict()}

    def _execute_live(
        self, state: AutopilotState, config: AutopilotConfig, decision: AutopilotTickDecision,
        executor: Callable[..., Mapping[str, Any]], started: datetime, fixed_time: datetime | None,
    ) -> AutopilotState:
        reserved = apply_tick_outcome(
            state, config, decision=decision, now_utc=started, outcome="aborted",
            cycle_id=f"pending-{uuid4().hex}", cu_spent=decision.estimated_cu, usd_spent=decision.estimated_usd,
        )
        self._save("state.json", replace(reserved, last_tick_status=AutopilotStatus.RUNNING,
                                         last_tick_reason_ru="Цикл выполняется (running)."))
        try:
            result = require_mapping(executor(backlog_id=decision.selected_backlog_id, dry_run=False), "cycle")
            updated = apply_tick_outcome(
                state, config, decision=decision, now_utc=fixed_time or datetime.now(UTC),
                outcome=result.get("outcome"), cycle_id=require_str(result.get("cycle_id"), "cycle_id"),
                cu_spent=result.get("cu_spent"), usd_spent=result.get("usd_spent"),
            )
            assert_clean_payload(updated.to_dict(), location="live_result")
            return updated
        except Exception:
            # The caller may already have paid. Never log exception text or release the reservation.
            return _trip_uncertain(reserved)

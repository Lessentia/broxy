"""Zero-Trace loopback-only HTTP dashboard server and self-contained HTML snapshot renderer.

Pure Python 3.13 stdlib (zero external dependencies, zero assert statements).
Security guarantees:
- Binds strictly to literal "127.0.0.1" (rejects 0.0.0.0, localhost, ::1, LAN IPs).
- Validates exact Host header == "127.0.0.1:<bound_port>" on EVERY request.
- Injects per-process CSRF token into GET / and validates Origin + X-Factory-Token
  via secrets.compare_digest on EVERY POST request.
- Applies strict CSP (zero 'unsafe-inline'), X-Frame-Options: DENY,
  X-Content-Type-Options: nosniff, Referrer-Policy: no-referrer, Cache-Control: no-store
  to EVERY response.
- Runs Zero-Trace privacy_guard scan on EVERY JSON/HTML/text payload before emitting
  bytes; fails closed with HTTP 500 static JSON if any violation is found.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import html
import json
import math
from pathlib import Path
import secrets
import threading
import time
from typing import Any, Protocol
from urllib.parse import parse_qs, unquote, urlsplit

from model_factory.domain import privacy_guard
from model_factory.domain.types import (
    BacklogItem,
    BacklogStatus,
    ColabQuotaSnapshot,
    ColabRunRecord,
    ColabRunState,
    ComputeBackend,
    DEFAULT_CU_RATES_PER_HOUR,
    EvalSnapshot,
    ExperimentRecord,
    ModelTrack,
    NightlyBudgetPolicy,
    PrivacyViolationError,
    ValidationError,
    Verdict,
)


ALLOWED_BIND_HOST = "127.0.0.1"
MAX_POST_BODY_BYTES = 65_536
MAX_ACTION_BODY_BYTES = 8192
AUTOPILOT_ACTIONS = frozenset({"arm_dry_run", "arm_live", "disarm", "reset_breaker", "dry_tick"})
DEFAULT_USD_PER_1K_ACCEPTED = 0.1037
PRIVACY_BLOCKED_BYTES = b'{"error":"privacy_guard_blocked"}'

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    (
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
)

STATIC_ASSET_ALLOWLIST: dict[str, tuple[str, str]] = {
    "/static/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/static/app.js": ("app.js", "application/javascript; charset=utf-8"),
}

_PRIORITY_ORDER: dict[str, int] = {
    "P0": 0,
    "P1": 1,
    "P2": 2,
    "ARCHIVED": 3,
}

_TRACK_LABELS_RU: dict[str, str] = {
    ModelTrack.GATE2_152FZ.value: "Gate 2 · 152-ФЗ",
    ModelTrack.SECRETS_BITWARDEN.value: "Секреты · Bitwarden",
    ModelTrack.VISUAL_OCR.value: "Визуальный · OCR",
    ModelTrack.DATA_DISTILLATION.value: "Синтетика · Zero-CoT",
}

_VERDICT_LABELS_RU: dict[str, str] = {
    Verdict.BASELINE_CHAMPION.value: "Текущий чемпион",
    Verdict.PROMOTE_CANDIDATE.value: "Готов к выкладке",
    Verdict.HOLD.value: "На доработке (HOLD)",
    Verdict.DROP.value: "Отброшено (DROP)",
}

_BACKEND_LABELS_RU: dict[str, str] = {
    ComputeBackend.VINT_CPU.value: "CPU Vint",
    ComputeBackend.COLAB_T4.value: "Colab T4",
    ComputeBackend.COLAB_L4.value: "Colab L4",
    ComputeBackend.COLAB_A100.value: "Colab A100",
}

_BACKLOG_STATUS_LABELS_RU: dict[str, str] = {
    BacklogStatus.READY.value: "Готово к запуску",
    BacklogStatus.IN_PROGRESS_EXTERNAL.value: "Идёт во внешнем контуре",
    BacklogStatus.QUEUED.value: "В очереди",
    BacklogStatus.DONE.value: "Выполнено",
    BacklogStatus.DROPPED.value: "Отброшено",
}


class DashboardStoreProtocol(Protocol):
    """Read-only data store contract injected into the local dashboard server."""

    def list_experiments(
        self,
        *,
        track: ModelTrack | None = None,
        verdict: Verdict | None = None,
    ) -> list[ExperimentRecord]: ...

    def get_experiment(self, experiment_id: str) -> ExperimentRecord | None: ...

    def list_backlog(
        self,
        *,
        track: ModelTrack | None = None,
        status: BacklogStatus | None = None,
    ) -> list[BacklogItem]: ...

    def list_colab_runs(self, *, limit: int = 50) -> list[ColabRunRecord]: ...

    def get_latest_quota(self) -> ColabQuotaSnapshot | None: ...

    def list_sync_status(self) -> list[dict[str, str]]: ...

    def get_nightly_policy(self) -> NightlyBudgetPolicy: ...


def _default_static_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "web"


def _compute_nightly_forecast(
    quota: ColabQuotaSnapshot | None,
    policy: NightlyBudgetPolicy,
) -> dict[str, Any]:
    reserve = policy.min_reserve_cu
    balance = quota.balance_cu if quota is not None else None
    spendable = round(max(0.0, balance - reserve), 2) if balance is not None else None
    t4_rate = DEFAULT_CU_RATES_PER_HOUR[ComputeBackend.COLAB_T4.value]
    l4_rate = DEFAULT_CU_RATES_PER_HOUR[ComputeBackend.COLAB_L4.value]
    t4_cycles = (
        int(spendable // policy.typical_cycle_t4_cu)
        if spendable is not None and policy.typical_cycle_t4_cu > 0.0
        else None
    )
    l4_cycles = (
        int(spendable // policy.typical_cycle_l4_cu)
        if spendable is not None and policy.typical_cycle_l4_cu > 0.0
        else None
    )
    t4_hours = round(spendable / t4_rate, 2) if spendable is not None and t4_rate > 0.0 else None
    l4_hours = round(spendable / l4_rate, 2) if spendable is not None and l4_rate > 0.0 else None
    return {
        "policy": policy.to_dict(),
        "reserve_cu": reserve,
        "balance_cu": balance,
        "spendable_cu": spendable,
        "t4_cycles_remaining": t4_cycles,
        "l4_cycles_remaining": l4_cycles,
        "t4_hours_remaining": t4_hours,
        "l4_hours_remaining": l4_hours,
        "typical_cycle_t4_cu": policy.typical_cycle_t4_cu,
        "typical_cycle_l4_cu": policy.typical_cycle_l4_cu,
        "usd_per_cycle": policy.typical_cycle_usd,
        "accepted_triplets_per_cycle": policy.typical_cycle_accepted_triplets,
        "max_cu_per_day": policy.max_cu_per_day,
        "max_usd_per_day": policy.max_usd_per_day,
        "cu_rates_per_hour": dict(DEFAULT_CU_RATES_PER_HOUR),
    }


def _select_champion(experiments: list[ExperimentRecord]) -> ExperimentRecord | None:
    gate2_champs = [
        exp
        for exp in experiments
        if exp.verdict == Verdict.BASELINE_CHAMPION and exp.track == ModelTrack.GATE2_152FZ
    ]
    if gate2_champs:
        return sorted(gate2_champs, key=lambda item: (item.date_utc, item.experiment_id))[-1]
    any_champs = [exp for exp in experiments if exp.verdict == Verdict.BASELINE_CHAMPION]
    if any_champs:
        return sorted(any_champs, key=lambda item: (item.date_utc, item.experiment_id))[-1]
    candidates = [exp for exp in experiments if exp.verdict == Verdict.PROMOTE_CANDIDATE]
    if candidates:
        return sorted(candidates, key=lambda item: (item.date_utc, item.experiment_id))[-1]
    return None


def _key_metrics_for_experiment(exp: ExperimentRecord) -> dict[str, Any]:
    cand = exp.candidate_eval
    base = exp.baseline_eval
    return {
        "canary_recall_leaks": cand.canary_recall_leaks,
        "canary_fullspan_misses": cand.canary_fullspan_misses,
        "canary_cascade_leaks": cand.canary_cascade_leaks,
        "canary_clean_fp": cand.canary_clean_fp,
        "canary_clean_fast_exit_rate": cand.canary_clean_fast_exit_rate,
        "baseline_recall_leaks": base.canary_recall_leaks if base is not None else None,
        "baseline_clean_fp": base.canary_clean_fp if base is not None else None,
        "baseline_fast_exit_rate": base.canary_clean_fast_exit_rate if base is not None else None,
        "vmhwm_mib": cand.vmhwm_mib,
        "model_size_mib": cand.model_size_mib,
        "latency_p50_ms": cand.latency_p50_ms,
        "latency_p95_ms": cand.latency_p95_ms,
        "cu_spent": exp.training.cu_spent,
        "distillation_cost_usd": exp.distillation.cost_usd,
    }


def _serialize_experiment(exp: ExperimentRecord) -> dict[str, Any]:
    payload = exp.to_dict()
    payload["key_metrics"] = _key_metrics_for_experiment(exp)
    return payload


_GATE2_SHORT_LABELS: dict[str, str] = {
    "exp-r4-dual3-champion": "R4 Чемпион",
    "exp-ft7-v2-r3-colab-t4": "R7-r3 T4",
    "exp-ft7-v2-r6-r3-colab-t4": "R7-r6 T4",
    "exp-selective-int8-v3": "Sel INT8 V3",
    "exp-wave5-test1-globaltail-v7c": "W5 Test1 V7c",
    "exp-wave5-test2-canonview-guards": "W5 Test2",
    "exp-wave6c-student-v7c-interim": "W6C V7c+",
}


def _build_gate2_series(experiments: list[ExperimentRecord]) -> list[dict[str, Any]]:
    gate2_items = [
        exp
        for exp in experiments
        if exp.track == ModelTrack.GATE2_152FZ and exp.candidate_eval.canary_recall_leaks is not None
    ]
    gate2_items.sort(key=lambda item: (item.date_utc, item.experiment_id))
    series: list[dict[str, Any]] = []
    for exp in gate2_items:
        cand = exp.candidate_eval
        base = exp.baseline_eval
        short_label = _GATE2_SHORT_LABELS.get(exp.experiment_id, exp.experiment_id)
        if len(short_label) > 14:
            short_label = short_label[:13] + "…"
        series.append(
            {
                "experiment_id": exp.experiment_id,
                "short_label": short_label,
                "name_ru": exp.name_ru,
                "date_utc": exp.date_utc,
                "verdict": exp.verdict.value,
                "role": exp.role.value,
                "canary_recall_leaks": cand.canary_recall_leaks,
                "canary_fullspan_misses": cand.canary_fullspan_misses,
                "canary_cascade_leaks": cand.canary_cascade_leaks,
                "canary_clean_fp": cand.canary_clean_fp,
                "canary_clean_fast_exit_rate": cand.canary_clean_fast_exit_rate,
                "baseline_recall_leaks": base.canary_recall_leaks if base is not None else None,
                "baseline_clean_fp": base.canary_clean_fp if base is not None else None,
                "model_size_mib": cand.model_size_mib,
                "vmhwm_mib": cand.vmhwm_mib,
            }
        )
    return series


def _sorted_backlog(items: list[BacklogItem]) -> list[BacklogItem]:
    return sorted(
        items,
        key=lambda item: (_PRIORITY_ORDER.get(item.priority, 99), item.backlog_id),
    )


def _build_overview_payload(
    store: DashboardStoreProtocol,
    *,
    bound_port: int | None = None,
) -> dict[str, Any]:
    experiments = store.list_experiments()
    backlog = _sorted_backlog(store.list_backlog())
    colab_runs = store.list_colab_runs(limit=50)
    quota = store.get_latest_quota()
    sync_status = store.list_sync_status()
    policy = store.get_nightly_policy()

    by_verdict: dict[str, int] = {member.value: 0 for member in Verdict}
    by_track: dict[str, int] = {member.value: 0 for member in ModelTrack}
    for exp in experiments:
        by_verdict[exp.verdict.value] = by_verdict.get(exp.verdict.value, 0) + 1
        by_track[exp.track.value] = by_track.get(exp.track.value, 0) + 1

    backlog_by_priority: dict[str, int] = {"P0": 0, "P1": 0, "P2": 0, "ARCHIVED": 0}
    backlog_by_status: dict[str, int] = {member.value: 0 for member in BacklogStatus}
    for item in backlog:
        backlog_by_priority[item.priority] = backlog_by_priority.get(item.priority, 0) + 1
        backlog_by_status[item.status.value] = backlog_by_status.get(item.status.value, 0) + 1

    champion = _select_champion(experiments)
    champion_summary: dict[str, Any] | None = None
    if champion is not None:
        champion_summary = {
            "experiment_id": champion.experiment_id,
            "name_ru": champion.name_ru,
            "track": champion.track.value,
            "role": champion.role.value,
            "date_utc": champion.date_utc,
            "verdict": champion.verdict.value,
            "artifact_sha256": champion.artifact_sha256,
            "user_value_ru": champion.user_value_ru,
            "after_summary_ru": champion.after_summary_ru,
            "key_metrics": _key_metrics_for_experiment(champion),
        }

    total_distill_usd = round(sum(exp.distillation.cost_usd for exp in experiments), 4)
    distill_used_count = sum(1 for exp in experiments if exp.distillation.used)
    reasoning_saved_total = sum(exp.distillation.reasoning_tokens_saved for exp in experiments)
    usd_per_1k = DEFAULT_USD_PER_1K_ACCEPTED
    for exp in experiments:
        if exp.verification.zerocot_spec is not None:
            usd_per_1k = exp.verification.zerocot_spec.usd_per_1k_accepted
            break

    unconfirmed_releases = sum(
        1 for run in colab_runs if run.state == ColabRunState.RELEASE_UNCONFIRMED
    )
    forecast = _compute_nightly_forecast(quota, policy)

    ladder = [
        {
            "step": 1,
            "title_ru": "Ступень 1 · Фундамент и пульт",
            "status": "ready" if policy.step1_ready else "pending",
            "status_ru": "Готово" if policy.step1_ready else "В работе",
            "summary_ru": (
                "Реестр экспериментов SQLite, стенд верификации, безопасный Colab-раннер "
                "и локальный дашборд Zero-Trace."
            ),
        },
        {
            "step": 2,
            "title_ru": "Ступень 2 · Замкнутый цикл Zero-CoT",
            "status": "ready" if policy.step2_ready else "next",
            "status_ru": "Готово" if policy.step2_ready else "Следующий шаг",
            "summary_ru": (
                "Авторазбор слабых срезов -> синтетика DeepSeek Zero-CoT ($0.21/цикл) -> "
                "обучение -> авто-проверка и обновление карточек."
            ),
        },
        {
            "step": 3,
            "title_ru": "Ступень 3 · Ночной план",
            "status": "enabled" if policy.step3_enabled else "disabled_opt_in",
            "status_ru": "Включён" if policy.step3_enabled else "Выключен (opt-in)",
            "summary_ru": (
                "Расписание с суточными лимитами CU и долларов. "
                "Фактический режим и причины паузы указаны в разделе «Автопилот 24/7»."
            ),
        },
    ]

    next_steps: list[dict[str, str]] = []
    for item in backlog:
        if item.priority in ("P0", "P1") and item.status in (
            BacklogStatus.READY,
            BacklogStatus.IN_PROGRESS_EXTERNAL,
            BacklogStatus.QUEUED,
        ):
            next_steps.append(
                {
                    "kind": "backlog",
                    "id": item.backlog_id,
                    "priority": item.priority,
                    "title_ru": item.title_ru,
                    "detail_ru": item.user_benefit_ru,
                    "backend": item.recommended_backend.value,
                    "cost_hint": f"{item.estimated_cu:.2f} CU · ${item.estimated_usd:.2f}",
                }
            )
        if len(next_steps) >= 4:
            break

    zero_trace_shield = {
        "bind_host": ALLOWED_BIND_HOST,
        "bound_port": bound_port,
        "real_pii_count": sum(exp.dataset.real_pii_count for exp in experiments),
        "reasoning_tokens_saved": reasoning_saved_total,
        "blind_exam_touched_count": sum(
            1 for exp in experiments if exp.candidate_eval.blind_exam_touched
        ),
        "blind_exam_locked": True,
        "csrf_protection": True,
        "csp_no_unsafe_inline": True,
        "wire_privacy_guard": True,
        "unconfirmed_releases": unconfirmed_releases,
    }

    return {
        "champion": champion_summary,
        "counts": {
            "total_experiments": len(experiments),
            "by_verdict": by_verdict,
            "by_track": by_track,
            "backlog_total": len(backlog),
            "backlog_by_priority": backlog_by_priority,
            "backlog_by_status": backlog_by_status,
            "colab_runs_total": len(colab_runs),
            "unconfirmed_releases": unconfirmed_releases,
        },
        "quota": quota.to_dict() if quota is not None else None,
        "nightly_forecast": forecast,
        "distillation_summary": {
            "total_cost_usd": total_distill_usd,
            "experiments_with_distillation": distill_used_count,
            "usd_per_1k_accepted": usd_per_1k,
            "typical_cycle_usd": policy.typical_cycle_usd,
            "typical_cycle_accepted_triplets": policy.typical_cycle_accepted_triplets,
            "reasoning_tokens_saved_total": reasoning_saved_total,
        },
        "ladder": ladder,
        "gate2_series": _build_gate2_series(experiments),
        "next_steps": next_steps,
        "sync_status": sync_status,
        "zero_trace_shield": zero_trace_shield,
    }


def _parse_optional_enum(
    params: dict[str, list[str]],
    name: str,
    enum_cls: type[ModelTrack] | type[Verdict] | type[BacklogStatus],
) -> Any:
    values = params.get(name)
    if not values:
        return None
    if len(values) > 1:
        raise ValidationError(f"Duplicate query parameter: {name}")
    raw = values[0].strip()
    if not raw:
        return None
    try:
        return enum_cls(raw)
    except ValueError as exc:
        raise ValidationError(f"Invalid value for {name}") from exc


def _parse_limit_param(params: dict[str, list[str]], default: int = 50) -> int:
    values = params.get("limit")
    if not values:
        return default
    if len(values) > 1:
        raise ValidationError("Duplicate limit parameter")
    raw = values[0].strip()
    if not raw:
        return default
    if not raw.isdigit():
        raise ValidationError("limit must be a positive integer")
    parsed = int(raw)
    if parsed < 1 or parsed > 200:
        raise ValidationError("limit must be between 1 and 200")
    return parsed


def _inject_csrf_meta(index_html: str, csrf_token: str) -> str:
    safe_token = html.escape(csrf_token, quote=True)
    meta_tag = f'<meta name="factory-csrf" content="{safe_token}">'
    placeholder = '<meta name="factory-csrf" content="">'
    if placeholder in index_html:
        return index_html.replace(placeholder, meta_tag, 1)
    head_close = "</head>"
    if head_close in index_html:
        return index_html.replace(head_close, f"  {meta_tag}\n{head_close}", 1)
    return f"{meta_tag}\n{index_html}"


def _generate_safe_csrf_token() -> str:
    """Generate a 32-byte URL-safe CSRF token that cannot trip Zero-Trace patterns."""
    while True:
        token = secrets.token_urlsafe(32)
        if not privacy_guard.scan_text(token, location="csrf_token"):
            return token


def _disarmed_snapshot() -> dict[str, Any]:
    return {
        "config": {"mode": "DISARMED"},
        "state": {},
        "decision": {
            "status": "DISARMED",
            "should_run": False,
            "effective_dry_run": True,
            "reason_ru": "Автопилот не подключён. Автоматических запусков нет.",
        },
        "recent_ticks": [],
    }


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # Never let a duplicate field silently replace an action, approval or private value.
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return result


def _finite_number(raw: str) -> float:
    number = float(raw)
    if not math.isfinite(number):
        raise ValueError("Non-finite number")
    return number


class DashboardHTTPServer(ThreadingHTTPServer):
    """Loopback-only threaded HTTP server with CSRF token and Zero-Trace middleware."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        store: DashboardStoreProtocol,
        *,
        host: str = ALLOWED_BIND_HOST,
        port: int = 8765,
        on_refresh_colab: Callable[[], ColabQuotaSnapshot] | None = None,
        on_sync_sources: Callable[[], dict[str, Any]] | None = None,
        cycles_provider: Callable[[], Sequence[Mapping[str, Any]]] | None = None,
        autopilot_provider: Callable[[], Mapping[str, Any]] | None = None,
        autopilot_action_cb: Callable[[str, Mapping[str, Any]], Mapping[str, Any]] | None = None,
        refresh_cooldown_s: float = 5.0,
        static_dir: Path | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(host, str) or host != ALLOWED_BIND_HOST:
            raise ValueError(
                "Dashboard server must bind strictly to literal '127.0.0.1'; "
                "non-loopback hosts, localhost, and IPv6 addresses are forbidden"
            )
        if isinstance(port, bool) or not isinstance(port, int) or port < 0 or port > 65535:
            raise ValueError("port must be an integer between 0 and 65535")
        if (
            isinstance(refresh_cooldown_s, bool)
            or not isinstance(refresh_cooldown_s, (int, float))
            or not math.isfinite(refresh_cooldown_s)
            or refresh_cooldown_s < 0.0
        ):
            raise ValueError("refresh_cooldown_s must be a non-negative finite number")

        self.store: DashboardStoreProtocol = store
        self.on_refresh_colab = on_refresh_colab
        self.on_sync_sources = on_sync_sources
        self.cycles_provider = cycles_provider
        self.autopilot_provider = autopilot_provider
        self.autopilot_action_cb = autopilot_action_cb
        self.refresh_cooldown_s = float(refresh_cooldown_s)
        self.static_dir = (static_dir or _default_static_dir()).resolve(strict=False)
        self.clock = clock
        self.csrf_token = _generate_safe_csrf_token()
        self._cooldown_lock = threading.Lock()
        self._last_refresh_at: float | None = None

        super().__init__((ALLOWED_BIND_HOST, port), _DashboardRequestHandler)
        self.bound_port: int = int(self.server_address[1])
        self.expected_host: str = f"{ALLOWED_BIND_HOST}:{self.bound_port}"
        self.expected_origin: str = f"http://{ALLOWED_BIND_HOST}:{self.bound_port}"

    @property
    def url(self) -> str:
        return f"http://{ALLOWED_BIND_HOST}:{self.bound_port}/"

    def cycles(self) -> list[dict[str, Any]]:
        if self.cycles_provider is None:
            return []
        return [dict(cycle) for cycle in self.cycles_provider()]

    def autopilot(self) -> dict[str, Any]:
        if self.autopilot_provider is None:
            return _disarmed_snapshot()
        return dict(self.autopilot_provider())

    def try_acquire_refresh_slot(self) -> float | None:
        """Return None when refresh is allowed, or retry_after_s if cooldown is active."""
        with self._cooldown_lock:
            now = self.clock()
            if self._last_refresh_at is not None:
                elapsed = now - self._last_refresh_at
                if elapsed < self.refresh_cooldown_s:
                    return max(0.0, self.refresh_cooldown_s - elapsed)
            self._last_refresh_at = now
            return None


class _DashboardRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: DashboardHTTPServer

    def version_string(self) -> str:
        return "broxy-model-factory"

    def log_message(self, format: str, *args: Any) -> None:
        """Silence request logging to avoid leaking paths, tokens, or headers."""
        _ = (format, args)

    def log_error(self, format: str, *args: Any) -> None:
        """Silence default BaseHTTPRequestHandler error logging."""
        _ = (format, args)

    def send_error(
        self,
        code: int,
        message: str | None = None,
        explain: str | None = None,
    ) -> None:
        """Override default HTML error page so tracebacks and server internals never leak."""
        _ = (message, explain)
        payload = json.dumps({"error": f"http_{code}"}, ensure_ascii=False).encode("utf-8")
        self._write_raw_response(code, "application/json; charset=utf-8", payload)

    def _write_raw_response(
        self,
        status: int,
        content_type: str,
        body: bytes,
        extra_headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for header_name, header_val in SECURITY_HEADERS:
            self.send_header(header_name, header_val)
        for header_name, header_val in extra_headers:
            self.send_header(header_name, header_val)
        self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)
        self.close_connection = True

    def _send_guarded_text(
        self,
        status: int,
        content_type: str,
        body_text: str,
        *,
        location: str,
        extra_headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        findings = privacy_guard.scan_text(body_text, location=location)
        if findings:
            self._write_raw_response(
                500,
                "application/json; charset=utf-8",
                PRIVACY_BLOCKED_BYTES,
            )
            return
        encoded = body_text.encode("utf-8")
        self._write_raw_response(status, content_type, encoded, extra_headers=extra_headers)

    def _send_guarded_json(
        self,
        status: int,
        payload: Any,
        *,
        location: str,
        extra_headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        privacy_guard.assert_clean_payload(payload, location=location)
        body_text = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        self._send_guarded_text(
            status,
            "application/json; charset=utf-8",
            body_text,
            location=location,
            extra_headers=extra_headers,
        )

    def _send_static_error(
        self,
        status: int,
        code: str,
        *,
        extra_fields: dict[str, Any] | None = None,
        extra_headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        payload: dict[str, Any] = {"error": code}
        if extra_fields:
            payload.update(extra_fields)
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._write_raw_response(
            status,
            "application/json; charset=utf-8",
            encoded,
            extra_headers=extra_headers,
        )

    def _validate_host_header(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1 or hosts[0] != self.server.expected_host:
            self._send_static_error(403, "forbidden_host")
            return False
        return True

    def _validate_post_security(self, *, require_origin: bool = False) -> bool:
        origins = self.headers.get_all("Origin") or []
        if (origins or require_origin) and origins != [self.server.expected_origin]:
            self._send_static_error(403, "forbidden_origin")
            return False

        tokens = self.headers.get_all("X-Factory-Token") or []
        if (
            len(tokens) != 1
            or not tokens[0].isascii()
            or not secrets.compare_digest(tokens[0], self.server.csrf_token)
        ):
            self._send_static_error(403, "invalid_csrf_token")
            return False
        return True

    def _read_post_body(self, limit: int) -> bytes | None:
        lengths = self.headers.get_all("Content-Length") or ["0"]
        raw = lengths[0].strip()
        if (
            len(lengths) != 1
            or "Transfer-Encoding" in self.headers
            or not raw.isascii()
            or not raw.isdecimal()
        ):
            self._send_static_error(400, "invalid_content_length")
            return None
        significant = raw.lstrip("0") or "0"
        if len(significant) > len(str(limit)) or int(significant) > limit:
            self._send_static_error(413, "payload_too_large")
            return None
        length = int(significant)
        body = self.rfile.read(length)
        if len(body) != length:
            self._send_static_error(400, "incomplete_body")
            return None
        return body

    def _read_static_asset(self, filename: str) -> str:
        target = self.server.static_dir / filename
        resolved = privacy_guard.assert_path_allowed_for_read(target, [self.server.static_dir])
        if not resolved.is_file():
            raise FileNotFoundError(filename)
        return resolved.read_text(encoding="utf-8")

    def do_GET(self) -> None:
        if not self._validate_host_header():
            return
        parsed = urlsplit(self.path)
        path = parsed.path
        params = parse_qs(parsed.query, keep_blank_values=True)
        try:
            self._dispatch_get(path, params)
        except PrivacyViolationError:
            self._write_raw_response(
                500,
                "application/json; charset=utf-8",
                PRIVACY_BLOCKED_BYTES,
            )
        except ValidationError:
            self._send_static_error(400, "invalid_query_param")
        except FileNotFoundError:
            self._send_static_error(404, "not_found")
        except Exception:
            self._send_static_error(500, "internal_server_error")

    def _dispatch_get(self, path: str, params: dict[str, list[str]]) -> None:
        if path == "/":
            raw_html = self._read_static_asset("index.html")
            rendered = _inject_csrf_meta(raw_html, self.server.csrf_token)
            if self.server.autopilot_action_cb is not None:
                rendered = rendered.replace('data-actions="unavailable"', 'data-actions="available"', 1)
            self._send_guarded_text(
                200,
                "text/html; charset=utf-8",
                rendered,
                location="/",
            )
            return

        if path in STATIC_ASSET_ALLOWLIST:
            filename, content_type = STATIC_ASSET_ALLOWLIST[path]
            content = self._read_static_asset(filename)
            self._send_guarded_text(200, content_type, content, location=path)
            return

        if path == "/api/overview":
            payload = _build_overview_payload(self.server.store, bound_port=self.server.bound_port)
            self._send_guarded_json(200, payload, location=path)
            return

        if path == "/api/experiments":
            track = _parse_optional_enum(params, "track", ModelTrack)
            verdict = _parse_optional_enum(params, "verdict", Verdict)
            records = self.server.store.list_experiments(track=track, verdict=verdict)
            payload = {
                "count": len(records),
                "filters": {
                    "track": track.value if track is not None else None,
                    "verdict": verdict.value if verdict is not None else None,
                },
                "experiments": [_serialize_experiment(rec) for rec in records],
            }
            self._send_guarded_json(200, payload, location=path)
            return

        if path.startswith("/api/experiments/"):
            raw_id = path[len("/api/experiments/") :]
            exp_id = unquote(raw_id)
            if not exp_id or "/" in exp_id or "\\" in exp_id or "\x00" in exp_id:
                self._send_static_error(404, "not_found")
                return
            record = self.server.store.get_experiment(exp_id)
            if record is None:
                self._send_static_error(404, "experiment_not_found")
                return
            self._send_guarded_json(200, _serialize_experiment(record), location=path)
            return

        if path == "/api/backlog":
            track = _parse_optional_enum(params, "track", ModelTrack)
            status = _parse_optional_enum(params, "status", BacklogStatus)
            items = _sorted_backlog(self.server.store.list_backlog(track=track, status=status))
            payload = {
                "count": len(items),
                "filters": {
                    "track": track.value if track is not None else None,
                    "status": status.value if status is not None else None,
                },
                "items": [item.to_dict() for item in items],
            }
            self._send_guarded_json(200, payload, location=path)
            return

        if path == "/api/colab/status":
            limit = _parse_limit_param(params, default=50)
            quota = self.server.store.get_latest_quota()
            runs = self.server.store.list_colab_runs(limit=limit)
            policy = self.server.store.get_nightly_policy()
            unconfirmed = sum(1 for run in runs if run.state == ColabRunState.RELEASE_UNCONFIRMED)
            payload = {
                "quota": quota.to_dict() if quota is not None else None,
                "runs": [run.to_dict() for run in runs],
                "cu_rates_per_hour": dict(DEFAULT_CU_RATES_PER_HOUR),
                "nightly_policy": policy.to_dict(),
                "forecast": _compute_nightly_forecast(quota, policy),
                "refresh_configured": self.server.on_refresh_colab is not None,
                "sync_configured": self.server.on_sync_sources is not None,
                "refresh_cooldown_s": self.server.refresh_cooldown_s,
                "unconfirmed_releases": unconfirmed,
            }
            self._send_guarded_json(200, payload, location=path)
            return

        if path == "/api/cycles":
            self._send_guarded_json(200, {
                "cycles": self.server.cycles(),
                "configured": self.server.cycles_provider is not None,
            }, location=path)
            return

        if path == "/api/autopilot":
            self._send_guarded_json(200, {
                "autopilot": self.server.autopilot(),
                "configured": self.server.autopilot_provider is not None,
            }, location=path)
            return

        if path == "/api/export/static-snapshot":
            snapshot_html = render_static_snapshot_html(
                self.server.store, cycles=self.server.cycles(), autopilot_snapshot=self.server.autopilot()
            )
            self._send_guarded_text(
                200,
                "text/html; charset=utf-8",
                snapshot_html,
                location=path,
                extra_headers=(
                    (
                        "Content-Disposition",
                        'attachment; filename="broxy-model-factory-snapshot.html"',
                    ),
                ),
            )
            return

        self._send_static_error(404, "not_found")

    def do_POST(self) -> None:
        if not self._validate_host_header():
            return
        try:
            path = urlsplit(self.path).path
            is_action = path == "/api/autopilot/action"
            if not self._validate_post_security(require_origin=is_action):
                return
            body = self._read_post_body(MAX_ACTION_BODY_BYTES if is_action else MAX_POST_BODY_BYTES)
            if body is None:
                return
            if is_action:
                self._autopilot_action(path, body)
            else:
                self._dispatch_post(path)
        except PrivacyViolationError:
            self._write_raw_response(
                500,
                "application/json; charset=utf-8",
                PRIVACY_BLOCKED_BYTES,
            )
        except Exception:
            self._send_static_error(500, "internal_server_error")

    def _acquire_refresh_slot(self) -> bool:
        retry_after = self.server.try_acquire_refresh_slot()
        if retry_after is None:
            return True
        retry_int = max(1, math.ceil(retry_after))
        self._send_static_error(
            429,
            "rate_limited",
            extra_fields={"retry_after_s": round(retry_after, 2)},
            extra_headers=(("Retry-After", str(retry_int)),),
        )
        return False

    def _autopilot_action(self, path: str, body: bytes) -> None:
        if (
            len(self.headers.get_all("Content-Type") or []) != 1
            or self.headers.get_content_type() != "application/json"
        ):
            self._send_static_error(415, "unsupported_media_type")
            return
        try:
            payload = json.loads(
                body.decode("utf-8"),
                object_pairs_hook=_unique_fields,
                parse_constant=_finite_number,
                parse_float=_finite_number,
            )
            privacy_guard.assert_clean_payload(payload, location="autopilot_request")
        except PrivacyViolationError:
            self._send_static_error(400, "privacy_guard_blocked")
            return
        except (ValueError, RecursionError):
            self._send_static_error(400, "invalid_json")
            return
        action = payload.get("action") if isinstance(payload, dict) else None
        if not isinstance(action, str) or action not in AUTOPILOT_ACTIONS:
            self._send_static_error(400, "invalid_action")
            return
        if action == "arm_live" and payload.get("owner_approved_steps_1_2") is not True:
            self._send_static_error(400, "owner_approval_required")
            return
        callback = self.server.autopilot_action_cb
        if callback is None:
            self._send_static_error(503, "autopilot_not_configured")
            return
        if not self._acquire_refresh_slot():
            return
        try:
            result = callback(action, payload)
        except ValidationError:
            # Arbitrary exception messages can include private inputs or local paths.
            self._send_guarded_json(400, {
                "error": "validation_error",
                "message": "Автопилот отклонил команду. Проверьте режим и условия запуска.",
            }, location=path)
            return
        self._send_guarded_json(200, dict(result), location=path)

    def _dispatch_post(self, path: str) -> None:
        if path == "/api/colab/refresh":
            if self.server.on_refresh_colab is None:
                self._send_static_error(503, "colab_refresh_not_configured")
                return
            if not self._acquire_refresh_slot():
                return
            try:
                snapshot = self.server.on_refresh_colab()
            except PrivacyViolationError:
                raise
            except Exception:
                self._send_static_error(502, "colab_refresh_failed")
                return
            self._send_guarded_json(
                200,
                {"status": "ok", "quota": snapshot.to_dict()},
                location=path,
            )
            return

        if path == "/api/sync":
            if self.server.on_sync_sources is None:
                self._send_static_error(503, "sync_sources_not_configured")
                return
            try:
                result = self.server.on_sync_sources()
            except PrivacyViolationError:
                raise
            except Exception:
                self._send_static_error(502, "sync_sources_failed")
                return
            self._send_guarded_json(
                200,
                {
                    "status": "ok",
                    "result": result,
                    "sync_status": self.server.store.list_sync_status(),
                },
                location=path,
            )
            return

        self._send_static_error(404, "not_found")

    def _reject_unsupported_method(self) -> None:
        if not self._validate_host_header():
            return
        self._send_static_error(405, "method_not_allowed")

    def do_PUT(self) -> None:
        self._reject_unsupported_method()

    def do_DELETE(self) -> None:
        self._reject_unsupported_method()

    def do_PATCH(self) -> None:
        self._reject_unsupported_method()

    def do_OPTIONS(self) -> None:
        self._reject_unsupported_method()

    def do_HEAD(self) -> None:
        self._reject_unsupported_method()


def create_dashboard_server(
    store: DashboardStoreProtocol,
    *,
    host: str = ALLOWED_BIND_HOST,
    port: int = 8765,
    on_refresh_colab: Callable[[], ColabQuotaSnapshot] | None = None,
    on_sync_sources: Callable[[], dict[str, Any]] | None = None,
    cycles_provider: Callable[[], Sequence[Mapping[str, Any]]] | None = None,
    autopilot_provider: Callable[[], Mapping[str, Any]] | None = None,
    autopilot_action_cb: Callable[[str, Mapping[str, Any]], Mapping[str, Any]] | None = None,
    refresh_cooldown_s: float = 5.0,
    static_dir: Path | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> DashboardHTTPServer:
    """Create a loopback-only Zero-Trace dashboard HTTP server."""
    return DashboardHTTPServer(
        store,
        host=host,
        port=port,
        on_refresh_colab=on_refresh_colab,
        on_sync_sources=on_sync_sources,
        cycles_provider=cycles_provider,
        autopilot_provider=autopilot_provider,
        autopilot_action_cb=autopilot_action_cb,
        refresh_cooldown_s=refresh_cooldown_s,
        static_dir=static_dir,
        clock=clock,
    )


# ---------------------------------------------------------------------------
# Self-Contained Static HTML Snapshot Renderer (zero CDN, inline SVG & CSS)
# ---------------------------------------------------------------------------

def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _fmt_opt_int(value: int | None) -> str:
    return "н/д" if value is None else str(value)


def _fmt_opt_pct(value: float | None) -> str:
    return "н/д" if value is None else f"{value * 100.0:.1f}%"


def _fmt_opt_float(value: float | None, suffix: str = "", digits: int = 1) -> str:
    if value is None:
        return "н/д"
    return f"{value:.{digits}f}{suffix}"


def _verdict_css_class(verdict_value: str) -> str:
    mapping = {
        Verdict.PROMOTE_CANDIDATE.value: "badge-promote",
        Verdict.HOLD.value: "badge-hold",
        Verdict.DROP.value: "badge-drop",
        Verdict.BASELINE_CHAMPION.value: "badge-champion",
    }
    return mapping.get(verdict_value, "badge-neutral")


def _priority_css_class(priority: str) -> str:
    mapping = {
        "P0": "prio-p0",
        "P1": "prio-p1",
        "P2": "prio-p2",
        "ARCHIVED": "prio-archived",
    }
    return mapping.get(priority, "prio-archived")


def _render_gate2_svg(series: list[dict[str, Any]]) -> str:
    width = 560
    height = 240
    if not series:
        return (
            f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="Gate 2 прогресс" '
            f'class="chart-svg">'
            f'<rect x="0" y="0" width="{width}" height="{height}" rx="12" fill="#faf9f5"/>'
            f'<text x="{width // 2}" y="{height // 2}" text-anchor="middle" '
            f'fill="#64748b" font-size="13">Пока нет прогонов трека Gate 2 · 152-ФЗ</text>'
            f"</svg>"
        )

    items = series[-6:]
    max_val = 10
    for item in items:
        for key in ("canary_recall_leaks", "canary_clean_fp", "baseline_recall_leaks"):
            val = item.get(key)
            if isinstance(val, int) and val > max_val:
                max_val = val
    max_scale = max(10, int(math.ceil(max_val / 5.0) * 5))

    pad_left = 42
    pad_right = 18
    pad_top = 34
    pad_bottom = 52
    plot_w = width - pad_left - pad_right
    plot_h = height - pad_top - pad_bottom

    parts: list[str] = [
        f'<svg viewBox="0 0 {width} {height}" role="img" '
        f'aria-label="График Gate 2: утечки и ложные срабатывания" class="chart-svg">',
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="12" fill="#faf9f5"/>',
        # Legend
        '<rect x="42" y="10" width="10" height="10" rx="2" fill="#2563eb"/>',
        '<text x="56" y="19" fill="#334155" font-size="11">Утечки (кандидат)</text>',
        '<rect x="172" y="10" width="10" height="10" rx="2" fill="#d97706"/>',
        '<text x="186" y="19" fill="#334155" font-size="11">Ложные на чистых</text>',
        '<rect x="308" y="10" width="10" height="10" rx="2" fill="#94a3b8"/>',
        '<text x="322" y="19" fill="#334155" font-size="11">Утечки (база до)</text>',
    ]

    for tick in range(0, 5):
        val = int(round(max_scale * tick / 4))
        y = pad_top + plot_h - (plot_h * tick / 4)
        parts.append(
            f'<line x1="{pad_left}" y1="{y:.1f}" x2="{width - pad_right}" y2="{y:.1f}" '
            f'stroke="#e2e0d6" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{pad_left - 6}" y="{y + 4:.1f}" text-anchor="end" '
            f'fill="#64748b" font-size="10">{val}</text>'
        )

    slot_w = plot_w / len(items)
    bar_w = min(20.0, max(10.0, slot_w * 0.22))

    for idx, item in enumerate(items):
        cx = pad_left + slot_w * idx + slot_w / 2.0
        base_leaks = item.get("baseline_recall_leaks")
        cand_leaks = item.get("canary_recall_leaks")
        clean_fp = item.get("canary_clean_fp")

        bars = [
            (base_leaks, -bar_w - 2, "#94a3b8"),
            (cand_leaks, 0.0, "#2563eb"),
            (clean_fp, bar_w + 2, "#d97706"),
        ]
        for raw_v, offset_x, color in bars:
            if not isinstance(raw_v, int):
                continue
            bar_h = (raw_v / max_scale) * plot_h
            x = cx + offset_x - bar_w / 2.0
            y = pad_top + plot_h - bar_h
            parts.append(
                f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" '
                f'height="{max(2.0, bar_h):.1f}" rx="3" fill="{color}"/>'
            )
            parts.append(
                f'<text x="{x + bar_w / 2.0:.1f}" y="{max(pad_top + 10, y - 4):.1f}" '
                f'text-anchor="middle" fill="#1e293b" font-size="10" font-weight="600">{raw_v}</text>'
            )

        label = _esc(item.get("short_label", ""))
        verdict_code = str(item.get("verdict", ""))
        parts.append(
            f'<text x="{cx:.1f}" y="{height - 28}" text-anchor="middle" '
            f'fill="#1e293b" font-size="10" font-weight="600">{label}</text>'
        )
        parts.append(
            f'<text x="{cx:.1f}" y="{height - 14}" text-anchor="middle" '
            f'fill="#64748b" font-size="9">{_esc(verdict_code)}</text>'
        )

    parts.append("</svg>")
    return "".join(parts)


def _render_economics_svg(
    forecast: dict[str, Any],
    distill_summary: dict[str, Any],
) -> str:
    width = 560
    height = 240
    balance = forecast.get("balance_cu")
    reserve = float(forecast.get("reserve_cu", 25.0))
    spendable = forecast.get("spendable_cu")
    t4_cycles = forecast.get("t4_cycles_remaining")
    l4_cycles = forecast.get("l4_cycles_remaining")
    cycle_usd = float(forecast.get("usd_per_cycle", 0.2074))
    triplets = int(forecast.get("accepted_triplets_per_cycle", 2000))
    total_usd = float(distill_summary.get("total_cost_usd", 0.0))

    bar_x = 24
    bar_w = width - 48
    total_ref = max(reserve * 1.5, float(balance or 0.0), 100.0)
    bal_val = float(balance or 0.0)
    res_shown = min(bal_val, reserve) if balance is not None else 0.0
    spend_shown = max(0.0, bal_val - reserve) if balance is not None else 0.0
    res_w = (res_shown / total_ref) * bar_w
    spend_w = (spend_shown / total_ref) * bar_w

    t4_text = "н/д" if t4_cycles is None else f"{t4_cycles} циклов"
    l4_text = "н/д" if l4_cycles is None else f"{l4_cycles} циклов"
    bal_text = "нет данных" if balance is None else f"{balance:.2f} CU"
    spend_text = "н/д" if spendable is None else f"{spendable:.2f} CU"

    t4_bar_w = min(220.0, float(t4_cycles or 0) * 4.0)
    l4_bar_w = min(220.0, float(l4_cycles or 0) * 10.0)

    return (
        f'<svg viewBox="0 0 {width} {height}" role="img" '
        f'aria-label="Баланс Colab CU и экономика DeepSeek" class="chart-svg">'
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="12" fill="#faf9f5"/>'
        f'<text x="24" y="26" fill="#1e293b" font-size="12" font-weight="700">'
        f"Баланс Colab: {_esc(bal_text)} (резерв {reserve:.0f} CU · доступно {_esc(spend_text)})"
        f"</text>"
        f'<rect x="{bar_x}" y="38" width="{bar_w}" height="24" rx="6" fill="#e5e7eb"/>'
        f'<rect x="{bar_x}" y="38" width="{res_w:.1f}" height="24" rx="6" fill="#f59e0b"/>'
        f'<rect x="{bar_x + res_w:.1f}" y="38" width="{spend_w:.1f}" height="24" rx="4" fill="#10b981"/>'
        f'<text x="24" y="80" fill="#92400e" font-size="10">■ Неснижаемый резерв ({reserve:.0f} CU)</text>'
        f'<text x="230" y="80" fill="#047857" font-size="10">■ Доступно на обучение ({_esc(spend_text)})</text>'
        # T4 / L4 bars
        f'<text x="24" y="114" fill="#334155" font-size="11" font-weight="600">Colab T4 (1.96 CU/ч · 1.47 CU/цикл)</text>'
        f'<rect x="260" y="102" width="220" height="16" rx="4" fill="#e2e8f0"/>'
        f'<rect x="260" y="102" width="{max(4.0, t4_bar_w):.1f}" height="16" rx="4" fill="#2563eb"/>'
        f'<text x="488" y="114" fill="#1e293b" font-size="11" font-weight="700">{_esc(t4_text)}</text>'
        f'<text x="24" y="146" fill="#334155" font-size="11" font-weight="600">Colab L4 (4.82 CU/ч · 3.62 CU/цикл)</text>'
        f'<rect x="260" y="134" width="220" height="16" rx="4" fill="#e2e8f0"/>'
        f'<rect x="260" y="134" width="{max(4.0, l4_bar_w):.1f}" height="16" rx="4" fill="#7c3aed"/>'
        f'<text x="488" y="146" fill="#1e293b" font-size="11" font-weight="700">{_esc(l4_text)}</text>'
        # DeepSeek callout box
        f'<rect x="24" y="170" width="{bar_w}" height="52" rx="8" fill="#ffffff" stroke="#e4e2da"/>'
        f'<text x="38" y="191" fill="#0f172a" font-size="11" font-weight="700">'
        f"DeepSeek Zero-CoT: ${cycle_usd:.4f} за цикл ({triplets} принятых триплетов, $0.1037 / 1k)"
        f"</text>"
        f'<text x="38" y="210" fill="#475569" font-size="11">'
        f"Суммарный учтённый расход дистилляции: ${total_usd:.4f} · сохранённых цепочек рассуждений: 0"
        f"</text>"
        f"</svg>"
    )


def _render_snapshot_eval_rows(exp: ExperimentRecord) -> str:
    base: EvalSnapshot | None = exp.baseline_eval
    cand: EvalSnapshot = exp.candidate_eval
    rows = [
        ("Утечки на canary", _fmt_opt_int(base.canary_recall_leaks if base else None), _fmt_opt_int(cand.canary_recall_leaks)),
        ("Пропуски full-span", _fmt_opt_int(base.canary_fullspan_misses if base else None), _fmt_opt_int(cand.canary_fullspan_misses)),
        ("Каскадные утечки", _fmt_opt_int(base.canary_cascade_leaks if base else None), _fmt_opt_int(cand.canary_cascade_leaks)),
        ("Ложные на чистых", _fmt_opt_int(base.canary_clean_fp if base else None), _fmt_opt_int(cand.canary_clean_fp)),
        ("Быстрый выход", _fmt_opt_pct(base.canary_clean_fast_exit_rate if base else None), _fmt_opt_pct(cand.canary_clean_fast_exit_rate)),
        ("Пик памяти VmHWM", _fmt_opt_float(base.vmhwm_mib if (base and base.vmhwm_mib > 0) else None, " MiB"), _fmt_opt_float(cand.vmhwm_mib if cand.vmhwm_mib > 0 else None, " MiB")),
        ("Размер модели", _fmt_opt_float(base.model_size_mib if (base and base.model_size_mib > 0) else None, " MiB"), _fmt_opt_float(cand.model_size_mib if cand.model_size_mib > 0 else None, " MiB")),
    ]
    tr_html = [
        f"<tr><td>{_esc(label)}</td><td class=\"mono\">{_esc(b_val)}</td><td class=\"mono\">{_esc(c_val)}</td></tr>"
        for label, b_val, c_val in rows
    ]
    return "".join(tr_html)


def _render_snapshot_card(exp: ExperimentRecord) -> str:
    card = exp.plain_card
    verdict_cls = _verdict_css_class(exp.verdict.value)
    track_label = _TRACK_LABELS_RU.get(exp.track.value, exp.track.value)
    verdict_label = (
        card.verdict_badge_ru
        if card is not None
        else _VERDICT_LABELS_RU.get(exp.verdict.value, exp.verdict.value)
    )
    title = card.title_ru if card is not None else exp.name_ru
    benefit = card.user_benefit_ru if card is not None else exp.user_value_ru
    sec1 = card.section_1_model_role_ru if card is not None else exp.user_value_ru
    sec2 = card.section_2_before_state_ru if card is not None else exp.before_summary_ru
    sec3 = (
        card.section_3_dataset_ru
        if card is not None
        else f"{exp.dataset.name}: {exp.dataset.row_count} примеров. {exp.dataset.dedup_summary_ru}"
    )
    sec4 = (
        card.section_4_training_ru
        if card is not None
        else f"{exp.training.hardware_label}, {exp.training.cu_spent:.2f} CU. {exp.training.method_ru}"
    )
    sec5 = (
        card.section_5_distillation_ru
        if card is not None
        else f"{exp.distillation.why_ru} (${exp.distillation.cost_usd:.4f})"
    )
    sec6 = card.section_6_result_explainer_ru if card is not None else exp.verification.summary_ru
    lessons = card.lessons_ru if card is not None else exp.verification.lessons_ru
    return_trigger = card.return_trigger_ru if card is not None else exp.verification.return_trigger_ru
    next_step = card.next_step_ru if card is not None else exp.verification.next_action_detail_ru

    lessons_html = "".join(f"<li>{_esc(item)}</li>" for item in lessons) or "<li>Без дополнительных заметок.</li>"
    return (
        f'<article class="exp-card" id="experiment-{_esc(exp.experiment_id)}">'
        '<div class="exp-head">'
        f'<div><div class="meta-line"><span class="pill">{_esc(track_label)}</span>'
        f'<span class="pill mono">{_esc(exp.experiment_id)}</span>'
        f'<span class="pill">{_esc(exp.date_utc)}</span></div>'
        f'<h3>{_esc(title)}</h3></div>'
        f'<span class="badge {verdict_cls}">{_esc(verdict_label)}</span>'
        "</div>"
        f'<div class="benefit-box"><strong>Что это даёт пользователю Broxy:</strong> {_esc(benefit)}</div>'
        '<table class="metrics-tbl"><thead><tr><th>Метрика</th><th>До (база)</th><th>После (кандидат)</th></tr></thead>'
        f"<tbody>{_render_snapshot_eval_rows(exp)}</tbody></table>"
        '<div class="sections-grid">'
        f'<div class="sec"><h4>1. Что за модель и зачем она Broxy</h4><p>{_esc(sec1)}</p></div>'
        f'<div class="sec"><h4>2. Какой была до тренировки</h4><p>{_esc(sec2)}</p></div>'
        f'<div class="sec"><h4>3. Где взяли и как проверили датасет</h4><p>{_esc(sec3)}</p></div>'
        f'<div class="sec"><h4>4. Как тренировали</h4><p>{_esc(sec4)}</p></div>'
        f'<div class="sec"><h4>5. Дистилляция DeepSeek</h4><p>{_esc(sec5)}</p></div>'
        f'<div class="sec"><h4>6. Объяснялка результата простыми словами</h4><p>{_esc(sec6)}</p></div>'
        "</div>"
        '<div class="exp-foot">'
        f'<div><strong>Уроки:</strong><ul>{lessons_html}</ul></div>'
        f'<div><p><strong>Триггер возврата:</strong> {_esc(return_trigger)}</p>'
        f'<p><strong>Следующий шаг:</strong> {_esc(next_step)}</p></div>'
        "</div>"
        "</article>"
    )


def _snapshot_cycles(cycles: Sequence[Mapping[str, Any]]) -> str:
    if not cycles:
        return '<p class="muted">Пока нет циклов. Здесь появятся этапы и результаты первого запуска.</p>'
    rows = []
    for cycle in cycles:
        plan = cycle.get("plan") or {}
        slices = plan.get("target_slices") or cycle.get("target_slices") or []
        targets = ", ".join(
            str(item.get("slice_id", "")) if isinstance(item, Mapping) else str(item)
            for item in slices
        )
        backend = plan.get("backend") or cycle.get("backend")
        stage = cycle.get("state") or cycle.get("stage")
        verdict = cycle.get("verdict") or "Пока нет"
        accepted = (cycle.get("synth_summary") or {}).get("accepted_triplets", cycle.get("accepted_triplets"))
        exp_id = cycle.get("produced_experiment_id")
        link = f'<a href="#experiment-{_esc(exp_id)}">{_esc(exp_id)}</a>' if exp_id else "Нет"
        rows.append(
            f'<tr><td>{_esc(cycle.get("cycle_id", ""))}<br>{_esc(cycle.get("updated_at_utc", ""))}</td>'
            f'<td><span class="badge badge-neutral">{_esc(stage or "Нет данных")}</span></td>'
            f'<td>{_esc(targets or "Нет данных")}</td>'
            f'<td>{_esc(_fmt_opt_int(accepted))} · {_esc(cycle.get("actual_usd_spent", "н/д"))} $</td>'
            f'<td>{_esc(_BACKEND_LABELS_RU.get(backend, backend or "н/д"))} · '
            f'{_esc(cycle.get("actual_cu_spent", "н/д"))} CU</td>'
            f'<td><span class="badge {_verdict_css_class(verdict)}">{_esc(verdict)}</span></td>'
            f'<td>{link}</td><td>{_esc(cycle.get("followup_backlog_id") or "Нет")}</td></tr>'
        )
    produced = sum(bool(c.get("produced_experiment_id")) for c in cycles)
    return (
        f'<p>Всего циклов {len(rows)} · С экспериментом {produced}</p>'
        '<div class="table-wrap"><table><thead><tr><th>Цикл · UTC</th><th>Этап</th>'
        '<th>Целевые срезы</th><th>Zero-CoT · принято и потрачено</th><th>Обучение</th>'
        '<th>Вердикт</th><th>Эксперимент</th><th>Следующая задача</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table></div>'
    )


def _snapshot_meter(decision: Mapping[str, Any], key: str, label: str) -> str:
    used, cap = decision.get(f"{key}_used"), decision.get(f"{key}_cap")
    if used is None or cap is None:
        return f'<div>{label} · нет данных</div>'
    # HTML progress requires a positive max. A zero cap leaves no budget available.
    value = min(max(used, 0), cap) if cap > 0 else 1
    return (
        f'<label>{label} · <strong>{_esc(used)} / {_esc(cap)}</strong>'
        f'<progress value="{_esc(value)}" max="{_esc(cap if cap > 0 else 1)}"></progress></label>'
    )


def _snapshot_ticks(ticks: Sequence[Mapping[str, Any]]) -> str:
    if not ticks:
        return '<p class="muted">Проверок пока нет.</p>'
    rows = []
    for tick in ticks:
        decision = tick.get("decision") or tick
        dry = decision.get("effective_dry_run", tick.get("dry_run"))
        mode = "Тест / Dry-Run" if dry is True else "Боевой / Live" if dry is False else "н/д"
        values = (
            tick.get("timestamp_utc"), tick.get("status") or decision.get("status"),
            tick.get("window") or decision.get("active_window"), decision.get("selected_backlog_id"),
            mode, tick.get("cu_spent"), tick.get("usd_spent"),
            tick.get("reason_ru") or decision.get("reason_ru"),
        )
        cells = "".join(f'<td>{_esc(value if value is not None else "н/д")}</td>' for value in values)
        rows.append(f"<tr>{cells}</tr>")
    return (
        '<div class="table-wrap"><table><thead><tr><th>Время UTC</th><th>Статус</th>'
        '<th>Период</th><th>Задача</th><th>Режим</th><th>CU</th><th>$</th><th>Причина</th>'
        f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
    )


def _snapshot_autopilot(snapshot: Mapping[str, Any]) -> str:
    config = snapshot.get("config") or {}
    decision = snapshot.get("decision") or {}
    mode = config.get("mode", "DISARMED")
    status = decision.get("status", mode)
    labels = {
        "DISARMED": "ВЫКЛЮЧЕН", "ARMED_DRY_RUN": "ТЕСТ", "ARMED_LIVE": "АКТИВЕН",
        "PAUSED_BUDGET": "ЛИМИТ БЮДЖЕТА", "TRIPPED_CIRCUIT_BREAKER": "ЗАЩИТА",
        "BLOCKED_UNCONFIRMED_RELEASE": "БЛОК VM",
    }
    window = {"day": "День", "night": "Ночь"}.get(decision.get("active_window"), "Текущий период")
    meters = "".join(
        _snapshot_meter(decision, f"{period}_{unit}", f"{title} · {symbol}")
        for unit, symbol in (("cu", "CU"), ("usd", "$"))
        for period, title in (("window", window), ("daily", "За 24 часа"))
    )
    primary = mode if status in ("READY", "RUNNING") else status
    secondary = ""
    if primary != mode:
        secondary = f' · Выбранный режим · {_esc(mode)}'
    elif status != mode:
        secondary = f' · Статус · {_esc(status)}'
    return (
        f'<strong>{labels.get(primary, "Статус")} / {_esc(primary)}</strong>{secondary}'
        f'<p>{_esc(decision.get("reason_ru") or "Причина не указана.")}</p>'
        f'<div class="sections-grid">{meters}</div>'
        f'<p>Минимальный резерв · {_esc(config.get("min_reserve_cu", "н/д"))} CU</p>'
        '<fieldset disabled><legend>Снимок только для чтения. Управление доступно в локальной панели.</legend>'
        '<button>Тестовый тик (Dry-Run)</button> <button>Включить тест 24/7 (Dry-Run)</button> '
        '<label><input type="checkbox"> Подтверждаю приёмку Ступенек 1 и 2</label> '
        '<button>Включить боевой 24/7 (Live)</button> <button>Остановить (Disarm)</button> '
        '<button>Сбросить защиту (Reset Breaker)</button></fieldset>'
        '<h3>Последние проверки / Ticks</h3>'
        + _snapshot_ticks(snapshot.get("recent_ticks") or [])
    )


def render_static_snapshot_html(
    store: DashboardStoreProtocol,
    cycles: Sequence[Mapping[str, Any]] = (),
    autopilot_snapshot: Mapping[str, Any] | None = None,
) -> str:
    """Render a self-contained Zero-Trace HTML snapshot (inline CSS + inline SVG, zero external links)."""
    overview = _build_overview_payload(store, bound_port=None)
    experiments = store.list_experiments()
    backlog = _sorted_backlog(store.list_backlog())
    cycles = [dict(row) for row in cycles]
    autopilot = _disarmed_snapshot() if autopilot_snapshot is None else dict(autopilot_snapshot)
    data = {
        "overview": overview,
        "experiments": [_serialize_experiment(exp) for exp in experiments],
        "backlog": [item.to_dict() for item in backlog],
        "cycles": cycles,
        "autopilot": autopilot,
    }
    privacy_guard.assert_clean_payload(data, location="static_snapshot")
    # Inert, parseable JSON. No tags or character references can form inside the template.
    embedded = json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    embedded = embedded.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    counts = overview["counts"]
    forecast = overview["nightly_forecast"]
    distill = overview["distillation_summary"]
    champion = overview["champion"]
    shield = overview["zero_trace_shield"]

    balance_str = "нет данных" if forecast["balance_cu"] is None else f"{forecast['balance_cu']:.2f} CU"
    spendable_str = "н/д" if forecast["spendable_cu"] is None else f"{forecast['spendable_cu']:.2f} CU"
    t4_rem = "н/д" if forecast["t4_cycles_remaining"] is None else str(forecast["t4_cycles_remaining"])
    l4_rem = "н/д" if forecast["l4_cycles_remaining"] is None else str(forecast["l4_cycles_remaining"])

    champion_block = (
        '<div class="champion-banner">'
        '<div class="champion-tag">Текущий чемпион</div>'
        f'<h2>{_esc(champion["name_ru"])}</h2>'
        f'<p>{_esc(champion["user_value_ru"])}</p>'
        f'<p class="muted">{_esc(champion["after_summary_ru"])}</p>'
        "</div>"
        if champion is not None
        else '<div class="champion-banner"><h2>Чемпион ещё не зафиксирован</h2></div>'
    )

    ladder_html = "".join(
        f'<div class="ladder-item"><span class="pill">{_esc(step["status_ru"])}</span>'
        f'<strong>{_esc(step["title_ru"])}</strong><p>{_esc(step["summary_ru"])}</p></div>'
        for step in overview["ladder"]
    )

    backlog_rows = "".join(
        "<tr>"
        f'<td><span class="prio {_priority_css_class(item.priority)}">{_esc(item.priority)}</span></td>'
        f'<td><strong>{_esc(item.title_ru)}</strong><div class="muted">{_esc(item.user_benefit_ru)}</div></td>'
        f'<td>{_esc(_TRACK_LABELS_RU.get(item.track.value, item.track.value))}</td>'
        f'<td>{_esc(_BACKEND_LABELS_RU.get(item.recommended_backend.value, item.recommended_backend.value))}</td>'
        f'<td class="mono">{item.estimated_cu:.2f} CU / ${item.estimated_usd:.2f}</td>'
        f'<td>{_esc(_BACKLOG_STATUS_LABELS_RU.get(item.status.value, item.status.value))}</td>'
        f'<td>{_esc(item.return_trigger_ru)}</td>'
        "</tr>"
        for item in backlog
    ) or '<tr><td colspan="7" class="muted">Очередь моделей пока пуста.</td></tr>'

    cards_html = "".join(_render_snapshot_card(exp) for exp in experiments) or (
        '<p class="muted">Эксперименты пока не записаны в реестр.</p>'
    )

    gate2_svg = _render_gate2_svg(overview["gate2_series"])
    econ_svg = _render_economics_svg(forecast, distill)

    html_doc = f"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Фабрика моделей Broxy · автономный отчёт</title>
<style>
  :root {{
    --bg: #f6f5f1;
    --card: #ffffff;
    --border: #e4e2da;
    --ink: #181c24;
    --muted: #525a6a;
    --accent: #1d4ed8;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px 16px 48px;
    background: var(--bg);
    color: var(--ink);
    font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1180px; margin: 0 auto; }}
  header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 20px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--border);
  }}
  header h1 {{ margin: 0; font-size: 24px; }}
  .shield-row {{ display: flex; flex-wrap: wrap; gap: 8px; }}
  .shield-pill {{
    background: #ecfdf5;
    color: #065f46;
    border: 1px solid #a7f3d0;
    border-radius: 999px;
    padding: 4px 10px;
    font-size: 12px;
    font-weight: 600;
  }}
  .champion-banner {{
    background: linear-gradient(135deg, #eff6ff 0%, #ffffff 70%);
    border: 1px solid #bfdbfe;
    border-radius: 14px;
    padding: 18px 20px;
    margin-bottom: 18px;
  }}
  .champion-tag {{
    display: inline-block;
    background: #1d4ed8;
    color: #ffffff;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    padding: 3px 9px;
    border-radius: 999px;
    margin-bottom: 8px;
  }}
  .champion-banner h2 {{ margin: 0 0 6px; font-size: 20px; }}
  .champion-banner p {{ margin: 4px 0; }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 14px;
    margin-bottom: 18px;
  }}
  .kpi {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 14px 16px;
  }}
  .kpi-label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.03em; }}
  .kpi-value {{ font-size: 24px; font-weight: 700; margin: 6px 0 4px; }}
  .kpi-sub {{ font-size: 12px; color: var(--muted); }}
  .charts-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
    gap: 16px;
    margin-bottom: 22px;
  }}
  .panel {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 16px 18px;
    margin-bottom: 18px;
  }}
  .panel h2 {{ margin: 0 0 12px; font-size: 17px; }}
  .chart-svg {{ width: 100%; height: auto; display: block; }}
  .ladder-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 12px;
  }}
  .ladder-item {{
    background: #faf9f5;
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px;
  }}
  .ladder-item strong {{ display: block; margin: 6px 0 4px; }}
  .ladder-item p {{ margin: 0; font-size: 13px; color: var(--muted); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ font-size: 12px; color: var(--muted); background: #faf9f5; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
  .muted {{ color: var(--muted); font-size: 13px; }}
  .pill {{
    display: inline-block;
    background: #f1f5f9;
    color: #334155;
    border-radius: 999px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 600;
    margin-right: 6px;
  }}
  .badge {{
    display: inline-block;
    border-radius: 999px;
    padding: 4px 10px;
    font-size: 12px;
    font-weight: 700;
    white-space: nowrap;
  }}
  .badge-promote {{ background: #ecfdf5; color: #047857; border: 1px solid #a7f3d0; }}
  .badge-hold {{ background: #fffbeb; color: #b45309; border: 1px solid #fde68a; }}
  .badge-drop {{ background: #fff1f2; color: #be123c; border: 1px solid #fecdd3; }}
  .badge-champion {{ background: #eff6ff; color: #1d4ed8; border: 1px solid #bfdbfe; }}
  .badge-neutral {{ background: #f1f5f9; color: #334155; }}
  .prio {{ display: inline-block; border-radius: 6px; padding: 2px 7px; font-size: 11px; font-weight: 700; }}
  .prio-p0 {{ background: #fee2e2; color: #b91c1c; }}
  .prio-p1 {{ background: #e0e7ff; color: #3730a3; }}
  .prio-p2 {{ background: #e0f2fe; color: #0369a1; }}
  .prio-archived {{ background: #f1f5f9; color: #475569; }}
  .exp-card {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 18px 20px;
    margin-bottom: 16px;
  }}
  .exp-head {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-start;
    gap: 10px;
    margin-bottom: 12px;
  }}
  .exp-head h3 {{ margin: 6px 0 0; font-size: 18px; }}
  .meta-line {{ display: flex; flex-wrap: wrap; gap: 4px; }}
  .benefit-box {{
    background: #f0fdf4;
    border: 1px solid #bbf7d0;
    border-radius: 10px;
    padding: 10px 14px;
    margin-bottom: 14px;
    font-size: 14px;
  }}
  .metrics-tbl {{ margin-bottom: 14px; }}
  .sections-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(290px, 1fr));
    gap: 12px;
    margin-bottom: 14px;
  }}
  .sec {{
    background: #faf9f5;
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px;
  }}
  .sec h4 {{ margin: 0 0 6px; font-size: 13px; color: #1e293b; }}
  .sec p {{ margin: 0; font-size: 13px; color: #334155; }}
  .exp-foot {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: 12px;
    padding-top: 10px;
    border-top: 1px solid var(--border);
    font-size: 13px;
  }}
  .table-wrap {{ width: 100%; overflow-x: auto; }}
  progress {{ display: block; width: 100%; accent-color: var(--accent); }}
  fieldset {{ min-width: 0; border: 1px solid var(--border); border-radius: 10px; }}
  fieldset button {{ margin: 4px; padding: 6px; }}
  .exp-foot ul {{ margin: 6px 0 0; padding-left: 18px; }}
  .exp-foot p {{ margin: 0 0 8px; }}
</style>
</head>
<body>
<template id="snapshot-data">{embedded}</template>
<div class="wrap">
  <header>
    <div>
      <h1>Фабрика моделей Broxy</h1>
      <div class="muted">Автономный Zero-Trace снимок состояния моделей, бюджета и очереди</div>
    </div>
    <div class="shield-row">
      <span class="shield-pill">Только 127.0.0.1</span>
      <span class="shield-pill">{int(shield["real_pii_count"])} реальных ПДн</span>
      <span class="shield-pill">{int(shield["reasoning_tokens_saved"])} цепочек рассуждений</span>
      <span class="shield-pill">ood-exam-v3 заблокирован</span>
    </div>
  </header>

  {champion_block}

  <section class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">Баланс Colab CU</div>
      <div class="kpi-value mono">{_esc(balance_str)}</div>
      <div class="kpi-sub">Доступно сверх резерва 25 CU: {_esc(spendable_str)} (T4: {_esc(t4_rem)} · L4: {_esc(l4_rem)})</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Дистилляция DeepSeek</div>
      <div class="kpi-value mono">${distill["total_cost_usd"]:.4f}</div>
      <div class="kpi-sub">${distill["usd_per_1k_accepted"]:.4f} / 1k триплетов · ${distill["typical_cycle_usd"]:.4f} / цикл</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Эксперименты</div>
      <div class="kpi-value mono">{counts["total_experiments"]}</div>
      <div class="kpi-sub">Чемпион: {counts["by_verdict"]["BASELINE_CHAMPION"]} · Кандидаты: {counts["by_verdict"]["PROMOTE_CANDIDATE"]} · HOLD: {counts["by_verdict"]["HOLD"]} · DROP: {counts["by_verdict"]["DROP"]}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Очередь моделей</div>
      <div class="kpi-value mono">{counts["backlog_total"]}</div>
      <div class="kpi-sub">P0: {counts["backlog_by_priority"]["P0"]} · P1: {counts["backlog_by_priority"]["P1"]} · P2: {counts["backlog_by_priority"]["P2"]} · Архив: {counts["backlog_by_priority"]["ARCHIVED"]}</div>
    </div>
  </section>

  <section class="charts-grid">
    <div class="panel">
      <h2>Gate 2 · Прогресс метрик (до и после)</h2>
      {gate2_svg}
    </div>
    <div class="panel">
      <h2>Экономика Colab CU и ночных циклов</h2>
      {econ_svg}
    </div>
  </section>

  <section class="panel">
    <h2>Ступеньки развития (1 / 2 / 3)</h2>
    <div class="ladder-grid">{ladder_html}</div>
  </section>

  <section class="panel">
    <h2>Приоритетная очередь моделей (Backlog)</h2>
    <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Приоритет</th>
          <th>Задача и польза</th>
          <th>Трек</th>
          <th>Железо</th>
          <th>Оценка</th>
          <th>Статус</th>
          <th>Триггер возврата</th>
        </tr>
      </thead>
      <tbody>{backlog_rows}</tbody>
    </table>
    </div>
  </section>

  <section class="panel">
    <h2>Замкнутый цикл (Ступенька 2)</h2>
    {_snapshot_cycles(cycles)}
  </section>

  <section class="panel">
    <h2>Автопилот 24/7 (Ступенька 3)</h2>
    {_snapshot_autopilot(autopilot)}
  </section>

  <section>
    <h2>Карточки экспериментов простыми словами</h2>
    {cards_html}
  </section>
</div>
</body>
</html>
"""
    privacy_guard.assert_clean_text(html_doc, location="static_snapshot")
    return html_doc

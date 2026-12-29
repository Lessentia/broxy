"""Pure Sans-I/O Google Colab quota, routing, preflight, detached argv, and remote status policies.

Zero subprocesses, zero filesystem I/O, zero wall-clock calls, zero `assert` statements.
All timestamps, stdout/stderr outputs, and payloads are passed in explicitly as arguments.
"""

from __future__ import annotations

from dataclasses import dataclass
import hmac
import math
from pathlib import Path
import re
from typing import Any, Mapping
import uuid

from model_factory.domain.privacy_guard import scan_payload
from model_factory.domain.types import (
    ColabQuotaPolicy,
    ColabQuotaSnapshot,
    ComputeBackend,
    ModelRole,
    ModelTrack,
    ValidationError,
    require_bool,
    require_float,
    require_int,
    require_str,
)


_BALANCE_LINE_RE = re.compile(r"^Current balance:\s*([0-9]+(?:\.[0-9]+)?)\s+compute units$")
_USAGE_RATE_LINE_RE = re.compile(r"^Usage rate:\s*([0-9]+(?:\.[0-9]+)?)/hr$")
_ACTIVE_ASSIGNMENTS_LINE_RE = re.compile(r"^Active assignments:\s*(\d+)$")

_BALANCE_PREFIX_RE = re.compile(r"^Current balance:", re.IGNORECASE)
_USAGE_RATE_PREFIX_RE = re.compile(r"^Usage rate:", re.IGNORECASE)
_ACTIVE_ASSIGNMENTS_PREFIX_RE = re.compile(r"^Active assignments:", re.IGNORECASE)

_SESSION_NATIVE_RE = re.compile(r"^\[([^\]]+)\]\s+(\S+)(?:\s+\|.*)?$")
_DECORATIVE_BORDER_RE = re.compile(r"^[\s\-=+|─┌┐└┘├┤┬┴┼╭╮╰╯│]+$")
_TABLE_HEADER_RE = re.compile(
    r"^(?:\|\s*)?(?:session|name)\b.*\b(?:endpoint|hardware|gpu|accelerator|status|variant)\b",
    re.IGNORECASE,
)

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_SYSTEMD_SPECIFIER_RE = re.compile(r"%[A-Za-z%]")

_GPU_FLAG_BY_BACKEND: dict[ComputeBackend, str | None] = {
    ComputeBackend.VINT_CPU: None,
    ComputeBackend.COLAB_T4: "T4",
    ComputeBackend.COLAB_L4: "L4",
    ComputeBackend.COLAB_A100: "A100",
}

_UPDATE_NOTICE_FRAGMENTS: tuple[str, ...] = (
    "a new version of colab cli is available",
    "run 'colab update' to update",
    "to silence this check",
    "enable_update_check",
)

_EMPTY_SESSIONS_FRAGMENTS: tuple[str, ...] = (
    "no active sessions found on server",
    "no active sessions.",
    "no active sessions",
)

DETACHED_SYSTEMD_CGROUP_PROPERTIES: tuple[str, ...] = (
    "Slice=background.slice",
    "MemoryHigh=1G",
    "MemoryMax=2G",
    "MemorySwapMax=0",
    "CPUQuota=100%",
    "TasksMax=128",
    "TimeoutStartSec=60",
    "TimeoutStopSec=720",
    "KillMode=mixed",
    "NoNewPrivileges=yes",
    "Nice=19",
    "IOSchedulingClass=idle",
)


@dataclass(frozen=True)
class ColabPreflightDecision:
    allowed: bool
    reasons: tuple[str, ...]
    estimated_cu: float
    projected_remaining_cu: float
    recommended_gpu_flag: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reasons": list(self.reasons),
            "estimated_cu": self.estimated_cu,
            "projected_remaining_cu": self.projected_remaining_cu,
            "recommended_gpu_flag": self.recommended_gpu_flag,
        }


def _is_colab_update_notice(line: str) -> bool:
    lowered = line.lower()
    if not lowered.startswith("[colab]"):
        return False
    return any(fragment in lowered for fragment in _UPDATE_NOTICE_FRAGMENTS)


def _is_empty_sessions_notice(line: str) -> bool:
    lowered = line.lower()
    if not lowered.startswith("[colab]"):
        return False
    return any(fragment in lowered for fragment in _EMPTY_SESSIONS_FRAGMENTS)


def _parse_non_negative_finite_float(raw: str, field_name: str) -> float:
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValidationError(f"{field_name} is not a valid number: {raw!r}") from exc
    if not math.isfinite(value) or value < 0.0:
        raise ValidationError(f"{field_name} must be finite and non-negative: {raw!r}")
    return value


def _parse_non_negative_int(raw: str, field_name: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValidationError(f"{field_name} is not a valid integer: {raw!r}") from exc
    if value < 0:
        raise ValidationError(f"{field_name} must be non-negative: {raw!r}")
    return value


def parse_colab_usage(
    stdout: str,
    stderr: str,
    *,
    captured_at_utc: str,
) -> ColabQuotaSnapshot:
    """Parse `colab --auth adc usage` output with anchored regexes; fail closed on anomalies."""
    if not isinstance(stdout, str):
        raise ValidationError("stdout must be a string")
    if not isinstance(stderr, str):
        raise ValidationError("stderr must be a string")
    timestamp = require_str(captured_at_utc, "captured_at_utc")

    balance_cu: float | None = None
    usage_rate: float | None = None
    active_assignments: int | None = None

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line or _is_colab_update_notice(line):
            continue

        if _BALANCE_PREFIX_RE.match(line):
            match = _BALANCE_LINE_RE.match(line)
            if match is None:
                raise ValidationError(f"Malformed Current balance line: {line!r}")
            parsed = _parse_non_negative_finite_float(match.group(1), "balance_cu")
            if balance_cu is not None and balance_cu != parsed:
                raise ValidationError(
                    f"Conflicting duplicate Current balance values: {balance_cu} vs {parsed}"
                )
            balance_cu = parsed
            continue

        if _USAGE_RATE_PREFIX_RE.match(line):
            match = _USAGE_RATE_LINE_RE.match(line)
            if match is None:
                raise ValidationError(f"Malformed Usage rate line: {line!r}")
            parsed = _parse_non_negative_finite_float(match.group(1), "usage_rate_cu_hr")
            if usage_rate is not None and usage_rate != parsed:
                raise ValidationError(
                    f"Conflicting duplicate Usage rate values: {usage_rate} vs {parsed}"
                )
            usage_rate = parsed
            continue

        if _ACTIVE_ASSIGNMENTS_PREFIX_RE.match(line):
            match = _ACTIVE_ASSIGNMENTS_LINE_RE.match(line)
            if match is None:
                raise ValidationError(f"Malformed Active assignments line: {line!r}")
            parsed_int = _parse_non_negative_int(match.group(1), "active_assignments")
            if active_assignments is not None and active_assignments != parsed_int:
                raise ValidationError(
                    "Conflicting duplicate Active assignments values: "
                    f"{active_assignments} vs {parsed_int}"
                )
            active_assignments = parsed_int
            continue

    # Check stderr strictly for conflicting metric lines; ignore benign update banners.
    for raw_line in stderr.splitlines():
        line = raw_line.strip()
        if not line or _is_colab_update_notice(line):
            continue
        if _BALANCE_PREFIX_RE.match(line):
            match = _BALANCE_LINE_RE.match(line)
            if match is None:
                raise ValidationError(f"Malformed Current balance line on stderr: {line!r}")
            parsed = _parse_non_negative_finite_float(match.group(1), "balance_cu")
            if balance_cu is not None and balance_cu != parsed:
                raise ValidationError(
                    f"Conflicting Current balance between stdout and stderr: {balance_cu} vs {parsed}"
                )
        elif _USAGE_RATE_PREFIX_RE.match(line):
            match = _USAGE_RATE_LINE_RE.match(line)
            if match is None:
                raise ValidationError(f"Malformed Usage rate line on stderr: {line!r}")
            parsed = _parse_non_negative_finite_float(match.group(1), "usage_rate_cu_hr")
            if usage_rate is not None and usage_rate != parsed:
                raise ValidationError(
                    f"Conflicting Usage rate between stdout and stderr: {usage_rate} vs {parsed}"
                )
        elif _ACTIVE_ASSIGNMENTS_PREFIX_RE.match(line):
            match = _ACTIVE_ASSIGNMENTS_LINE_RE.match(line)
            if match is None:
                raise ValidationError(f"Malformed Active assignments line on stderr: {line!r}")
            parsed_int = _parse_non_negative_int(match.group(1), "active_assignments")
            if active_assignments is not None and active_assignments != parsed_int:
                raise ValidationError(
                    "Conflicting Active assignments between stdout and stderr: "
                    f"{active_assignments} vs {parsed_int}"
                )

    missing: list[str] = []
    if balance_cu is None:
        missing.append("Current balance")
    if usage_rate is None:
        missing.append("Usage rate")
    if active_assignments is None:
        missing.append("Active assignments")
    if missing:
        raise ValidationError(f"Missing required colab usage field(s): {', '.join(missing)}")

    return ColabQuotaSnapshot(
        captured_at_utc=timestamp,
        balance_cu=balance_cu,
        usage_rate_cu_hr=usage_rate,
        active_assignments=active_assignments,
        active_session_names=(),
        source="colab_cli",
    )


def parse_colab_sessions(stdout: str, stderr: str) -> tuple[str, ...]:
    """Parse `colab --auth adc sessions` output cleanly; fail closed on contradictory/empty error output."""
    if not isinstance(stdout, str):
        raise ValidationError("stdout must be a string")
    if not isinstance(stderr, str):
        raise ValidationError("stderr must be a string")

    saw_empty_marker = False
    sessions: list[str] = []

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if _is_empty_sessions_notice(line):
            saw_empty_marker = True
            continue
        if _is_colab_update_notice(line):
            continue
        if line.lower().startswith("[colab]"):
            if "error" in line.lower() or "warning" in line.lower() or "failed" in line.lower():
                raise ValidationError(f"Colab sessions reported an error: {line}")
            continue
        if _DECORATIVE_BORDER_RE.match(line) or _TABLE_HEADER_RE.match(line):
            continue

        native_match = _SESSION_NATIVE_RE.match(line)
        if native_match is not None:
            raw_name = native_match.group(1).strip()
            endpoint = native_match.group(2).strip()
            if not raw_name or not endpoint:
                raise ValidationError(f"Malformed session line: {line!r}")
            session_id = endpoint if raw_name == "?" else raw_name
            sessions.append(session_id)
            continue

        cleaned = line.lstrip("-*").strip()
        if cleaned.startswith("|") and cleaned.endswith("|"):
            cells = [cell.strip() for cell in cleaned.strip("|").split("|") if cell.strip()]
            if not cells:
                continue
            first = cells[0]
            if first == "?" and len(cells) >= 2:
                sessions.append(cells[1])
            else:
                sessions.append(first)
            continue

        parts = cleaned.split()
        if parts:
            first = parts[0]
            if first == "?" and len(parts) >= 2:
                sessions.append(parts[1])
            else:
                sessions.append(first)

    if saw_empty_marker and sessions:
        raise ValidationError("Contradictory colab sessions output: both empty marker and active sessions found")

    if not saw_empty_marker and not sessions:
        non_banner_stderr = [
            ln.strip()
            for ln in stderr.splitlines()
            if ln.strip() and not _is_colab_update_notice(ln.strip())
        ]
        if non_banner_stderr:
            raise ValidationError("Colab sessions output empty with stderr diagnostics")
        raise ValidationError("Colab sessions output missing both session list and empty-sessions marker")

    return tuple(sessions)


def gpu_flag_for_backend(backend: ComputeBackend) -> str | None:
    if not isinstance(backend, ComputeBackend):
        raise ValidationError(f"backend must be a ComputeBackend, got {backend!r}")
    return _GPU_FLAG_BY_BACKEND[backend]


def session_name_for_uuid(job_uuid: str) -> str:
    """Build deterministic session name `broxy-<32-hex>` matching r7 lease conventions."""
    raw = require_str(job_uuid, "job_uuid")
    try:
        parsed = uuid.UUID(raw)
    except ValueError as exc:
        raise ValidationError(f"job_uuid must be a valid UUID: {raw!r}") from exc
    return f"broxy-{parsed.hex}"


def recommend_backend(
    track: ModelTrack,
    role: ModelRole,
    *,
    param_count_m: float,
    estimated_minutes: int,
    require_gpu: bool = False,
) -> tuple[ComputeBackend, str]:
    """Recommend compute backend with plain-Russian explanation (0 em-dashes)."""
    if not isinstance(track, ModelTrack):
        raise ValidationError(f"track must be a ModelTrack, got {track!r}")
    if not isinstance(role, ModelRole):
        raise ValidationError(f"role must be a ModelRole, got {role!r}")
    params_m = require_float(param_count_m, "param_count_m", minimum=0.0)
    minutes = require_int(estimated_minutes, "estimated_minutes", minimum=1)
    force_gpu = require_bool(require_gpu, "require_gpu")

    if track == ModelTrack.GATE2_152FZ and role == ModelRole.STUDENT and not force_gpu:
        return (
            ComputeBackend.VINT_CPU,
            "Выбран локальный Vint CPU (0 CU): обучение студента Global-Tail L8..L11 "
            "занимает около 7 минут на месте и не расходует квоту Google Colab.",
        )

    if role == ModelRole.SYNTH_PIPELINE and not force_gpu:
        return (
            ComputeBackend.VINT_CPU,
            "Выбран локальный Vint CPU (0 CU): конвейер дистилляции и подготовки данных "
            "работает на CPU без аренды облачного GPU.",
        )

    is_heavy_a100 = (
        params_m >= 500.0
        or (params_m >= 300.0 and minutes >= 90)
        or minutes >= 180
    )
    if is_heavy_a100:
        return (
            ComputeBackend.COLAB_A100,
            f"Выбран Colab A100 (11.77 CU/ч): для модели {params_m:.1f}M параметров и оценки "
            f"{minutes} мин нужен запас видеопамяти и скорость, чтобы уложиться в лимит сессии.",
        )

    is_visual = track == ModelTrack.VISUAL_OCR or role == ModelRole.OCR_VISUAL
    is_medium_l4 = (
        params_m >= 150.0
        or minutes >= 60
        or (is_visual and params_m >= 80.0)
        or role == ModelRole.DUAL_CASCADE
    )
    if is_medium_l4:
        return (
            ComputeBackend.COLAB_L4,
            f"Выбран Colab L4 (4.82 CU/ч): для роли {role.value} ({params_m:.1f}M параметров, "
            f"около {minutes} мин) 24 ГБ памяти L4 дают устойчивый запас по времени и батчу без переплаты за A100.",
        )

    return (
        ComputeBackend.COLAB_T4,
        f"Выбран Colab T4 (1.96 CU/ч): для компактной задачи роли {role.value} "
        f"({params_m:.1f}M параметров, около {minutes} мин) это самый экономичный GPU с минимальным расходом CU.",
    )


def estimate_cu(
    backend: ComputeBackend,
    wall_budget_s: int,
    policy: ColabQuotaPolicy,
) -> float:
    """Estimate compute units required for a backend and wall-clock budget."""
    if not isinstance(backend, ComputeBackend):
        raise ValidationError(f"backend must be a ComputeBackend, got {backend!r}")
    if not isinstance(policy, ColabQuotaPolicy):
        raise ValidationError("policy must be a ColabQuotaPolicy")
    seconds = require_int(wall_budget_s, "wall_budget_s", minimum=0)
    rate_per_hour = policy.rate_for(backend)
    estimated = round(rate_per_hour * (seconds / 3600.0), 4)
    if not math.isfinite(estimated) or estimated < 0.0:
        raise ValidationError("Estimated CU must be finite and non-negative")
    return estimated


def compute_actual_cu_spent(before_cu: float, after_cu: float) -> float:
    """Compute non-negative actual CU delta from before and after quota snapshots."""
    before = require_float(before_cu, "before_cu", minimum=0.0)
    after = require_float(after_cu, "after_cu", minimum=0.0)
    return round(max(0.0, before - after), 4)


def evaluate_preflight(
    *,
    backend: ComputeBackend,
    wall_budget_s: int,
    quota: ColabQuotaSnapshot,
    policy: ColabQuotaPolicy,
    has_unconfirmed_release: bool,
) -> ColabPreflightDecision:
    """Evaluate all fail-closed Colab launch guards without side effects."""
    if not isinstance(backend, ComputeBackend):
        raise ValidationError(f"backend must be a ComputeBackend, got {backend!r}")
    if not isinstance(quota, ColabQuotaSnapshot):
        raise ValidationError("quota must be a ColabQuotaSnapshot")
    if not isinstance(policy, ColabQuotaPolicy):
        raise ValidationError("policy must be a ColabQuotaPolicy")
    if isinstance(wall_budget_s, bool) or not isinstance(wall_budget_s, int):
        raise ValidationError("wall_budget_s must be an integer")
    unconfirmed = require_bool(has_unconfirmed_release, "has_unconfirmed_release")
    balance_cu = require_float(quota.balance_cu, "quota.balance_cu", minimum=0.0)
    active_assignments = require_int(quota.active_assignments, "quota.active_assignments", minimum=0)
    min_reserve_cu = require_float(policy.min_reserve_cu, "policy.min_reserve_cu", minimum=0.0)
    max_job_cu = require_float(policy.max_job_cu, "policy.max_job_cu", minimum=0.0)
    max_wall_s = require_int(policy.max_wall_seconds, "policy.max_wall_seconds", minimum=60)

    clamped_seconds = max(0, wall_budget_s)
    estimated = estimate_cu(backend, clamped_seconds, policy)
    projected_remaining = round(balance_cu - estimated, 4)

    reasons: list[str] = []
    if unconfirmed:
        reasons.append(
            "release_unconfirmed: previous Colab release is unconfirmed; reconcile before launching"
        )
    if active_assignments > 0:
        reasons.append(
            f"active_assignments_nonzero: server reports {active_assignments} active assignment(s); concurrent runs are forbidden"
        )
    if quota.active_session_names:
        reasons.append(
            f"active_sessions_present: server lists {len(quota.active_session_names)} active session(s)"
        )
    if wall_budget_s < 60:
        reasons.append(f"wall_budget_too_short: wall_budget_s={wall_budget_s} is below minimum 60s")
    if wall_budget_s > max_wall_s:
        reasons.append(
            f"wall_budget_exceeded: wall_budget_s={wall_budget_s} exceeds policy max_wall_seconds={max_wall_s}"
        )
    if estimated > max_job_cu:
        reasons.append(
            f"job_cu_cap_exceeded: estimated_cu={estimated:.4f} exceeds policy max_job_cu={max_job_cu:.4f}"
        )
    if (balance_cu - estimated) < min_reserve_cu:
        reasons.append(
            f"reserve_cu_breached: projected_remaining_cu={projected_remaining:.4f} is below min_reserve_cu={min_reserve_cu:.4f}"
        )

    return ColabPreflightDecision(
        allowed=len(reasons) == 0,
        reasons=tuple(reasons),
        estimated_cu=estimated,
        projected_remaining_cu=projected_remaining,
        recommended_gpu_flag=gpu_flag_for_backend(backend),
    )


def _validate_no_expansion_tokens(value: str, field_name: str) -> str:
    cleaned = require_str(value, field_name)
    if "$" in cleaned or "%" in cleaned:
        raise ValidationError(f"{field_name} must not contain '$' or '%' tokens: {cleaned!r}")
    if any(ch in cleaned for ch in ("\n", "\r", "\x00")):
        raise ValidationError(f"{field_name} must not contain control characters")
    return cleaned


def _validate_absolute_path_str(path: Path | str, field_name: str) -> str:
    if not isinstance(path, (Path, str)):
        raise ValidationError(f"{field_name} must be a Path or string")
    raw_str = _validate_no_expansion_tokens(str(path), field_name)
    parsed = Path(raw_str)
    if not parsed.is_absolute():
        raise ValidationError(f"{field_name} must be an absolute path: {raw_str!r}")
    return str(parsed)


def build_detached_systemd_argv(
    *,
    unit_name: str,
    run_dir: Path,
    launch_id: str,
    factory_script: Path,
    inhibit_bin: Path,
    inhibit_ttl_s: int,
    python_bin: str = "/usr/bin/python3",
    repo_root: Path | None = None,
    data_dir: Path | None = None,
    colab_bin: Path | None = None,
) -> list[str]:
    """Build exact `systemd-run --user` + `vintctl-rs inhibit` argv with full cgroup v2 guards."""
    clean_unit = _validate_no_expansion_tokens(unit_name, "unit_name")
    if not _SAFE_TOKEN_RE.match(clean_unit):
        raise ValidationError(f"unit_name has invalid characters: {clean_unit!r}")

    clean_launch_id = _validate_no_expansion_tokens(launch_id, "launch_id")
    if not _SAFE_TOKEN_RE.match(clean_launch_id):
        raise ValidationError(f"launch_id has invalid characters: {clean_launch_id!r}")

    run_dir_str = _validate_absolute_path_str(run_dir, "run_dir")
    factory_script_str = _validate_absolute_path_str(factory_script, "factory_script")
    inhibit_bin_str = _validate_absolute_path_str(inhibit_bin, "inhibit_bin")
    python_bin_str = _validate_absolute_path_str(python_bin, "python_bin")
    ttl_s = require_int(inhibit_ttl_s, "inhibit_ttl_s", minimum=60)

    factory_global_flags: list[str] = []
    if repo_root is not None:
        factory_global_flags.extend(["--repo-root", _validate_absolute_path_str(repo_root, "repo_root")])
    if data_dir is not None:
        factory_global_flags.extend(["--data-dir", _validate_absolute_path_str(data_dir, "data_dir")])
    if colab_bin is not None:
        factory_global_flags.extend(["--colab-bin", _validate_absolute_path_str(colab_bin, "colab_bin")])

    argv: list[str] = [
        "systemd-run",
        "--user",
        "--unit",
        clean_unit,
        "--no-block",
        "--collect",
        "--working-directory",
        run_dir_str,
    ]
    for prop in DETACHED_SYSTEMD_CGROUP_PROPERTIES:
        argv.extend(["-p", prop])

    argv.extend(
        [
            "--",
            inhibit_bin_str,
            "inhibit",
            "--name",
            clean_unit,
            "--class",
            "batch",
            "--ttl",
            str(ttl_s),
            "--",
            python_bin_str,
            "-OB",
            factory_script_str,
            *factory_global_flags,
            "_detached-colab-exec",
            run_dir_str,
            clean_launch_id,
        ]
    )

    for token in argv:
        if "$" in token or _SYSTEMD_SPECIFIER_RE.search(token):
            raise ValidationError(f"Generated systemd argv contains forbidden expansion token: {token!r}")
        if "%" in token and token != "CPUQuota=100%":
            raise ValidationError(f"Generated systemd argv contains unexpected '%' token: {token!r}")

    return argv


def validate_safe_relpath(rel_path: str, name: str = "path") -> str:
    """Validate a relative artifact/bundle path without traversal or absolute segments."""
    raw = require_str(rel_path, name)
    if raw.startswith("/") or raw.startswith("\\") or "\x00" in raw or "\\" in raw:
        raise ValidationError(f"{name} must be a clean POSIX relative path: {raw!r}")
    parts = Path(raw).parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise ValidationError(f"{name} contains forbidden path traversal segment: {raw!r}")
    return "/".join(parts)


def validate_sha256_hex(digest: str, name: str = "sha256") -> str:
    """Validate and normalize a 64-character lowercase SHA-256 hex digest."""
    raw = require_str(digest, name)
    if not _SHA256_HEX_RE.match(raw):
        raise ValidationError(f"{name} must be a 64-character hex SHA-256 digest")
    return raw.lower()


def extract_declared_artifacts(status_payload: Mapping[str, Any]) -> dict[str, str]:
    """Extract normalized `rel_path -> sha256_hex` map from remote `job_status.json`."""
    if not isinstance(status_payload, Mapping):
        raise ValidationError("status_payload must be a mapping")
    if "artifact_entries" not in status_payload or status_payload["artifact_entries"] is None:
        raise ValidationError("status_payload missing required artifact_entries")

    raw_entries = status_payload["artifact_entries"]
    normalized: dict[str, str] = {}

    if isinstance(raw_entries, Mapping):
        for raw_key, raw_val in raw_entries.items():
            if not isinstance(raw_key, str):
                raise ValidationError("artifact_entries keys must be strings")
            rel = validate_safe_relpath(raw_key, "artifact_entries key")
            if isinstance(raw_val, str):
                sha = validate_sha256_hex(raw_val, f"artifact_entries[{rel}]")
            elif isinstance(raw_val, Mapping):
                sha = validate_sha256_hex(raw_val.get("sha256"), f"artifact_entries[{rel}].sha256")
            else:
                raise ValidationError(f"artifact_entries[{rel}] must be sha256 string or object")
            if rel in normalized:
                raise ValidationError(f"Duplicate artifact entry: {rel}")
            normalized[rel] = sha
        return normalized

    if isinstance(raw_entries, (list, tuple)):
        for idx, item in enumerate(raw_entries):
            if not isinstance(item, Mapping):
                raise ValidationError(f"artifact_entries[{idx}] must be an object")
            raw_path = item.get("path", item.get("name"))
            rel = validate_safe_relpath(raw_path, f"artifact_entries[{idx}].path")
            sha = validate_sha256_hex(item.get("sha256"), f"artifact_entries[{idx}].sha256")
            if rel in normalized:
                raise ValidationError(f"Duplicate artifact entry: {rel}")
            normalized[rel] = sha
        return normalized

    raise ValidationError("artifact_entries must be a mapping or list of artifact descriptors")


def validate_remote_job_status(
    status_payload: Mapping[str, Any],
    downloaded_digests: Mapping[str, str],
) -> tuple[bool, tuple[str, ...]]:
    """Verify remote `job_status.json` and downloaded SHA-256 digests (colab_cli 0.8.0 silent-exit guard)."""
    reasons: list[str] = []

    if not isinstance(status_payload, Mapping):
        return (False, ("status_payload_invalid: expected JSON object",))
    if not isinstance(downloaded_digests, Mapping):
        return (False, ("downloaded_digests_invalid: expected mapping",))

    privacy_findings = scan_payload(status_payload, location="job_status")
    if privacy_findings:
        codes = ", ".join(sorted({finding.code for finding in privacy_findings}))
        reasons.append(f"privacy_violation: {codes}")

    if "exit_code" not in status_payload:
        reasons.append("missing_exit_code: job_status.json must declare integer exit_code")
    else:
        exit_code = status_payload["exit_code"]
        if isinstance(exit_code, bool) or not isinstance(exit_code, int):
            reasons.append(f"invalid_exit_code: expected integer, got {exit_code!r}")
        elif exit_code != 0:
            reasons.append(f"remote_exit_code_nonzero: exit_code={exit_code}")

    if "timed_out" not in status_payload:
        reasons.append("missing_timed_out: job_status.json must declare boolean timed_out")
    else:
        timed_out = status_payload["timed_out"]
        if not isinstance(timed_out, bool):
            reasons.append(f"invalid_timed_out: expected bool, got {timed_out!r}")
        elif timed_out:
            reasons.append("remote_timed_out: remote job reported timed_out=true")

    if "budget_exhausted" not in status_payload:
        reasons.append("missing_budget_exhausted: job_status.json must declare boolean budget_exhausted")
    else:
        budget_exhausted = status_payload["budget_exhausted"]
        if not isinstance(budget_exhausted, bool):
            reasons.append(f"invalid_budget_exhausted: expected bool, got {budget_exhausted!r}")
        elif budget_exhausted:
            reasons.append("remote_budget_exhausted: remote job reported budget_exhausted=true")

    remote_error = status_payload.get("error")
    if isinstance(remote_error, str) and remote_error.strip():
        reasons.append("remote_error_reported: job_status.json contains non-empty error field")

    try:
        declared = extract_declared_artifacts(status_payload)
    except ValidationError as exc:
        reasons.append(f"invalid_artifact_entries: {exc}")
        return (False, tuple(reasons))

    normalized_downloaded: dict[str, str] = {}
    for raw_path, raw_sha in downloaded_digests.items():
        if not isinstance(raw_path, str):
            reasons.append("invalid_downloaded_digest_key: non-string path")
            continue
        try:
            norm_path = validate_safe_relpath(raw_path, "downloaded_digests key")
            norm_sha = validate_sha256_hex(raw_sha, f"downloaded_digests[{norm_path}]")
        except ValidationError as exc:
            reasons.append(f"invalid_downloaded_digest: {exc}")
            continue
        normalized_downloaded[norm_path] = norm_sha

    for rel_path, expected_sha in sorted(declared.items()):
        actual_sha = normalized_downloaded.get(rel_path)
        if actual_sha is None:
            reasons.append(f"missing_downloaded_artifact: {rel_path}")
        elif not hmac.compare_digest(actual_sha, expected_sha):
            reasons.append(
                f"artifact_sha256_mismatch: {rel_path} expected={expected_sha[:12]} actual={actual_sha[:12]}"
            )

    return (len(reasons) == 0, tuple(reasons))

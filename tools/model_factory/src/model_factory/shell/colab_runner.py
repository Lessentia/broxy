"""Imperative shell for safe, isolated, crash-resilient Google Colab CLI execution.

Hard invariants:
- Pure Python 3.13 stdlib ONLY (NEVER `import colab_cli`; invokes `colab_bin` strictly as subprocess).
- Isolated per-run `colab_home` (`0o700`) with `settings.json` (`enable_update_check: false`, `0o600`),
  passing ONLY the read-only ADC path `GOOGLE_APPLICATION_CREDENTIALS` and a strict env allowlist.
- Exclusive `fcntl.flock` on `state_dir / "colab.lock"` serializing preflight, reservation, and reconciliation.
- Atomic persistence (`temp + fsync + replace + fsync_directory`) of durable `job_uuid`, `session.id`,
  `launch.json`, `run_state.json`, and `unconfirmed_release.json` sentinel BEFORE any allocation.
- Managed session lifecycle (`new` -> `upload` -> `exec` with independent outer wall deadline -> `download`
  `job_status.json` + declared artifacts -> SHA-256 verification -> unconditional `stop` -> double
  `usage`/`sessions` verification -> `colab_home` purge). NEVER uses `colab run` for downloadable jobs.
- Fail-closed `RELEASE_UNCONFIRMED` sentinel hard-blocking all future launches until
  `reconcile_unconfirmed_run` confirms `Active assignments == 0` and empty `sessions` twice.
- Zero Python `assert` statements.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
from typing import Any, Iterator, Mapping, Sequence
import uuid

from model_factory.domain.colab_policy import (
    build_detached_systemd_argv,
    compute_actual_cu_spent,
    estimate_cu,
    evaluate_preflight,
    extract_declared_artifacts,
    gpu_flag_for_backend,
    parse_colab_sessions,
    parse_colab_usage,
    session_name_for_uuid,
    validate_remote_job_status,
    validate_safe_relpath,
)
from model_factory.domain.privacy_guard import (
    assert_clean_payload,
    assert_clean_text,
    assert_path_allowed_for_write,
    fsync_directory,
    verify_approved_bundle_manifest,
)
from model_factory.domain.types import (
    ColabQuotaPolicy,
    ColabQuotaSnapshot,
    ColabRunRecord,
    ColabRunState,
    ComputeBackend,
    PrivacyViolationError,
    ValidationError,
    require_float,
    require_int,
    require_str,
)


_SAFE_SUBPROCESS_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "TMPDIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
)


@dataclass(frozen=True)
class _CommandResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(131_072)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _atomic_write_text(path: Path, content: str, *, mode: int = 0o600) -> None:
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    tmp_path = parent / f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                fd = -1
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            if fd >= 0:
                os.close(fd)
        os.replace(str(tmp_path), str(path))
        fsync_directory(parent)
    except Exception:
        try:
            tmp_path.unlink()
        except FileNotFoundError:
            pass
        raise


def _atomic_write_json(
    path: Path,
    payload: Any,
    *,
    mode: int = 0o600,
    check_privacy: bool = True,
) -> None:
    if check_privacy:
        assert_clean_payload(payload, location=f"json:{path.name}")
    serialized = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    _atomic_write_text(path, serialized, mode=mode)


def _atomic_remove_if_exists(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        return
    fsync_directory(path.parent)


def _purge_directory(path: Path) -> None:
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink():
        path.unlink()
    else:
        shutil.rmtree(path)
    if path.parent.exists():
        fsync_directory(path.parent)


def build_isolated_colab_env(
    colab_home: Path,
    *,
    real_home: Path | None = None,
) -> dict[str, str]:
    """Create isolated per-run `colab_home` (`0o700`) and minimal subprocess env with read-only ADC path."""
    home_dir = Path(colab_home).resolve(strict=False)
    if home_dir.is_symlink():
        raise PrivacyViolationError("colab_home must not be a symlink")

    config_root = home_dir / ".config"
    cli_config_dir = config_root / "colab-cli"
    cache_root = home_dir / ".cache"

    home_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(home_dir, 0o700)
    config_root.mkdir(parents=True, exist_ok=True)
    os.chmod(config_root, 0o700)
    cli_config_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cli_config_dir, 0o700)
    cache_root.mkdir(parents=True, exist_ok=True)
    os.chmod(cache_root, 0o700)

    settings_path = cli_config_dir / "settings.json"
    _atomic_write_json(
        settings_path,
        {"enable_update_check": False},
        mode=0o600,
        check_privacy=False,
    )

    existing_adc = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    if existing_adc:
        adc_path = existing_adc
    else:
        resolved_real_home = Path(real_home).resolve(strict=False) if real_home is not None else Path.home()
        adc_path = str(resolved_real_home / ".config" / "gcloud" / "application_default_credentials.json")

    env: dict[str, str] = {}
    for key in _SAFE_SUBPROCESS_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val

    env["HOME"] = str(home_dir)
    env["XDG_CONFIG_HOME"] = str(config_root)
    env["XDG_CACHE_HOME"] = str(cache_root)
    env["GOOGLE_APPLICATION_CREDENTIALS"] = adc_path
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    return env


def _extract_endpoint_sha256(session_config_path: Path, session_name: str, colab_home: Path) -> str | None:
    """Hash ONLY the assigned endpoint from isolated colab-sessions.json; never retain tokens."""
    if session_config_path.is_symlink() or not session_config_path.is_file():
        return None
    resolved_cfg = session_config_path.resolve(strict=False)
    resolved_home = colab_home.resolve(strict=False)
    if not resolved_cfg.is_relative_to(resolved_home):
        return None
    try:
        raw = json.loads(resolved_cfg.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(raw, Mapping):
        return None

    candidate: Any = raw.get(session_name)
    if not isinstance(candidate, Mapping) and isinstance(raw.get("sessions"), Mapping):
        candidate = raw["sessions"].get(session_name)
    if not isinstance(candidate, Mapping):
        return None
    endpoint = candidate.get("endpoint")
    if isinstance(endpoint, str) and endpoint.strip():
        return hashlib.sha256(endpoint.strip().encode("utf-8")).hexdigest()
    return None


def _run_subprocess_bounded(
    argv: Sequence[str],
    *,
    env: Mapping[str, str],
    timeout_s: float,
    cwd: Path | None = None,
) -> _CommandResult:
    """Execute a subprocess in its own process group with a strict monotonic outer timeout."""
    bounded_timeout = float(timeout_s)
    if not math.isfinite(bounded_timeout) or bounded_timeout <= 0.0:
        raise _WallBudgetExceeded("subprocess timeout budget exhausted before launch")
    proc = subprocess.Popen(
        list(argv),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=dict(env),
        cwd=str(cwd) if cwd is not None else None,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=bounded_timeout)
        return _CommandResult(
            returncode=proc.returncode if proc.returncode is not None else 1,
            stdout=stdout,
            stderr=stderr,
            timed_out=False,
        )
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            stdout, stderr = proc.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = proc.communicate(timeout=5.0)
        return _CommandResult(
            returncode=124,
            stdout=stdout or "",
            stderr=stderr or "",
            timed_out=True,
        )


class _WallBudgetExceeded(RuntimeError):
    """Raised internally when the outer monotonic wall-clock deadline expires."""


class ColabRunner:
    """Fail-closed managed Google Colab runner with durable leases, lock serialization, and Zero-Trace isolation."""

    def __init__(
        self,
        colab_bin: Path,
        state_dir: Path,
        policy: ColabQuotaPolicy,
        allowed_read_roots: Sequence[Path],
        allowed_write_roots: Sequence[Path],
        *,
        real_home: Path | None = None,
        repo_root: Path | None = None,
        reconcile_retry_delays_s: Sequence[float] = (0.0, 2.0),
        lease_python_bin: Path | None = None,
        lease_helper_script: Path | None = None,
        require_lease_helper: bool = False,
    ) -> None:
        if not isinstance(policy, ColabQuotaPolicy):
            raise ValidationError("policy must be a ColabQuotaPolicy")
        self.colab_bin = Path(colab_bin)
        self.lease_python_bin = Path(lease_python_bin) if lease_python_bin is not None else None
        self.lease_helper_script = (
            Path(lease_helper_script).resolve(strict=False)
            if lease_helper_script is not None
            else None
        )
        self.require_lease_helper = bool(require_lease_helper)
        self.allowed_read_roots = tuple(Path(root).resolve(strict=False) for root in allowed_read_roots)
        self.allowed_write_roots = tuple(Path(root).resolve(strict=False) for root in allowed_write_roots)
        self.repo_root = Path(repo_root).resolve(strict=False) if repo_root is not None else None
        self.state_dir = assert_path_allowed_for_write(
            state_dir,
            self.allowed_write_roots,
            repo_root=self.repo_root,
        )
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.policy = policy
        self.real_home = Path(real_home).resolve(strict=False) if real_home is not None else None

        delays = tuple(require_float(item, "reconcile_retry_delays_s", minimum=0.0) for item in reconcile_retry_delays_s)
        if len(delays) < 2:
            raise ValidationError("reconcile_retry_delays_s must contain at least 2 probes for double verification")
        self.reconcile_retry_delays_s = delays

        self.lock_path = self.state_dir / "colab.lock"
        self.unconfirmed_sentinel_path = self.state_dir / "unconfirmed_release.json"
        self.active_lease_sentinel_path = self.state_dir / "active_lease.json"

    @contextmanager
    def _acquire_lock(self) -> Iterator[None]:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def has_unconfirmed_release(self) -> bool:
        return self.unconfirmed_sentinel_path.exists() or self.active_lease_sentinel_path.exists()

    def read_active_lease(self) -> dict[str, Any] | None:
        if not self.active_lease_sentinel_path.exists():
            return None
        try:
            raw = json.loads(self.active_lease_sentinel_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"reason": "corrupt_active_lease_sentinel"}
        if isinstance(raw, Mapping):
            return dict(raw)
        return {"reason": "invalid_active_lease_sentinel"}

    def _persist_active_lease(self, *, record: ColabRunRecord, run_dir: Path) -> None:
        payload = {
            "run_id": record.run_id,
            "job_uuid": record.job_uuid,
            "session_name": record.session_name,
            "run_dir": str(run_dir),
            "pid": os.getpid(),
            "recorded_at_utc": _utc_now_iso(),
        }
        _atomic_write_json(self.active_lease_sentinel_path, payload, mode=0o600, check_privacy=True)

    def _clear_active_lease(self, *, expected_job_uuid: str) -> bool:
        """Remove active_lease.json ONLY when it belongs to expected_job_uuid."""
        owner = self.read_active_lease()
        if owner is None:
            return False
        if owner.get("job_uuid") != expected_job_uuid:
            return False
        _atomic_remove_if_exists(self.active_lease_sentinel_path)
        return True

    def read_unconfirmed_release(self) -> dict[str, Any] | None:
        if not self.unconfirmed_sentinel_path.exists():
            return None
        try:
            raw = json.loads(self.unconfirmed_sentinel_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"reason": "corrupt_unconfirmed_release_sentinel"}
        if isinstance(raw, Mapping):
            return dict(raw)
        return {"reason": "invalid_unconfirmed_release_sentinel"}

    def _read_unconfirmed_entries(self) -> dict[str, dict[str, Any]]:
        raw = self.read_unconfirmed_release()
        if raw is None:
            return {}
        raw_entries = raw.get("entries")
        if isinstance(raw_entries, Mapping):
            entries: dict[str, dict[str, Any]] = {}
            for key, val in raw_entries.items():
                if isinstance(key, str) and isinstance(val, Mapping):
                    entries[key] = dict(val)
            return entries if entries else {"__corrupt__": {"reason": "empty_or_invalid_entries"}}
        owner_uuid = raw.get("job_uuid")
        if isinstance(owner_uuid, str) and owner_uuid:
            return {owner_uuid: dict(raw)}
        return {"__corrupt__": dict(raw)}

    def _persist_unconfirmed_release(
        self,
        *,
        record: ColabRunRecord,
        run_dir: Path,
        reason: str,
    ) -> None:
        entries = self._read_unconfirmed_entries()
        entries.pop("__corrupt__", None)
        entry = {
            "run_id": record.run_id,
            "job_uuid": record.job_uuid,
            "session_name": record.session_name,
            "run_dir": str(run_dir),
            "reason": reason,
            "recorded_at_utc": _utc_now_iso(),
        }
        entries[record.job_uuid] = entry
        payload = {
            "schema_version": 2,
            "count": len(entries),
            "run_id": record.run_id,
            "job_uuid": record.job_uuid,
            "session_name": record.session_name,
            "run_dir": str(run_dir),
            "reason": reason,
            "recorded_at_utc": entry["recorded_at_utc"],
            "entries": entries,
        }
        _atomic_write_json(self.unconfirmed_sentinel_path, payload, mode=0o600, check_privacy=True)

    def _clear_unconfirmed_release(self, *, expected_job_uuid: str) -> bool:
        """Remove ONLY expected_job_uuid from unconfirmed_release.json, preserving other runs' locks."""
        entries = self._read_unconfirmed_entries()
        if not entries or expected_job_uuid not in entries:
            return False
        entries.pop(expected_job_uuid, None)
        if not entries:
            _atomic_remove_if_exists(self.unconfirmed_sentinel_path)
            return True
        first_key = sorted(entries.keys())[0]
        head = entries[first_key]
        payload = {
            "schema_version": 2,
            "count": len(entries),
            "run_id": head.get("run_id"),
            "job_uuid": head.get("job_uuid"),
            "session_name": head.get("session_name"),
            "run_dir": head.get("run_dir"),
            "reason": head.get("reason"),
            "recorded_at_utc": head.get("recorded_at_utc"),
            "entries": entries,
        }
        _atomic_write_json(self.unconfirmed_sentinel_path, payload, mode=0o600, check_privacy=True)
        return True

    def _run_colab_cli(
        self,
        subcommand_args: Sequence[str],
        *,
        env: Mapping[str, str],
        timeout_s: float,
        session_config_path: Path | None = None,
    ) -> _CommandResult:
        argv: list[str] = [str(self.colab_bin), "--auth", "adc"]
        if session_config_path is not None:
            argv.extend(["--config", str(session_config_path)])
        argv.extend(subcommand_args)
        return _run_subprocess_bounded(argv, env=env, timeout_s=timeout_s)

    def _has_lease_helper(self) -> bool:
        return (
            self.lease_python_bin is not None
            and self.lease_helper_script is not None
            and self.lease_python_bin.exists()
            and self.lease_helper_script.is_file()
        )

    def _run_lease_helper(
        self,
        operation: str,
        *,
        run_dir: Path,
        gpu_flag: str,
        env: Mapping[str, str],
        session_config_path: Path,
        timeout_s: float,
    ) -> _CommandResult:
        if self.lease_python_bin is None or self.lease_helper_script is None:
            raise RuntimeError("lease helper not configured")
        lease_env = dict(env)
        lease_env["JOB_CONFIG"] = str(session_config_path)
        argv = [
            str(self.lease_python_bin),
            "-OB",
            str(self.lease_helper_script),
            "--auth=adc",
            operation,
            str(run_dir),
            gpu_flag,
        ]
        return _run_subprocess_bounded(argv, env=lease_env, timeout_s=timeout_s)

    def probe_usage(self, timeout_s: float = 30.0) -> ColabQuotaSnapshot:
        """Run read-only `colab --auth adc usage` and `sessions` in a short-lived isolated home."""
        bounded_timeout = require_float(timeout_s, "timeout_s", minimum=1.0)
        tmp_dir_obj = tempfile.TemporaryDirectory(prefix="broxy-colab-probe-")
        try:
            probe_home = Path(tmp_dir_obj.name) / "colab_home"
            env = build_isolated_colab_env(probe_home, real_home=self.real_home)

            usage_res = self._run_colab_cli(["usage"], env=env, timeout_s=bounded_timeout)
            if usage_res.timed_out:
                raise RuntimeError("colab usage timed out")
            if usage_res.returncode != 0:
                raise RuntimeError(f"colab usage exited with code {usage_res.returncode}")

            captured_at = _utc_now_iso()
            usage_snap = parse_colab_usage(
                usage_res.stdout,
                usage_res.stderr,
                captured_at_utc=captured_at,
            )

            sessions_res = self._run_colab_cli(["sessions"], env=env, timeout_s=bounded_timeout)
            if sessions_res.timed_out:
                raise RuntimeError("colab sessions timed out")
            if sessions_res.returncode != 0:
                raise RuntimeError(f"colab sessions exited with code {sessions_res.returncode}")

            session_names = parse_colab_sessions(sessions_res.stdout, sessions_res.stderr)
            effective_active = max(usage_snap.active_assignments, len(session_names))

            return ColabQuotaSnapshot(
                captured_at_utc=usage_snap.captured_at_utc,
                balance_cu=usage_snap.balance_cu,
                usage_rate_cu_hr=usage_snap.usage_rate_cu_hr,
                active_assignments=effective_active,
                active_session_names=session_names,
                source="colab_cli",
            )
        finally:
            tmp_dir_obj.cleanup()

    def _double_verify_released(
        self,
        *,
        probe_timeout_s: float = 30.0,
    ) -> tuple[bool, ColabQuotaSnapshot | None, str | None]:
        """Require TWO consecutive `usage` + `sessions` probes confirming zero active assignments."""
        last_quota: ColabQuotaSnapshot | None = None
        for idx, delay_s in enumerate(self.reconcile_retry_delays_s[:2]):
            if delay_s > 0.0:
                time.sleep(delay_s)
            try:
                snap = self.probe_usage(timeout_s=probe_timeout_s)
            except (RuntimeError, ValidationError, OSError) as exc:
                return (False, last_quota, f"release_probe_{idx + 1}_failed: {exc}")
            last_quota = snap
            if snap.active_assignments != 0 or snap.active_session_names:
                return (
                    False,
                    snap,
                    f"release_probe_{idx + 1}_active: assignments={snap.active_assignments} sessions={len(snap.active_session_names)}",
                )
        return (True, last_quota, None)

    def prepare_run(
        self,
        *,
        run_dir: Path,
        bundle_dir: Path,
        manifest_entries: Mapping[str, str],
        backend: ComputeBackend,
        wall_budget_s: int,
        backlog_id: str | None = None,
        experiment_id: str | None = None,
        run_id: str | None = None,
        job_uuid: str | None = None,
        remote_script_rel: str | None = None,
        unit_name: str | None = None,
        launch_id: str | None = None,
        probe_timeout_s: float = 30.0,
    ) -> ColabRunRecord:
        """Validate approved bundle, serialize preflight via flock, and persist durable lease state BEFORE allocation."""
        resolved_run_dir = assert_path_allowed_for_write(
            run_dir,
            self.allowed_write_roots,
            repo_root=self.repo_root,
        )
        # Validate bundle containment, SHA-256 manifest, and Zero-Trace content BEFORE any subprocess call!
        verified_manifest = verify_approved_bundle_manifest(
            bundle_dir,
            manifest_entries,
            self.allowed_read_roots,
        )
        resolved_bundle_dir = Path(bundle_dir).resolve(strict=False)
        clean_remote_script: str | None = None
        if remote_script_rel is not None:
            clean_remote_script = validate_safe_relpath(remote_script_rel, "remote_script_rel")
            if clean_remote_script not in verified_manifest:
                raise PrivacyViolationError(
                    f"remote_script_rel {clean_remote_script!r} is not listed in the approved manifest"
                )

        if not isinstance(backend, ComputeBackend):
            raise ValidationError(f"backend must be a ComputeBackend, got {backend!r}")
        gpu_flag = gpu_flag_for_backend(backend)
        if gpu_flag is None:
            raise ValidationError("ColabRunner.prepare_run requires a Colab GPU backend (not vint_cpu)")

        if backlog_id is not None:
            backlog_id = require_str(backlog_id, "backlog_id")
            assert_clean_text(backlog_id, location="backlog_id")
        if experiment_id is not None:
            experiment_id = require_str(experiment_id, "experiment_id")
            assert_clean_text(experiment_id, location="experiment_id")
        if run_id is not None:
            run_id = require_str(run_id, "run_id")
            assert_clean_text(run_id, location="run_id")
        if unit_name is not None:
            unit_name = require_str(unit_name, "unit_name")
            assert_clean_text(unit_name, location="unit_name")

        if job_uuid is not None:
            try:
                durable_uuid = str(uuid.UUID(require_str(job_uuid, "job_uuid")))
            except ValueError as exc:
                raise ValidationError(f"Invalid job_uuid: {job_uuid!r}") from exc
        else:
            durable_uuid = str(uuid.uuid4())

        session_name = session_name_for_uuid(durable_uuid)
        resolved_launch_id = require_str(launch_id, "launch_id") if launch_id is not None else f"launch-{uuid.uuid4().hex[:12]}"
        resolved_run_id = run_id or f"run-{uuid.UUID(durable_uuid).hex[:12]}"

        with self._acquire_lock():
            if self.has_unconfirmed_release():
                raise RuntimeError(
                    "Colab launch blocked by active_lease or RELEASE_UNCONFIRMED sentinel; "
                    "reconcile the owning run first"
                )

            quota = self.probe_usage(timeout_s=probe_timeout_s)
            decision = evaluate_preflight(
                backend=backend,
                wall_budget_s=wall_budget_s,
                quota=quota,
                policy=self.policy,
                has_unconfirmed_release=False,
            )
            if not decision.allowed:
                raise RuntimeError(f"Colab preflight rejected: {'; '.join(decision.reasons)}")

            resolved_run_dir.mkdir(parents=True, exist_ok=True)
            if resolved_run_dir.is_symlink():
                raise PrivacyViolationError("run_dir must not be a symlink")

            started_at = _utc_now_iso()
            record = ColabRunRecord(
                run_id=resolved_run_id,
                backlog_id=backlog_id,
                experiment_id=experiment_id,
                job_uuid=durable_uuid,
                session_name=session_name,
                backend=backend,
                state=ColabRunState.PLANNED,
                started_at_utc=started_at,
                wall_budget_s=wall_budget_s,
                estimated_cu=decision.estimated_cu,
                before_cu=quota.balance_cu,
                unit_name=unit_name,
                launch_id=resolved_launch_id,
            )

            launch_payload = {
                "schema_version": 1,
                "run_id": resolved_run_id,
                "unit_name": unit_name,
                "launch_id": resolved_launch_id,
                "job_uuid": durable_uuid,
                "session_name": session_name,
                "backend": backend.value,
                "gpu_flag": gpu_flag,
                "wall_budget_s": wall_budget_s,
                "bundle_dir": str(resolved_bundle_dir),
                "remote_script_rel": clean_remote_script,
                "manifest_entries": dict(verified_manifest),
                "before_cu": quota.balance_cu,
                "estimated_cu": decision.estimated_cu,
                "quota_snapshot": quota.to_dict(),
                "preflight": decision.to_dict(),
                "prepared_at_utc": started_at,
            }

            # Durable atomic persistence BEFORE any Colab allocation can occur.
            _atomic_write_text(resolved_run_dir / "session.id", durable_uuid + "\n", mode=0o600)
            _atomic_write_json(resolved_run_dir / "launch.json", launch_payload, mode=0o600, check_privacy=True)
            _atomic_write_json(resolved_run_dir / "run_state.json", record.to_dict(), mode=0o600, check_privacy=True)

            return record

    def _load_prepared_state(self, run_dir: Path) -> tuple[ColabRunRecord, dict[str, Any]]:
        session_id_path = run_dir / "session.id"
        launch_path = run_dir / "launch.json"
        state_path = run_dir / "run_state.json"

        for required_path in (session_id_path, launch_path, state_path):
            if required_path.is_symlink() or not required_path.is_file():
                raise ValidationError(f"Missing durable lease file before execution: {required_path.name}")

        session_uuid = session_id_path.read_text(encoding="utf-8").strip()
        try:
            launch_meta = json.loads(launch_path.read_text(encoding="utf-8"))
            state_raw = json.loads(state_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValidationError("Corrupt durable lease JSON in run_dir") from exc

        record = ColabRunRecord.from_dict(state_raw)
        if not isinstance(launch_meta, Mapping):
            raise ValidationError("launch.json must be a JSON object")
        if session_uuid != record.job_uuid or launch_meta.get("job_uuid") != record.job_uuid:
            raise ValidationError("Durable job_uuid mismatch between session.id, launch.json, and run_state.json")
        return (record, dict(launch_meta))

    def _persist_run_record(self, run_dir: Path, record: ColabRunRecord) -> None:
        _atomic_write_json(run_dir / "run_state.json", record.to_dict(), mode=0o600, check_privacy=True)

    def execute_managed_run(
        self,
        run_dir: Path,
        *,
        remote_script_rel: str,
        manifest_entries: Mapping[str, str],
        dry_run: bool = False,
        max_exec_seconds: float | None = None,
        probe_timeout_s: float = 30.0,
    ) -> ColabRunRecord:
        """Execute a prepared managed Colab session with strict outer wall deadline, verification, and release."""
        resolved_run_dir = assert_path_allowed_for_write(
            run_dir,
            self.allowed_write_roots,
            repo_root=self.repo_root,
        )
        record, launch_meta = self._load_prepared_state(resolved_run_dir)
        if record.state != ColabRunState.PLANNED:
            raise RuntimeError(f"Cannot execute run in state {record.state.value!r}; expected 'planned'")

        clean_script_rel = validate_safe_relpath(remote_script_rel, "remote_script_rel")
        bundle_dir = Path(require_str(launch_meta.get("bundle_dir"), "launch.json.bundle_dir"))

        # Re-verify approved bundle manifest and Zero-Trace cleanliness BEFORE any subprocess!
        verified_manifest = verify_approved_bundle_manifest(
            bundle_dir,
            manifest_entries,
            self.allowed_read_roots,
        )
        prepared_manifest = launch_meta.get("manifest_entries")
        if isinstance(prepared_manifest, Mapping) and dict(verified_manifest) != dict(prepared_manifest):
            raise PrivacyViolationError(
                "Manifest entries do not match the approved manifest recorded in launch.json"
            )
        if clean_script_rel not in verified_manifest:
            raise PrivacyViolationError(
                f"remote_script_rel {clean_script_rel!r} is not listed in the approved manifest"
            )

        if dry_run:
            with self._acquire_lock():
                if self.has_unconfirmed_release():
                    raise RuntimeError(
                        "Colab execution blocked by active_lease or RELEASE_UNCONFIRMED sentinel; "
                        "reconcile the owning run first"
                    )
            return record

        gpu_flag = gpu_flag_for_backend(record.backend)
        if gpu_flag is None:
            raise ValidationError("Cannot execute Colab managed run for vint_cpu backend")

        if self.require_lease_helper and not self._has_lease_helper():
            raise RuntimeError(
                "Durable-UUID lease helper is required for Colab allocation but is unavailable"
            )

        # Acquire exclusive serialization lock and persist durable active_lease.json BEFORE allocating any VM.
        # Survives SIGKILL / os._exit crashes and prevents concurrent VM allocation across threads/processes.
        with self._acquire_lock():
            if self.has_unconfirmed_release():
                raise RuntimeError(
                    "Colab execution blocked by active_lease or RELEASE_UNCONFIRMED sentinel; "
                    "reconcile the owning run first"
                )
            allocating_record = ColabRunRecord(
                run_id=record.run_id,
                backlog_id=record.backlog_id,
                experiment_id=record.experiment_id,
                job_uuid=record.job_uuid,
                session_name=record.session_name,
                backend=record.backend,
                state=ColabRunState.ALLOCATING,
                started_at_utc=record.started_at_utc,
                wall_budget_s=record.wall_budget_s,
                estimated_cu=record.estimated_cu,
                before_cu=record.before_cu,
                unit_name=record.unit_name,
                launch_id=record.launch_id,
            )
            self._persist_active_lease(record=allocating_record, run_dir=resolved_run_dir)
            self._persist_run_record(resolved_run_dir, allocating_record)

        colab_home = resolved_run_dir / "colab_home"
        env = build_isolated_colab_env(colab_home, real_home=self.real_home)
        session_config_path = colab_home / "colab-sessions.json"
        artifacts_dir = assert_path_allowed_for_write(
            resolved_run_dir / "artifacts",
            [resolved_run_dir],
            repo_root=self.repo_root,
        )
        artifacts_dir.mkdir(parents=True, exist_ok=True)

        start_mono = time.monotonic()
        hard_deadline = start_mono + float(record.wall_budget_s)

        def remaining_s(cap_s: float | None = None) -> float:
            left = hard_deadline - time.monotonic()
            if left <= 0.0:
                raise _WallBudgetExceeded("wall_budget_exceeded")
            if cap_s is not None:
                return min(left, cap_s)
            return left

        allocation_attempted = False
        allocation_uncertain = False
        endpoint_sha256: str | None = None
        verified_artifacts: dict[str, str] = {}
        failure_reasons: list[str] = []
        job_succeeded = False

        try:
            # 1. Allocate managed session (never `colab run`!).
            # When require_lease_helper=True, NEVER fall back to plain `colab new` even if helper disappears mid-flight.
            allocation_attempted = True
            if self.require_lease_helper or self._has_lease_helper():
                try:
                    new_res = self._run_lease_helper(
                        "new",
                        run_dir=resolved_run_dir,
                        gpu_flag=gpu_flag,
                        env=env,
                        session_config_path=session_config_path,
                        timeout_s=remaining_s(180.0),
                    )
                except (OSError, RuntimeError) as exc:
                    allocation_attempted = False
                    failure_reasons.append(f"lease_helper_unavailable: {exc}")
                    new_res = _CommandResult(returncode=127, stdout="", stderr=str(exc), timed_out=False)
            else:
                new_res = self._run_colab_cli(
                    ["new", "-s", record.session_name, "--gpu", gpu_flag],
                    env=env,
                    timeout_s=remaining_s(180.0),
                    session_config_path=session_config_path,
                )
            if new_res.timed_out:
                allocation_uncertain = True
                failure_reasons.append("allocation_timed_out: allocation exceeded deadline; server state uncertain")
            elif new_res.returncode != 0:
                if self._has_lease_helper() and not (resolved_run_dir / "refused").is_file():
                    allocation_uncertain = True
                failure_reasons.append(f"allocation_failed: allocator exited with code {new_res.returncode}")
            else:
                ep_file = resolved_run_dir / "endpoint.sha256"
                if ep_file.is_file() and not ep_file.is_symlink():
                    ep_text = ep_file.read_text(encoding="utf-8").strip()
                    endpoint_sha256 = ep_text if len(ep_text) == 64 else None
                if endpoint_sha256 is None:
                    endpoint_sha256 = _extract_endpoint_sha256(
                        session_config_path,
                        record.session_name,
                        colab_home,
                    )
                running_record = ColabRunRecord(
                    run_id=record.run_id,
                    backlog_id=record.backlog_id,
                    experiment_id=record.experiment_id,
                    job_uuid=record.job_uuid,
                    session_name=record.session_name,
                    backend=record.backend,
                    state=ColabRunState.RUNNING,
                    started_at_utc=record.started_at_utc,
                    wall_budget_s=record.wall_budget_s,
                    estimated_cu=record.estimated_cu,
                    before_cu=record.before_cu,
                    endpoint_sha256=endpoint_sha256,
                    unit_name=record.unit_name,
                    launch_id=record.launch_id,
                )
                self._persist_run_record(resolved_run_dir, running_record)

                # 2. Upload all approved bundle files.
                upload_ok = True
                for rel_name in sorted(verified_manifest.keys()):
                    local_file = (bundle_dir / rel_name).resolve(strict=False)
                    remote_target = f"/content/{rel_name}"
                    up_res = self._run_colab_cli(
                        ["upload", "-s", record.session_name, str(local_file), remote_target],
                        env=env,
                        timeout_s=remaining_s(120.0),
                        session_config_path=session_config_path,
                    )
                    if up_res.timed_out or up_res.returncode != 0:
                        upload_ok = False
                        failure_reasons.append(
                            f"upload_failed: {rel_name} rc={up_res.returncode} timed_out={up_res.timed_out}"
                        )
                        break

                # 3. Execute remote script with independent hard outer wall-clock deadline.
                if upload_ok:
                    local_script = (bundle_dir / clean_script_rel).resolve(strict=False)
                    exec_outer_timeout = remaining_s(
                        require_float(max_exec_seconds, "max_exec_seconds", minimum=0.2)
                        if max_exec_seconds is not None
                        else None
                    )
                    cli_idle_timeout = max(30, min(600, int(record.wall_budget_s)))
                    exec_res = self._run_colab_cli(
                        [
                            "exec",
                            "-s",
                            record.session_name,
                            "-f",
                            str(local_script),
                            "--timeout",
                            str(cli_idle_timeout),
                            "--env",
                            f"BROXY_JOB_UUID={record.job_uuid}",
                            "--env",
                            f"BROXY_RUN_ID={record.run_id}",
                            "--env",
                            f"BROXY_WALL_BUDGET_S={record.wall_budget_s}",
                        ],
                        env=env,
                        timeout_s=exec_outer_timeout,
                        session_config_path=session_config_path,
                    )
                    if exec_res.timed_out:
                        failure_reasons.append("exec_outer_wall_timeout: remote execution exceeded outer wall deadline")
                    elif exec_res.returncode != 0:
                        failure_reasons.append(f"exec_cli_nonzero: colab exec exited with code {exec_res.returncode}")

                    # 4. Download job_status.json + declared artifacts (NEVER trust cli_rc == 0 alone!).
                    if not exec_res.timed_out:
                        status_local = assert_path_allowed_for_write(
                            artifacts_dir / "job_status.json",
                            [artifacts_dir],
                            repo_root=self.repo_root,
                        )
                        dl_status = self._run_colab_cli(
                            [
                                "download",
                                "-s",
                                record.session_name,
                                "/content/job_status.json",
                                str(status_local),
                            ],
                            env=env,
                            timeout_s=remaining_s(120.0),
                            session_config_path=session_config_path,
                        )
                        if dl_status.timed_out or dl_status.returncode != 0 or not status_local.is_file():
                            failure_reasons.append(
                                f"download_job_status_failed: rc={dl_status.returncode} timed_out={dl_status.timed_out}"
                            )
                        else:
                            try:
                                status_payload = json.loads(status_local.read_text(encoding="utf-8"))
                            except (OSError, json.JSONDecodeError) as exc:
                                failure_reasons.append(f"invalid_job_status_json: {exc}")
                                status_payload = None

                            if status_payload is not None:
                                try:
                                    declared = extract_declared_artifacts(status_payload)
                                except ValidationError as exc:
                                    declared = {}
                                    failure_reasons.append(f"invalid_artifact_entries: {exc}")

                                downloaded_digests: dict[str, str] = {}
                                for art_rel in sorted(declared.keys()):
                                    art_local = assert_path_allowed_for_write(
                                        artifacts_dir / art_rel,
                                        [artifacts_dir],
                                        repo_root=self.repo_root,
                                    )
                                    art_local.parent.mkdir(parents=True, exist_ok=True)
                                    dl_art = self._run_colab_cli(
                                        [
                                            "download",
                                            "-s",
                                            record.session_name,
                                            f"/content/{art_rel}",
                                            str(art_local),
                                        ],
                                        env=env,
                                        timeout_s=remaining_s(120.0),
                                        session_config_path=session_config_path,
                                    )
                                    if dl_art.timed_out or dl_art.returncode != 0 or not art_local.is_file():
                                        failure_reasons.append(
                                            f"download_artifact_failed: {art_rel} rc={dl_art.returncode}"
                                        )
                                        continue
                                    downloaded_digests[art_rel] = _sha256_file(art_local)

                                status_ok, status_reasons = validate_remote_job_status(
                                    status_payload,
                                    downloaded_digests,
                                )
                                if not status_ok:
                                    failure_reasons.extend(status_reasons)
                                elif not failure_reasons:
                                    verified_artifacts = dict(downloaded_digests)
                                    job_succeeded = True
        except _WallBudgetExceeded:
            failure_reasons.append(f"wall_budget_exceeded: hard deadline {record.wall_budget_s}s reached")
        finally:
            # 5. Unconditional managed stop + double server verification + Zero-Trace colab_home purge.
            stop_ok = True
            stop_reason: str | None = None
            if allocation_attempted:
                try:
                    stop_res = self._run_colab_cli(
                        ["stop", "-s", record.session_name],
                        env=env,
                        timeout_s=60.0,
                        session_config_path=session_config_path,
                    )
                    if stop_res.timed_out or stop_res.returncode != 0:
                        stop_ok = False
                        stop_reason = (
                            f"stop_failed: rc={stop_res.returncode} timed_out={stop_res.timed_out}"
                        )
                except OSError as exc:
                    stop_ok = False
                    stop_reason = f"stop_os_error: {exc}"

                if self._has_lease_helper():
                    try:
                        rel_res = self._run_lease_helper(
                            "release",
                            run_dir=resolved_run_dir,
                            gpu_flag=gpu_flag,
                            env=env,
                            session_config_path=session_config_path,
                            timeout_s=150.0,
                        )
                        if rel_res.timed_out or rel_res.returncode != 0:
                            stop_ok = False
                            stop_reason = (
                                f"lease_release_failed: rc={rel_res.returncode} timed_out={rel_res.timed_out}"
                            )
                        else:
                            # Verified durable-UUID release succeeded even if CLI session config was absent.
                            stop_ok = True
                            stop_reason = None
                            allocation_uncertain = False
                    except OSError as exc:
                        stop_ok = False
                        stop_reason = f"lease_release_os_error: {exc}"

            double_ok, last_quota, probe_reason = self._double_verify_released(
                probe_timeout_s=probe_timeout_s,
            )

            release_confirmed = stop_ok and double_ok and not allocation_uncertain
            elapsed_s = round(max(0.0, time.monotonic() - start_mono), 3)
            after_cu = last_quota.balance_cu if last_quota is not None else None
            actual_cu_spent = (
                compute_actual_cu_spent(record.before_cu, after_cu)
                if record.before_cu is not None and after_cu is not None
                else None
            )
            post_active = last_quota.active_assignments if last_quota is not None else None

            if not release_confirmed:
                release_issues = [
                    item
                    for item in (
                        "allocation_uncertain" if allocation_uncertain else None,
                        stop_reason,
                        probe_reason,
                    )
                    if item
                ]
                failure_reasons.extend(release_issues)
                final_state = ColabRunState.RELEASE_UNCONFIRMED
                summary = "; ".join(failure_reasons) or "release_unconfirmed"
                final_record = ColabRunRecord(
                    run_id=record.run_id,
                    backlog_id=record.backlog_id,
                    experiment_id=record.experiment_id,
                    job_uuid=record.job_uuid,
                    session_name=record.session_name,
                    backend=record.backend,
                    state=final_state,
                    started_at_utc=record.started_at_utc,
                    finished_at_utc=_utc_now_iso(),
                    wall_budget_s=record.wall_budget_s,
                    elapsed_s=elapsed_s,
                    estimated_cu=record.estimated_cu,
                    before_cu=record.before_cu,
                    after_cu=after_cu,
                    actual_cu_spent=actual_cu_spent,
                    endpoint_sha256=endpoint_sha256,
                    unit_name=record.unit_name,
                    launch_id=record.launch_id,
                    post_active_assignments=post_active,
                    artifact_digests=verified_artifacts,
                    error_summary=summary,
                )
                with self._acquire_lock():
                    self._persist_unconfirmed_release(
                        record=final_record,
                        run_dir=resolved_run_dir,
                        reason="; ".join(release_issues) or "release_unconfirmed",
                    )
                    self._clear_active_lease(expected_job_uuid=record.job_uuid)
                    self._persist_run_record(resolved_run_dir, final_record)
            else:
                # Confirmed zero active assignments twice: purge colab_home containing proxy tokens/logs/history!
                _purge_directory(colab_home)
                final_state = ColabRunState.COMPLETED if job_succeeded else ColabRunState.FAILED
                summary = None if job_succeeded else ("; ".join(failure_reasons) or "remote_job_failed")
                final_record = ColabRunRecord(
                    run_id=record.run_id,
                    backlog_id=record.backlog_id,
                    experiment_id=record.experiment_id,
                    job_uuid=record.job_uuid,
                    session_name=record.session_name,
                    backend=record.backend,
                    state=final_state,
                    started_at_utc=record.started_at_utc,
                    finished_at_utc=_utc_now_iso(),
                    wall_budget_s=record.wall_budget_s,
                    elapsed_s=elapsed_s,
                    estimated_cu=record.estimated_cu,
                    before_cu=record.before_cu,
                    after_cu=after_cu,
                    actual_cu_spent=actual_cu_spent,
                    endpoint_sha256=endpoint_sha256,
                    unit_name=record.unit_name,
                    launch_id=record.launch_id,
                    post_active_assignments=post_active,
                    artifact_digests=verified_artifacts if job_succeeded else {},
                    error_summary=summary,
                )
                with self._acquire_lock():
                    self._clear_active_lease(expected_job_uuid=record.job_uuid)
                    self._persist_run_record(resolved_run_dir, final_record)

        return final_record

    def reconcile_unconfirmed_run(
        self,
        run_dir: Path,
        *,
        probe_timeout_s: float = 30.0,
    ) -> ColabRunRecord:
        """Attempt stop and double-verify `Active assignments == 0` before clearing owning sentinel."""
        resolved_run_dir = assert_path_allowed_for_write(
            run_dir,
            self.allowed_write_roots,
            repo_root=self.repo_root,
        )
        record, _launch_meta = self._load_prepared_state(resolved_run_dir)
        colab_home = resolved_run_dir / "colab_home"

        with self._acquire_lock():
            unconfirmed_entries = self._read_unconfirmed_entries()
            active_owner = self.read_active_lease()
            owns_unconfirmed = record.job_uuid in unconfirmed_entries
            owns_active = active_owner is not None and active_owner.get("job_uuid") == record.job_uuid
            if unconfirmed_entries and not owns_unconfirmed and not owns_active:
                owners = ", ".join(sorted(unconfirmed_entries.keys()))
                raise RuntimeError(
                    f"Cannot reconcile {record.run_id}: unconfirmed_release sentinel belongs to "
                    f"job_uuid(s)=[{owners}]"
                )
            if active_owner is not None and not owns_active and not owns_unconfirmed:
                owner_uuid = active_owner.get("job_uuid")
                raise RuntimeError(
                    f"Cannot reconcile {record.run_id}: active_lease sentinel belongs to "
                    f"job_uuid={owner_uuid!r} (run_id={active_owner.get('run_id')!r})"
                )
            if colab_home.exists() and not colab_home.is_symlink():
                env = build_isolated_colab_env(colab_home, real_home=self.real_home)
                session_config_path = colab_home / "colab-sessions.json"
                try:
                    self._run_colab_cli(
                        ["stop", "-s", record.session_name],
                        env=env,
                        timeout_s=60.0,
                        session_config_path=session_config_path,
                    )
                except OSError:
                    pass
            else:
                tmp_stop = tempfile.TemporaryDirectory(prefix="broxy-colab-reconcile-")
                try:
                    tmp_home = Path(tmp_stop.name) / "colab_home"
                    env = build_isolated_colab_env(tmp_home, real_home=self.real_home)
                    try:
                        self._run_colab_cli(
                            ["stop", "-s", record.session_name],
                            env=env,
                            timeout_s=60.0,
                        )
                    except OSError:
                        pass
                finally:
                    tmp_stop.cleanup()

            lease_release_ok = True
            gpu_flag = gpu_flag_for_backend(record.backend)
            if self._has_lease_helper() and gpu_flag is not None:
                tmp_lease = tempfile.TemporaryDirectory(prefix="broxy-colab-lease-reconcile-")
                try:
                    lease_home = (
                        colab_home
                        if (colab_home.exists() and not colab_home.is_symlink())
                        else Path(tmp_lease.name) / "colab_home"
                    )
                    lease_env = build_isolated_colab_env(lease_home, real_home=self.real_home)
                    lease_cfg = lease_home / "colab-sessions.json"
                    rel_res = self._run_lease_helper(
                        "release",
                        run_dir=resolved_run_dir,
                        gpu_flag=gpu_flag,
                        env=lease_env,
                        session_config_path=lease_cfg,
                        timeout_s=150.0,
                    )
                    if rel_res.timed_out or rel_res.returncode != 0:
                        lease_release_ok = False
                except OSError:
                    lease_release_ok = False
                finally:
                    tmp_lease.cleanup()

            double_ok, last_quota, probe_reason = self._double_verify_released(
                probe_timeout_s=probe_timeout_s,
            )
            if not lease_release_ok:
                double_ok = False
                probe_reason = probe_reason or "lease_helper_release_unconfirmed"
            after_cu = last_quota.balance_cu if last_quota is not None else record.after_cu
            actual_cu_spent = (
                compute_actual_cu_spent(record.before_cu, after_cu)
                if record.before_cu is not None and after_cu is not None
                else record.actual_cu_spent
            )
            post_active = (
                last_quota.active_assignments
                if last_quota is not None
                else record.post_active_assignments
            )

            if double_ok:
                _purge_directory(colab_home)
                self._clear_unconfirmed_release(expected_job_uuid=record.job_uuid)
                self._clear_active_lease(expected_job_uuid=record.job_uuid)
                updated = ColabRunRecord(
                    run_id=record.run_id,
                    backlog_id=record.backlog_id,
                    experiment_id=record.experiment_id,
                    job_uuid=record.job_uuid,
                    session_name=record.session_name,
                    backend=record.backend,
                    state=ColabRunState.RELEASED,
                    started_at_utc=record.started_at_utc,
                    finished_at_utc=_utc_now_iso(),
                    wall_budget_s=record.wall_budget_s,
                    elapsed_s=record.elapsed_s,
                    estimated_cu=record.estimated_cu,
                    before_cu=record.before_cu,
                    after_cu=after_cu,
                    actual_cu_spent=actual_cu_spent,
                    endpoint_sha256=record.endpoint_sha256,
                    unit_name=record.unit_name,
                    launch_id=record.launch_id,
                    post_active_assignments=0,
                    artifact_digests=record.artifact_digests,
                    error_summary=record.error_summary,
                )
                self._persist_run_record(resolved_run_dir, updated)
                return updated

            updated = ColabRunRecord(
                run_id=record.run_id,
                backlog_id=record.backlog_id,
                experiment_id=record.experiment_id,
                job_uuid=record.job_uuid,
                session_name=record.session_name,
                backend=record.backend,
                state=ColabRunState.RELEASE_UNCONFIRMED,
                started_at_utc=record.started_at_utc,
                finished_at_utc=_utc_now_iso(),
                wall_budget_s=record.wall_budget_s,
                elapsed_s=record.elapsed_s,
                estimated_cu=record.estimated_cu,
                before_cu=record.before_cu,
                after_cu=after_cu,
                actual_cu_spent=actual_cu_spent,
                endpoint_sha256=record.endpoint_sha256,
                unit_name=record.unit_name,
                launch_id=record.launch_id,
                post_active_assignments=post_active,
                artifact_digests=record.artifact_digests,
                error_summary=probe_reason or record.error_summary or "release_unconfirmed",
            )
            self._persist_unconfirmed_release(
                record=updated,
                run_dir=resolved_run_dir,
                reason=probe_reason or "release_unconfirmed",
            )
            self._clear_active_lease(expected_job_uuid=record.job_uuid)
            self._persist_run_record(resolved_run_dir, updated)
            return updated

    def plan_detached_launch(
        self,
        *,
        unit_name: str,
        run_dir: Path,
        backend: ComputeBackend,
        wall_budget_s: int,
        factory_script: Path,
        inhibit_bin: Path,
        launch_id: str | None = None,
        inhibit_ttl_s: int | None = None,
        python_bin: str = "/usr/bin/python3",
        quota: ColabQuotaSnapshot | None = None,
        dry_run: bool = True,
        bundle_dir: Path | None = None,
        manifest_entries: Mapping[str, str] | None = None,
        remote_script_rel: str | None = None,
        data_dir: Path | None = None,
    ) -> dict[str, Any]:
        """Plan (or prepare + launch when dry_run=False) a detached `systemd-run --user` + `vintctl-rs inhibit` run."""
        resolved_ttl = inhibit_ttl_s if inhibit_ttl_s is not None else max(60, wall_budget_s + 900)
        resolved_run_dir = Path(run_dir).resolve(strict=False)

        prepared_record: ColabRunRecord | None = None
        if bundle_dir is not None and manifest_entries is not None and not dry_run:
            prepared_record = self.prepare_run(
                run_dir=resolved_run_dir,
                bundle_dir=bundle_dir,
                manifest_entries=manifest_entries,
                backend=backend,
                wall_budget_s=wall_budget_s,
                remote_script_rel=remote_script_rel,
                unit_name=unit_name,
                launch_id=launch_id,
            )
            resolved_launch_id = prepared_record.launch_id or launch_id or f"launch-{uuid.uuid4().hex[:12]}"
        elif (resolved_run_dir / "launch.json").is_file() and not (resolved_run_dir / "launch.json").is_symlink():
            prep_rec, prep_meta = self._load_prepared_state(resolved_run_dir)
            if launch_id is not None and prep_rec.launch_id != launch_id:
                raise ValidationError(
                    f"Provided launch_id {launch_id!r} mismatches prepared launch.json {prep_rec.launch_id!r}"
                )
            resolved_launch_id = prep_rec.launch_id or f"launch-{uuid.uuid4().hex[:12]}"
            if not dry_run and prep_meta.get("unit_name") and prep_meta.get("unit_name") != unit_name:
                raise ValidationError(
                    f"unit_name {unit_name!r} mismatches prepared launch.json {prep_meta.get('unit_name')!r}"
                )
            prepared_record = prep_rec
        else:
            if not dry_run:
                raise RuntimeError(
                    "Cannot execute detached launch without a prepared run_dir (missing launch.json) "
                    "or explicit bundle_dir + manifest_entries"
                )
            resolved_launch_id = launch_id or f"launch-{uuid.uuid4().hex[:12]}"

        quota_snap = quota if quota is not None else self.probe_usage()
        decision = evaluate_preflight(
            backend=backend,
            wall_budget_s=wall_budget_s,
            quota=quota_snap,
            policy=self.policy,
            has_unconfirmed_release=self.has_unconfirmed_release(),
        )
        argv = build_detached_systemd_argv(
            unit_name=unit_name,
            run_dir=resolved_run_dir,
            launch_id=resolved_launch_id,
            factory_script=Path(factory_script).resolve(strict=False),
            inhibit_bin=Path(inhibit_bin).resolve(strict=False),
            inhibit_ttl_s=resolved_ttl,
            python_bin=python_bin,
            repo_root=self.repo_root,
            data_dir=Path(data_dir).resolve(strict=False) if data_dir is not None else self.state_dir.parent,
            colab_bin=self.colab_bin.resolve(strict=False),
        )

        plan: dict[str, Any] = {
            "unit_name": unit_name,
            "launch_id": resolved_launch_id,
            "run_dir": str(resolved_run_dir),
            "backend": backend.value,
            "wall_budget_s": wall_budget_s,
            "inhibit_ttl_s": resolved_ttl,
            "estimated_cu": estimate_cu(backend, max(0, wall_budget_s), self.policy),
            "projected_remaining_cu": decision.projected_remaining_cu,
            "recommended_gpu_flag": decision.recommended_gpu_flag,
            "preflight": decision.to_dict(),
            "argv": argv,
            "dry_run": dry_run,
            "prepared": prepared_record is not None,
            "launched": False,
        }

        if not dry_run:
            if not decision.allowed:
                raise RuntimeError(f"Detached launch blocked by preflight: {'; '.join(decision.reasons)}")
            assert_path_allowed_for_write(
                resolved_run_dir,
                self.allowed_write_roots,
                repo_root=self.repo_root,
            )
            env: dict[str, str] = {}
            for key in _SAFE_SUBPROCESS_ENV_KEYS:
                val = os.environ.get(key)
                if val is not None:
                    env[key] = val
            if "XDG_RUNTIME_DIR" in os.environ:
                env["XDG_RUNTIME_DIR"] = os.environ["XDG_RUNTIME_DIR"]
            if "DBUS_SESSION_BUS_ADDRESS" in os.environ:
                env["DBUS_SESSION_BUS_ADDRESS"] = os.environ["DBUS_SESSION_BUS_ADDRESS"]
            if "HOME" in os.environ:
                env["HOME"] = os.environ["HOME"]
            res = _run_subprocess_bounded(argv, env=env, timeout_s=60.0)
            if res.timed_out or res.returncode != 0:
                raise RuntimeError(
                    f"systemd-run detached launch failed: rc={res.returncode} timed_out={res.timed_out}"
                )
            plan["launched"] = True

        return plan

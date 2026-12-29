"""Generate opt-in systemd user units. No daemon-reload, enable, start or stop here."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any, Sequence

from model_factory.domain.privacy_guard import (
    assert_clean_payload, assert_clean_text, assert_path_allowed_for_read,
    assert_path_allowed_for_write, fsync_directory, is_forbidden_path,
)
from model_factory.domain.types import PrivacyViolationError, ValidationError, require_int, require_str
from model_factory.shell.colab_runner import _atomic_write_text


SERVICE_NAME = "broxy-model-factory.service"
TIMER_NAME = "broxy-model-factory.timer"


def _absolute(path: Path, name: str) -> str:
    """Only accept single literal systemd argv tokens, without quoting or expansions."""
    raw = str(path)
    if (not isinstance(path, Path) or not path.is_absolute() or ".." in path.parts
            or not re.fullmatch(r"/[a-zA-Z0-9_./+@:-]+", raw)):
        raise ValidationError(f"{name} requires a safe absolute path")
    assert_clean_text(raw, location=name)
    if is_forbidden_path(path):
        raise PrivacyViolationError("Protected unit path")
    return raw


def render_systemd_units(
    *, factory_script: Path, repo_root: Path, data_dir: Path,
    python_bin: Path = Path("/usr/bin/python3.13"), inhibit_bin: Path | None = None,
    interval_minutes: int = 30, slice_name: str = "vintcheck.slice", wall_timeout_s: int = 2400,
) -> tuple[str, str]:
    interval = require_int(interval_minutes, "interval_minutes", minimum=5)
    timeout = require_int(wall_timeout_s, "wall_timeout_s", minimum=60)
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\.slice", require_str(slice_name, "slice_name")):
        raise ValidationError("Invalid systemd slice name")
    root = _absolute(repo_root, "repo_root")
    argv = [
        _absolute(python_bin, "python_bin"), "-OB", _absolute(factory_script, "factory_script"),
        "--repo-root", root, "--data-dir", _absolute(data_dir, "data_dir"), "autopilot", "tick", "--probe-colab",
    ]
    if inhibit_bin is not None:
        argv[:0] = [
            _absolute(inhibit_bin, "inhibit_bin"), "inhibit", "--name", SERVICE_NAME,
            "--class", "batch", "--ttl", str(timeout), "--",
        ]

    service = f"""[Unit]
Description=Broxy Model Factory autopilot tick

[Service]
Type=oneshot
WorkingDirectory={root}
Slice={slice_name}
Nice=15
IOSchedulingClass=best-effort
IOSchedulingPriority=7
MemoryHigh=384M
MemoryMax=512M
MemorySwapMax=0
CPUQuota=100%
TasksMax=128
TimeoutStartSec={timeout}
NoNewPrivileges=yes
PrivateTmp=yes
UMask=0077
StandardOutput=null
StandardError=journal
ExecStart={" ".join(argv)}
"""
    # OnActiveSec schedules the first run even when the service has never run.
    timer = f"""[Unit]
Description=Periodically check the Broxy Model Factory backlog

[Timer]
OnActiveSec={interval}min
OnUnitInactiveSec={interval}min
RandomizedDelaySec=60
FixedRandomDelay=true
AccuracySec=1s
Persistent=false
Unit={SERVICE_NAME}

[Install]
WantedBy=timers.target
"""
    assert_clean_text(service, location=SERVICE_NAME)
    assert_clean_text(timer, location=TIMER_NAME)
    return service, timer


def _targets(unit_dir: Path, roots: Sequence[Path]) -> tuple[Path, Path]:
    directory = assert_path_allowed_for_write(unit_dir, roots)
    service = assert_path_allowed_for_write(directory / SERVICE_NAME, roots)
    timer = assert_path_allowed_for_write(directory / TIMER_NAME, roots)
    return service, timer


def install_systemd_units(
    unit_dir: Path, *, service_text: str, timer_text: str, allowed_write_roots: Sequence[Path],
) -> dict[str, str]:
    """Install files only. Digests are indexed by the exact unit filenames."""
    service, timer = _targets(unit_dir, allowed_write_roots)
    units = {service: require_str(service_text, "service_text"), timer: require_str(timer_text, "timer_text")}
    assert_clean_payload(list(units.values()), location="systemd_units")
    service.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    for path, content in units.items():
        _atomic_write_text(path, content)
    return {path.name: hashlib.sha256(content.encode("utf-8")).hexdigest() for path, content in units.items()}


def uninstall_systemd_units(unit_dir: Path, *, allowed_write_roots: Sequence[Path]) -> dict[str, bool]:
    service, timer = _targets(unit_dir, allowed_write_roots)
    removed = {}
    for path in (timer, service):
        try:
            path.unlink()
        except FileNotFoundError:
            removed[path.name] = False
        else:
            fsync_directory(path.parent)
            removed[path.name] = True
    return removed


def verify_systemd_units_syntax(service_path: Path, timer_path: Path) -> dict[str, Any]:
    """Run the local offline verifier, without communicating with a running user manager."""
    paths = [assert_path_allowed_for_read(path, [path.parent]) for path in (service_path, timer_path)]
    binary = shutil.which("systemd-analyze")
    if binary is None:
        return {"available": False, "ok": False, "returncode": None, "stdout": "", "stderr": "Unavailable"}
    try:
        proc = subprocess.run(
            [binary, "--user", "verify", "--man=no", *map(str, paths)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
            timeout=30, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {"available": True, "ok": False, "returncode": None, "stdout": "", "stderr": "Verification failed"}
    output = {"stdout": proc.stdout, "stderr": proc.stderr}
    try:
        assert_clean_payload(output, location="systemd_verify")
    except PrivacyViolationError:
        output = {"stdout": "", "stderr": "Verification diagnostics withheld by privacy policy"}
    return {"available": True, "ok": proc.returncode == 0, "returncode": proc.returncode, **output}

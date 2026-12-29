#!/usr/bin/env python3
"""External google-colab-cli 0.8.0 durable-UUID lease helper (runs ONLY inside colab-cli venv).

Never imported into `tools/model_factory/src/model_factory/` (which stays 100% Python stdlib).
Invoked strictly as a subprocess with isolated `HOME`, `JOB_CONFIG`, and read-only ADC credentials:
  <colab-venv-python> -OB colab_lease_helper.py --auth=adc <new|release> <run_dir> <gpu>

Exit codes:
  0: allocation or verified release succeeded
  2: invalid invocation or unsupported CLI version / GPU
  3: duplicate allocation prevented (endpoint.sha256 or active server assignment already exists)
  4: unexpected server response during release observation
  5: final GET did not confirm empty assignment
  6: recorded endpoint.sha256 still present in list_assignments()
  7: uncertain allocation (no endpoint.sha256 and no refused marker -> RELEASE_UNCONFIRMED)
"""

from __future__ import annotations

import hashlib
from importlib.metadata import version
import os
from pathlib import Path
import sys
import time
import uuid

from colab_cli.auth import AuthProvider
from colab_cli.client import (
    Assignment,
    ColabRequestError,
    GetAssignmentResponse,
    TooManyAssignmentsError,
    get_status_code,
)
from colab_cli.commands import session
from colab_cli.common import state
from requests.exceptions import ReadTimeout, RequestException


SUPPORTED_GPUS = ("T4", "L4", "A100")


def _digest(endpoint: str) -> str:
    return hashlib.sha256(endpoint.encode("utf-8")).hexdigest()


def _atomic_write_text(path: Path, text: str) -> None:
    tmp = path.with_suffix(path.suffix + ".part")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    os.replace(tmp, path)
    dir_fd = os.open(str(path.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _remember(record_path: Path, endpoint: str) -> None:
    value = _digest(endpoint)
    if record_path.exists() and record_path.read_text(encoding="utf-8").strip() != value:
        raise ValueError("assignment endpoint changed unexpectedly")
    _atomic_write_text(record_path, value + "\n")


def _retry_call(fn, *args, delays: tuple[float, ...] = (0.0, 1.0, 3.0, 6.0)):
    last_exc: Exception | None = None
    for delay in delays:
        if delay > 0.0:
            time.sleep(delay)
        try:
            return fn(*args)
        except (RequestException, ColabRequestError) as exc:
            last_exc = exc
    if last_exc is not None:
        raise last_exc
    raise RuntimeError("retry_call failed without exception")


def main(argv: list[str]) -> int:
    if len(argv) != 5 or argv[1] != "--auth=adc":
        return 2
    if version("google-colab-cli") != "0.8.0":
        return 2

    operation = argv[2]
    run_dir = Path(argv[3]).resolve(strict=False)
    gpu = argv[4]
    if gpu not in SUPPORTED_GPUS or not run_dir.is_dir():
        return 2
    job_config = os.environ.get("JOB_CONFIG", "").strip()
    if not job_config:
        return 2

    session_id_path = run_dir / "session.id"
    if not session_id_path.is_file() or session_id_path.is_symlink():
        return 2

    state.auth_provider = AuthProvider.ADC
    state.config_path = job_config
    job = uuid.UUID(session_id_path.read_text(encoding="utf-8").strip())
    session_name = "broxy-" + job.hex
    options = session.resolve_runtime_options(gpu, None, high_mem=False)
    client = state.client
    record_path = run_dir / "endpoint.sha256"
    alloc_status_path = run_dir / "allocation-status"
    refused_path = run_dir / "refused"

    class DurableTrainingAssignment:
        def assign(self, _unused, **kwargs):
            try:
                result = client.assign(job, **kwargs)
            except TooManyAssignmentsError:
                _atomic_write_text(alloc_status_path, "quota\n")
                _atomic_write_text(refused_path, "quota\n")
                raise
            except ColabRequestError as exc:
                code = get_status_code(exc)
                _atomic_write_text(alloc_status_path, f"http-{code}\n")
                if code in (400, 401, 403, 429):
                    _atomic_write_text(refused_path, "allocation refused\n")
                raise
            except ReadTimeout:
                _atomic_write_text(alloc_status_path, "read-timeout\n")
                raise
            except RequestException:
                _atomic_write_text(alloc_status_path, "request-error\n")
                raise
            _remember(record_path, result.endpoint)
            return result

    if operation == "new":
        if record_path.exists() or isinstance(client._get_assignment(job, *options), Assignment):
            return 3
        state._client = DurableTrainingAssignment()
        session.new(session=session_name, gpu=gpu, tpu=None, high_mem=False)
        return 0

    if operation == "release":
        # Observe over 27s (0+3+6+8+10) for late server-side allocations after timed-out POSTs.
        for delay in (0.0, 3.0, 6.0, 8.0, 10.0):
            if delay > 0.0:
                time.sleep(delay)
            try:
                current = client._get_assignment(job, *options)
            except (RequestException, ColabRequestError):
                continue
            if isinstance(current, Assignment):
                _remember(record_path, current.endpoint)
                _retry_call(client.unassign, current.endpoint)
            elif not isinstance(current, GetAssignmentResponse):
                return 4

        final = _retry_call(client._get_assignment, job, *options)
        if isinstance(final, Assignment):
            _remember(record_path, final.endpoint)
            _retry_call(client.unassign, final.endpoint)
            final = _retry_call(client._get_assignment, job, *options)
        if not isinstance(final, GetAssignmentResponse):
            return 5

        live = {_digest(item.endpoint) for item in _retry_call(client.list_assignments)}
        if record_path.exists() and record_path.read_text(encoding="utf-8").strip() in live:
            return 6
        if not record_path.exists() and not refused_path.exists():
            return 7
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

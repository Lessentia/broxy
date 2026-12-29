"""Imperative shell for loading evaluation bundles and atomically writing verification reports.

Enforces filesystem containment and Zero-Trace privacy scans BEFORE reading inputs
and BEFORE writing any JSON output, with temp + fsync + replace + directory fsync.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
from typing import Any, Mapping, Sequence

from model_factory.domain.interpreter import interpret_evaluation
from model_factory.domain.privacy_guard import (
    assert_clean_payload,
    assert_clean_text,
    assert_path_allowed_for_read,
    assert_path_allowed_for_write,
    fsync_directory,
)
from model_factory.domain.types import (
    EvalSnapshot,
    ValidationError,
    VerificationReport,
    require_mapping,
    require_str,
)


def load_eval_bundle(
    bundle_path: Path,
    allowed_roots: Sequence[Path],
) -> tuple[str, EvalSnapshot, EvalSnapshot | None]:
    """Load, Zero-Trace scan, and parse a typed evaluation bundle JSON file."""
    resolved = assert_path_allowed_for_read(Path(bundle_path), allowed_roots)
    if not resolved.is_file():
        raise ValidationError(f"Evaluation bundle file does not exist: {resolved.name}")

    try:
        raw_text = resolved.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValidationError(f"Failed to read evaluation bundle: {exc}") from exc

    assert_clean_text(raw_text, location=f"eval_bundle:{resolved.name}")

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"Invalid JSON in evaluation bundle: {exc}") from exc

    assert_clean_payload(payload, location=f"eval_bundle:{resolved.name}")

    obj = require_mapping(payload, "eval_bundle")
    experiment_id = require_str(obj.get("experiment_id"), "experiment_id")

    raw_candidate = obj.get("candidate")
    if raw_candidate is None and "candidate_eval" in obj:
        raw_candidate = obj.get("candidate_eval")
    if raw_candidate is None:
        raise ValidationError("eval_bundle.candidate is required")
    candidate = EvalSnapshot.from_dict(raw_candidate)

    raw_baseline = obj.get("baseline")
    if raw_baseline is None and "baseline_eval" in obj:
        raw_baseline = obj.get("baseline_eval")
    baseline = EvalSnapshot.from_dict(raw_baseline) if raw_baseline is not None else None

    return experiment_id, candidate, baseline


def _atomic_write_json(
    target_path: Path,
    payload: Mapping[str, Any],
    allowed_write_roots: Sequence[Path],
    *,
    repo_root: Path | None = None,
) -> Path:
    resolved_target = assert_path_allowed_for_write(
        target_path,
        allowed_write_roots,
        repo_root=repo_root,
    )
    assert_clean_payload(payload, location=f"write:{resolved_target.name}")
    serialized = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    assert_clean_text(serialized, location=f"write_text:{resolved_target.name}")

    parent_dir = resolved_target.parent
    assert_path_allowed_for_write(parent_dir, allowed_write_roots, repo_root=repo_root)
    parent_dir.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{resolved_target.name}.",
        suffix=".tmp",
        dir=str(parent_dir),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, resolved_target)
        fsync_directory(parent_dir)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise

    return resolved_target


def verify_and_write_report(
    bundle_path: Path,
    output_dir: Path,
    *,
    allowed_read_roots: Sequence[Path],
    allowed_write_roots: Sequence[Path],
    now_utc: str,
    hard_zerocot_cap_usd: float = 0.50,
    repo_root: Path | None = None,
) -> tuple[VerificationReport, Path, Path | None]:
    """Verify an evaluation bundle and atomically write report + optional Zero-CoT spec JSON."""
    clean_now_utc = require_str(now_utc, "now_utc")
    resolved_output_dir = assert_path_allowed_for_write(
        Path(output_dir),
        allowed_write_roots,
        repo_root=repo_root,
    )

    experiment_id, candidate, baseline = load_eval_bundle(bundle_path, allowed_read_roots)
    report = interpret_evaluation(
        experiment_id,
        candidate,
        baseline,
        now_utc=clean_now_utc,
        hard_zerocot_cap_usd=hard_zerocot_cap_usd,
    )

    report_payload = report.to_dict()
    assert_clean_payload(report_payload, location="verification_report")
    report_path = _atomic_write_json(
        resolved_output_dir / "verification_report.json",
        report_payload,
        allowed_write_roots,
        repo_root=repo_root,
    )

    spec_path: Path | None = None
    stale_spec_path = resolved_output_dir / "zerocot_spec.json"
    if report.zerocot_spec is not None:
        spec_payload = report.zerocot_spec.to_dict()
        assert_clean_payload(spec_payload, location="zerocot_spec")
        spec_path = _atomic_write_json(
            stale_spec_path,
            spec_payload,
            allowed_write_roots,
            repo_root=repo_root,
        )
    elif stale_spec_path.exists() and not stale_spec_path.is_symlink():
        stale_spec_path.unlink()
        fsync_directory(resolved_output_dir)

    return report, report_path, spec_path

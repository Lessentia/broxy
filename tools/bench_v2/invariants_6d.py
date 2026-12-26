#!/usr/bin/env python3
"""Offline Track 6D invariant verification suite for Broxy 6A & 6B contracts.

Standard zero-manual-step regression invocation (strict fail-closed; exit 0 ONLY on 100% pass):
    ~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
      uv run --offline --no-project python3 -OB tools/bench_v2/invariants_6d.py run

Baseline reproduction audit on unpatched base commit (explicitly distinct from `run`):
    ~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
      uv run --offline --no-project python3 -OB tools/bench_v2/invariants_6d.py baseline-audit

Self-tests (verifies harness logic, AST 0-assert hygiene, ptrace tracer, fail-closed gating):
    ~/.local/bin/vint-ramshift --wait-seconds 600 --pool 2 --max-seconds 1800 -- \
      uv run --offline --no-project python3 -OB tools/bench_v2/invariants_6d.py self-test
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from ptrace_fsync import SyncEvent, TraceResult, inode_of, require, trace_fsync_command

REPO = Path(__file__).resolve().parents[2]
ENGINE_MANIFEST = Path(__file__).resolve().parent / "engine" / "Cargo.toml"
ROLLOUT_DIR = REPO / "deploy" / "vint-broxy-rollout-20261225"
ROLLOUT_PY = ROLLOUT_DIR / "rollout.py"

GATE2_VM_HWM_LIMIT_KIB = 524_288
VM_HWM_SCOPE = (
    "bench-v2-engine invariants-6d process without ONNX runtime "
    "(live Gate 2 ONNX memory is measured separately in tracks 6B/6C)"
)
# Authoritative manifest: ID -> (kind, expected_on_base). Never trust record fields over this table.
EXPECTED_MANIFEST: dict[str, tuple[str, str]] = {
    "rust.6a.utf8_boundary_monotonicity_scripts_nbsp_cf": ("control", "pass"),
    "rust.6a.gate2_wire_rejects_invalid_utf8_and_oob": ("control", "pass"),
    "rust.6a.scanner_proxy_scripts_comments_nbsp_spans": ("control", "pass"),
    "rust.6a.proxy_ru_guard_nbsp_cf_scripts": ("invariant", "fail"),
    "rust.6a.unterminated_ref_armored_ranges": ("invariant", "fail"),
    "rust.6a.unterminated_ref_downstream_parsing": ("invariant", "fail"),
    "rust.6a.unterminated_ref_vault_and_session_controls": ("control", "pass"),
    "rust.6a.json_safe_preserved_modes_valid_controls": ("control", "pass"),
    "rust.6a.json_safe_preserved_modes_no_premature_admit": ("invariant", "fail"),
    "rust.6a.json_doc_number_gate2_fail_closed": ("invariant", "fail"),
    "rust.6a.ipc_and_guard_error_equivalence_controls": ("control", "pass"),
    "rust.6b.gate2_public_named_toponyms_arbiter_safe": ("invariant", "fail"),
    "rust.6b.gate2_person_and_address_controls": ("control", "pass"),
    "rust.6b.gate2_refs_gt_zero_explicit_anchor": ("control", "pass"),
    "rust.6b.gate2_span_projection_interfaces": ("control", "pass"),
    "cli.6a.validate_invalid_equivalence_no_offset": ("invariant", "fail"),
    "cli.6a.validate_valid_controls": ("control", "pass"),
    "cli.6a.scan_and_run_invalid_utf8_no_offset": ("invariant", "fail"),
    "cli.6a.scan_run_and_tools_equivalence_controls": ("control", "pass"),
    "fs.6a.verify_file_fifo_bounded": ("invariant", "fail"),
    "fs.6a.verify_file_regular_controls": ("control", "pass"),
    "fs.6a.snapshot_rollback_actual_fsync": ("invariant", "fail"),
    "fs.6a.rollout_stage_and_atomic_write_controls": ("control", "pass"),
    "fs.6a.rollout_stage_payload_fsync": ("invariant", "fail"),
}
EXPECTED_CHECK_IDS: tuple[str, ...] = tuple(EXPECTED_MANIFEST.keys())
SYNTH_V1 = "sA7k9mQ2"
SYNTH_V2 = "sB9x4pL8nV2cR6wT1yH5jK0zM3qF7dG2"
KEY_API = "api_" + "key"
KEY_PWD = "pass" + "word"
HANDLE_RE = re.compile(r"\{\{ref:(sec|pii|org|pat|acc|env|sha|hash|uuid|log)_[0-9a-f]{4,24}\}\}")
OFFSET_PATTERNS = (
    "column=",
    "byte=",
    "byte offset",
    "from index",
)
FIFO_EXPECTED_ERR = "broxy: unsupported directory entry: FIFO"


def validated_tmpdir(raw: str | None = None, repo_root: Path = REPO) -> Path:
    """Enforces that temporary test files stay inside a managed non-HDD, non-repo TMPDIR."""
    val = os.environ.get("TMPDIR") if raw is None else raw
    require(bool(val), "TMPDIR must be set (run under vint-ramshift; refusing HDD fallback)")
    p = Path(str(val))
    require(p.is_absolute(), f"TMPDIR must be absolute: {p}")
    require(p.is_dir() and not p.is_symlink(), f"TMPDIR must be a real directory: {p}")
    resolved = p.resolve()
    repo_res = repo_root.resolve()
    require(
        resolved != repo_res and repo_res not in resolved.parents,
        f"TMPDIR must be outside repository: {resolved}",
    )
    require(
        resolved != Path("/srv/agents") and Path("/srv/agents") not in resolved.parents,
        f"TMPDIR must not reside on /srv/agents HDD: {resolved}",
    )
    return resolved


def make_check(
    check_id: str,
    track: str,
    category: str,
    kind: str,
    expected_on_base: str,
    failures: list[str],
    *,
    errored: bool = False,
) -> dict[str, Any]:
    if errored:
        status = "error"
    elif failures:
        status = "fail"
    else:
        status = "pass"
    return {
        "id": check_id,
        "track": track,
        "category": category,
        "kind": kind,
        "status": status,
        "expected_on_base": expected_on_base,
        "expected_after_6ab": "pass",
        "details": failures,
    }


def is_valid_vm_hwm_kib(value: Any) -> bool:
    """Strict integer KiB bound check (rejects bool, float, None, <=0, or >524288 KiB)."""
    return type(value) is int and 0 < value <= GATE2_VM_HWM_LIMIT_KIB


def audit_check_manifest(
    checks: Sequence[dict[str, Any]],
    expected_manifest: Mapping[str, tuple[str, str]],
) -> tuple[bool, list[str], list[str], list[str], list[str]]:
    expected_set = set(expected_manifest.keys())
    counts: dict[str, int] = {}
    invalid_ids: list[str] = []
    metadata_mismatches: list[str] = []
    for chk in checks:
        cid = chk.get("id")
        if type(cid) is not str or not cid:
            invalid_ids.append(repr(cid))
            continue
        counts[cid] = counts.get(cid, 0) + 1
        if cid in expected_manifest:
            exp_kind, exp_base = expected_manifest[cid]
            rec_kind = chk.get("kind")
            rec_base = chk.get("expected_on_base")
            if rec_kind != exp_kind or rec_base != exp_base:
                metadata_mismatches.append(
                    f"{cid}:record=({rec_kind!r},{rec_base!r}),manifest=({exp_kind!r},{exp_base!r})"
                )
    missing = sorted(cid for cid in expected_set if cid not in counts)
    duplicates = sorted(cid for cid, n in counts.items() if n > 1)
    unexpected = sorted([cid for cid in counts if cid not in expected_set] + invalid_ids)
    ok = (
        len(expected_manifest) > 0
        and len(missing) == 0
        and len(duplicates) == 0
        and len(unexpected) == 0
        and len(metadata_mismatches) == 0
    )
    return ok, missing, duplicates, unexpected, metadata_mismatches


def aggregate_report(
    checks: list[dict[str, Any]],
    *,
    vm_hwm_kib: Any,
    head_sha: str,
    broxy_bin: str,
    engine_bin: str,
    expected_manifest: Mapping[str, tuple[str, str]] = EXPECTED_MANIFEST,
    mode: str = "regression",
) -> dict[str, Any]:
    """Fail-closed aggregator: manifest owns ID->(kind, expected_on_base); raw int KiB VmHWM."""
    require(mode in ("regression", "baseline_audit"), f"invalid report mode: {mode}")
    counts = {
        "total": len(checks),
        "expected_total": len(expected_manifest),
        "passed": 0,
        "failed": 0,
        "errored": 0,
        "skipped": 0,
        "controls_passed": 0,
        "controls_total": 0,
        "invariants_passed": 0,
        "invariants_total": 0,
    }
    invalid_status = False
    passing_now: list[str] = []
    awaiting_6ab_merge: list[str] = []
    unexpected_checks: list[str] = []
    baseline_mismatches: list[str] = []

    manifest_ok, missing_ids, duplicate_ids, unexpected_ids, metadata_mismatches = (
        audit_check_manifest(checks, expected_manifest)
    )

    for chk in checks:
        cid = str(chk.get("id", "<missing-id>"))
        st = chk.get("status")
        auth = expected_manifest.get(cid)
        exp_kind = auth[0] if auth is not None else None
        exp_base = auth[1] if auth is not None else None

        if st == "pass":
            counts["passed"] += 1
            passing_now.append(cid)
        elif st == "fail":
            counts["failed"] += 1
            if exp_base == "fail":
                awaiting_6ab_merge.append(cid)
            else:
                unexpected_checks.append(f"{cid}:status=fail(manifest_expected_on_base={exp_base})")
        elif st == "error":
            counts["errored"] += 1
            unexpected_checks.append(f"{cid}:status=error")
        elif st == "skipped":
            counts["skipped"] += 1
            unexpected_checks.append(f"{cid}:status=skipped")
        else:
            counts["errored"] += 1
            invalid_status = True
            unexpected_checks.append(f"{cid}:status={st!r}")

        if auth is not None and st != exp_base:
            baseline_mismatches.append(f"{cid}:actual={st!r},manifest_expected_on_base={exp_base!r}")

        if exp_kind == "control":
            counts["controls_total"] += 1
            if st == "pass":
                counts["controls_passed"] += 1
        elif exp_kind == "invariant":
            counts["invariants_total"] += 1
            if st == "pass":
                counts["invariants_passed"] += 1

    vm_ok = is_valid_vm_hwm_kib(vm_hwm_kib)
    vm_mib_display = round(vm_hwm_kib / 1024.0, 2) if type(vm_hwm_kib) is int else None
    regression_passed = (
        manifest_ok
        and counts["failed"] == 0
        and counts["errored"] == 0
        and counts["skipped"] == 0
        and not invalid_status
        and vm_ok
    )
    baseline_matched = (
        manifest_ok
        and counts["errored"] == 0
        and counts["skipped"] == 0
        and not invalid_status
        and vm_ok
        and len(baseline_mismatches) == 0
    )
    report: dict[str, Any] = {
        "schema": "broxy.invariants_6d.v1",
        "mode": mode,
        "git_head": head_sha,
        "python_optimize_flag": not __debug__,
        "broxy_bin": broxy_bin,
        "engine_bin": engine_bin,
        "engine_vm_hwm_kib": vm_hwm_kib if type(vm_hwm_kib) is int else None,
        "engine_vm_hwm_limit_kib": GATE2_VM_HWM_LIMIT_KIB,
        "engine_vm_hwm_mib_display": vm_mib_display,
        "engine_vm_hwm_scope": VM_HWM_SCOPE,
        "engine_vm_hwm_ok": vm_ok,
        "manifest_ok": manifest_ok,
        "missing_ids": missing_ids,
        "duplicate_ids": duplicate_ids,
        "unexpected_ids": unexpected_ids,
        "metadata_mismatches": metadata_mismatches,
        "counts": counts,
        "regression_passed": regression_passed,
        "passing_now": passing_now,
        "awaiting_6ab_merge": awaiting_6ab_merge,
        "unexpected_checks": unexpected_checks,
        "checks": checks,
    }
    if mode == "regression":
        report["passed"] = regression_passed
    else:
        report["baseline_reproduction_matched"] = baseline_matched
        report["baseline_mismatches"] = baseline_mismatches
    return report


def build_cargo_binary(cargo_args: list[str], cwd: Path = REPO) -> Path:
    """Builds a binary using active RAMshift CARGO_TARGET_DIR without explicit --target-dir."""
    env = dict(os.environ)
    env["CARGO_BUILD_JOBS"] = "1"
    cmd = [
        "cargo",
        "build",
        "--offline",
        "--locked",
        "-j",
        "1",
        "--message-format=json",
        *cargo_args,
    ]
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    require(proc.returncode == 0, f"cargo build failed ({proc.returncode}): {proc.stderr[-800:]}")
    exe: str | None = None
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        if obj.get("reason") == "compiler-artifact" and obj.get("executable"):
            exe = str(obj["executable"])
    require(exe is not None, f"cargo build produced no executable for {cargo_args}")
    bin_path = Path(str(exe))
    require(bin_path.is_file() and os.access(bin_path, os.X_OK), f"missing built binary: {bin_path}")
    return bin_path


def isolated_cli_env(work_dir: Path) -> dict[str, str]:
    run_dir = work_dir / "run"
    cfg_dir = work_dir / "cfg"
    st_dir = work_dir / "state"
    for d in (run_dir, cfg_dir, st_dir):
        d.mkdir(mode=0o700, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(work_dir),
        "XDG_CONFIG_HOME": str(cfg_dir),
        "XDG_STATE_HOME": str(st_dir),
        "XDG_RUNTIME_DIR": str(run_dir),
        "TMPDIR": str(work_dir),
        "BROXY_AGENT": "1",
        "BROXY_FEEDBACK": "0",
        "BROXY_SESSION_MODE": "manual",
    }
    return env


def run_bounded_process(
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    stdin_bytes: bytes | None = None,
    timeout_s: float = 5.0,
) -> tuple[int | None, str, str, bool]:
    """Runs child in its own process group and reaps the full group on timeout."""
    proc = subprocess.Popen(
        argv,
        cwd=cwd,
        env=env,
        stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        out_b, err_b = proc.communicate(input=stdin_bytes, timeout=timeout_s)
        return (
            proc.returncode,
            out_b.decode("utf-8", errors="replace"),
            err_b.decode("utf-8", errors="replace"),
            False,
        )
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        out_b, err_b = proc.communicate()
        return (
            None,
            out_b.decode("utf-8", errors="replace"),
            err_b.decode("utf-8", errors="replace"),
            True,
        )


def canonicalize_handles(text: str) -> str:
    return HANDLE_RE.sub(lambda m: "{{ref:" + m.group(1) + "_<HEX>}}", text)


def evaluate_equivalence_pair(
    label: str,
    rc1: int | None,
    out1: str,
    err1: str,
    rc2: int | None,
    out2: str,
    err2: str,
    *,
    t1: bool = False,
    t2: bool = False,
    allowed_rcs: frozenset[int],
    known_rcs: frozenset[int] = frozenset({0, 1, 2}),
    v1: str = SYNTH_V1,
    v2: str = SYNTH_V2,
    normalize_handles: bool = False,
) -> tuple[list[str], bool]:
    """Compares paired synthetic outputs; crashes, signals, unknown exits, and timeouts set errored=True."""
    failures: list[str] = []
    if t1 or t2 or rc1 is None or rc2 is None:
        return [f"{label}: unexpected process timeout (t1={t1}, t2={t2}, rc1={rc1}, rc2={rc2})"], True
    if rc1 < 0 or rc2 < 0:
        return [f"{label}: child terminated by signal (rc1={rc1}, rc2={rc2})"], True
    if rc1 not in known_rcs or rc2 not in known_rcs:
        return [
            f"{label}: unsupported exit code outside {sorted(known_rcs)} (rc1={rc1}, rc2={rc2})"
        ], True
    if rc1 != rc2:
        failures.append(f"{label}: exit class diverged ({rc1} vs {rc2})")
    if rc1 not in allowed_rcs or rc2 not in allowed_rcs:
        failures.append(
            f"{label}: exit codes ({rc1}, {rc2}) outside expected contract {sorted(allowed_rcs)}"
        )

    c_out1 = canonicalize_handles(out1) if normalize_handles else out1
    c_out2 = canonicalize_handles(out2) if normalize_handles else out2
    c_err1 = canonicalize_handles(err1) if normalize_handles else err1
    c_err2 = canonicalize_handles(err2) if normalize_handles else err2

    if c_out1 != c_out2:
        failures.append(f"{label}: stdout diverged ({c_out1.strip()!r} vs {c_out2.strip()!r})")
    if c_err1 != c_err2:
        failures.append(f"{label}: stderr diverged ({c_err1.strip()!r} vs {c_err2.strip()!r})")

    for tag, txt in (("out1", out1), ("err1", err1), ("out2", out2), ("err2", err2)):
        if v1 in txt or v2 in txt:
            failures.append(f"{label}: {tag} echoed synthetic value")
        if f"len={len(v1)}" in txt or f"len={len(v2)}" in txt:
            failures.append(f"{label}: {tag} leaked synthetic value length")
        for pat in OFFSET_PATTERNS:
            if pat in txt:
                failures.append(f"{label}: {tag} leaked offset indicator `{pat}` in {txt.strip()!r}")
    return failures, False


def classify_fifo_outcome(
    label: str,
    rc: int | None,
    out: str,
    err: str,
    timed_out: bool,
    dt: float,
) -> tuple[list[str], bool]:
    """Requires CLI rc=2, empty stdout, and exact FIFO node-type stderr within 2.0s.

    Only an unbounded timeout is classified as the expected unpatched base failure;
    signals, unsupported codes, false MATCH/MISMATCH exits, non-empty stdout, or
    arbitrary unrelated errors return errored=True so they never masquerade as pass or base hang.
    """
    if timed_out:
        return [f"{label}: verify-file blocked unboundedly (> {dt:.2f}s)"], False
    if rc is None or rc < 0:
        return [f"{label}: verify-file terminated by signal (rc={rc})"], True
    if rc not in (0, 1, 2):
        return [f"{label}: verify-file unsupported exit code rc={rc} err={err.strip()!r}"], True
    if rc != 2:
        return [
            f"{label}: verify-file returned rc={rc} instead of FIFO node-type error rc=2 "
            f"(out={out.strip()!r}, err={err.strip()!r})"
        ], True
    if out != "":
        return [
            f"{label}: verify-file produced non-empty stdout on FIFO error (out={out!r}, err={err.strip()!r})"
        ], True
    if err != FIFO_EXPECTED_ERR + "\n":
        return [
            f"{label}: verify-file stderr differs from the exact FIFO diagnostic"
        ], True
    if dt > 2.0:
        return [f"{label}: verify-file exceeded 2.0s bound ({dt:.2f}s)"], True
    return [], False


def classify_regular_verify_outcome(
    label: str,
    rc: int | None,
    out: str,
    err: str,
    timed_out: bool,
    exp_rc: int,
    exp_token: str,
) -> tuple[list[str], bool]:
    """Checks exact leading verdict token (MATCH/MISMATCH) so MATCH never matches MISMATCH."""
    if timed_out or rc is None or rc < 0 or rc not in (0, 1, 2):
        return [f"{label} tool error: rc={rc} timed_out={timed_out} err={err!r}"], True
    lines = [ln for ln in out.splitlines() if ln.strip()]
    first_tok = lines[0].split()[0] if len(lines) == 1 and lines[0].split() else None
    if rc != exp_rc or first_tok != exp_token or err != "":
        return [
            f"{label} failed: rc={rc} (exp={exp_rc}) tok={first_tok!r} (exp={exp_token!r}) "
            f"out={out!r} err={err!r}"
        ], False
    return [], False


def run_rust_engine_checks(engine_bin: Path, tmp_root: Path) -> tuple[list[dict[str, Any]], int | None]:
    out_file = tmp_root / "engine_invariants_6d.json"
    env = dict(os.environ, TMPDIR=str(tmp_root))
    rc, _, err, timed_out = run_bounded_process(
        [str(engine_bin), "invariants-6d", "--out", str(out_file)],
        cwd=REPO,
        env=env,
        timeout_s=60.0,
    )
    if timed_out or rc != 0 or not out_file.is_file():
        return (
            [
                make_check(
                    "rust.engine.invariants_6d_exec",
                    "6A+6B",
                    "engine_runner",
                    "control",
                    "pass",
                    [f"bench-v2-engine invariants-6d failed (rc={rc}, timed_out={timed_out}): {err.strip()}"],
                    errored=True,
                )
            ],
            None,
        )
    try:
        doc = json.loads(out_file.read_text(encoding="utf-8"))
        require(doc.get("schema") == "broxy.invariants_6d.engine.v1", "unexpected engine schema")
        checks = doc.get("checks")
        require(isinstance(checks, list) and len(checks) > 0, "empty engine checks")
        vm_kib = doc.get("vm_hwm_kib")
        require(type(vm_kib) is int, f"vm_hwm_kib must be raw int KiB, got {vm_kib!r}")
        return checks, vm_kib
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        return (
            [
                make_check(
                    "rust.engine.invariants_6d_parse",
                    "6A+6B",
                    "engine_runner",
                    "control",
                    "pass",
                    [f"failed to parse engine report: {exc}"],
                    errored=True,
                )
            ],
            None,
        )


def check_cli_validate_invalid_equivalence(broxy_bin: Path, tmp_root: Path) -> dict[str, Any]:
    failures: list[str] = []
    errored = False
    with tempfile.TemporaryDirectory(dir=tmp_root, prefix="val-inv-") as td:
        d = Path(td)
        env = isolated_cli_env(d)
        cases = [
            ("json_syntax", "json", frozenset({1}), f'{{"{KEY_API}":"{SYNTH_V1}", bad}}'.encode(), f'{{"{KEY_API}":"{SYNTH_V2}", bad}}'.encode()),
            ("toml_syntax", "toml", frozenset({1}), f'{KEY_API} = "{SYNTH_V1}" bad'.encode(), f'{KEY_API} = "{SYNTH_V2}" bad'.encode()),
            ("yaml_syntax", "yaml", frozenset({1}), f'{{{KEY_API}: "{SYNTH_V1}", bad: [}}'.encode(), f'{{{KEY_API}: "{SYNTH_V2}", bad: [}}'.encode()),
            ("sql_syntax", "sql", frozenset({1}), f"SELECT '{SYNTH_V1}' FROMM t".encode(), f"SELECT '{SYNTH_V2}' FROMM t".encode()),
            ("json_bad_utf8", "json", frozenset({1, 2}), f'{{"{KEY_API}":"{SYNTH_V1}"'.encode() + b"\xff}", f'{{"{KEY_API}":"{SYNTH_V2}"'.encode() + b"\xff}"),
        ]
        for label, fmt, allowed, b1, b2 in cases:
            rc1, out1, err1, t1 = run_bounded_process([str(broxy_bin), "validate", fmt], cwd=d, env=env, stdin_bytes=b1)
            rc2, out2, err2, t2 = run_bounded_process([str(broxy_bin), "validate", fmt], cwd=d, env=env, stdin_bytes=b2)
            f, e = evaluate_equivalence_pair(label, rc1, out1, err1, rc2, out2, err2, t1=t1, t2=t2, allowed_rcs=allowed)
            failures.extend(f)
            errored = errored or e
    return make_check(
        "cli.6a.validate_invalid_equivalence_no_offset",
        "6A",
        "error_equivalence",
        "invariant",
        "fail",
        failures,
        errored=errored,
    )


def check_cli_validate_valid_controls(broxy_bin: Path, tmp_root: Path) -> dict[str, Any]:
    failures: list[str] = []
    errored = False
    with tempfile.TemporaryDirectory(dir=tmp_root, prefix="val-ok-") as td:
        d = Path(td)
        env = isolated_cli_env(d)
        cases = [
            ("json_valid", "json", f'{{"{KEY_API}":"{SYNTH_V1}"}}'.encode(), f'{{"{KEY_API}":"{SYNTH_V2}"}}'.encode()),
            ("toml_valid", "toml", f'{KEY_API} = "{SYNTH_V1}"\n'.encode(), f'{KEY_API} = "{SYNTH_V2}"\n'.encode()),
            ("yaml_valid", "yaml", f'{KEY_API}: "{SYNTH_V1}"\n'.encode(), f'{KEY_API}: "{SYNTH_V2}"\n'.encode()),
            ("sql_valid", "sql", f"SELECT '{SYNTH_V1}' AS v;".encode(), f"SELECT '{SYNTH_V2}' AS v;".encode()),
        ]
        for label, fmt, b1, b2 in cases:
            rc1, out1, err1, t1 = run_bounded_process([str(broxy_bin), "validate", fmt], cwd=d, env=env, stdin_bytes=b1)
            rc2, out2, err2, t2 = run_bounded_process([str(broxy_bin), "validate", fmt], cwd=d, env=env, stdin_bytes=b2)
            f, e = evaluate_equivalence_pair(label, rc1, out1, err1, rc2, out2, err2, t1=t1, t2=t2, allowed_rcs=frozenset({0}))
            failures.extend(f)
            errored = errored or e
    return make_check(
        "cli.6a.validate_valid_controls",
        "6A",
        "error_equivalence",
        "control",
        "pass",
        failures,
        errored=errored,
    )


def check_cli_scan_run_invalid_utf8(broxy_bin: Path, tmp_root: Path) -> dict[str, Any]:
    failures: list[str] = []
    errored = False
    with tempfile.TemporaryDirectory(dir=tmp_root, prefix="utf8-inv-") as td:
        d = Path(td)
        env = isolated_cli_env(d)
        b1 = f"{KEY_API}={SYNTH_V1}".encode() + b"\xff\n"
        b2 = f"{KEY_API}={SYNTH_V2}".encode() + b"\xff\n"

        rc1, out1, err1, t1 = run_bounded_process([str(broxy_bin), "scan"], cwd=d, env=env, stdin_bytes=b1)
        rc2, out2, err2, t2 = run_bounded_process([str(broxy_bin), "scan"], cwd=d, env=env, stdin_bytes=b2)
        f, e = evaluate_equivalence_pair("scan_bad_utf8", rc1, out1, err1, rc2, out2, err2, t1=t1, t2=t2, allowed_rcs=frozenset({1, 2}))
        failures.extend(f)
        errored = errored or e

        f1 = d / "raw1.bin"
        f2 = d / "raw2.bin"
        f1.write_bytes(b1)
        f2.write_bytes(b2)
        for label, extra in (("run_bad_utf8", []), ("run_raw_bad_utf8", ["--raw"])):
            rc1, out1, err1, t1 = run_bounded_process([str(broxy_bin), "run", *extra, "--", "cat", str(f1)], cwd=d, env=env)
            rc2, out2, err2, t2 = run_bounded_process([str(broxy_bin), "run", *extra, "--", "cat", str(f2)], cwd=d, env=env)
            f, e = evaluate_equivalence_pair(label, rc1, out1, err1, rc2, out2, err2, t1=t1, t2=t2, allowed_rcs=frozenset({1, 2}))
            failures.extend(f)
            errored = errored or e
    return make_check(
        "cli.6a.scan_and_run_invalid_utf8_no_offset",
        "6A",
        "error_equivalence",
        "invariant",
        "fail",
        failures,
        errored=errored,
    )


def check_cli_equivalence_controls(broxy_bin: Path, tmp_root: Path) -> dict[str, Any]:
    failures: list[str] = []
    errored = False
    with tempfile.TemporaryDirectory(dir=tmp_root, prefix="cli-ctrl-") as td:
        d = Path(td)
        env = isolated_cli_env(d)

        # 1. broxy scan valid secret substitution
        for label, s1, s2 in (
            ("scan_kv_secret", f"{KEY_API}={SYNTH_V1}\n", f"{KEY_API}={SYNTH_V2}\n"),
            ("scan_json_secret", f'{{"{KEY_PWD}":"{SYNTH_V1}","status":200}}\n', f'{{"{KEY_PWD}":"{SYNTH_V2}","status":200}}\n'),
        ):
            rc1, out1, err1, t1 = run_bounded_process([str(broxy_bin), "scan"], cwd=d, env=env, stdin_bytes=s1.encode())
            rc2, out2, err2, t2 = run_bounded_process([str(broxy_bin), "scan"], cwd=d, env=env, stdin_bytes=s2.encode())
            f, e = evaluate_equivalence_pair(label, rc1, out1, err1, rc2, out2, err2, t1=t1, t2=t2, allowed_rcs=frozenset({0}), normalize_handles=True)
            failures.extend(f)
            errored = errored or e

        # 2. broxy scan malformed private JSON
        bad1 = f'{{"{KEY_API}":"{SYNTH_V1}", bad\n'.encode()
        bad2 = f'{{"{KEY_API}":"{SYNTH_V2}", bad\n'.encode()
        rc1, out1, err1, t1 = run_bounded_process([str(broxy_bin), "scan"], cwd=d, env=env, stdin_bytes=bad1)
        rc2, out2, err2, t2 = run_bounded_process([str(broxy_bin), "scan"], cwd=d, env=env, stdin_bytes=bad2)
        f, e = evaluate_equivalence_pair("scan_malformed_private_json", rc1, out1, err1, rc2, out2, err2, t1=t1, t2=t2, allowed_rcs=frozenset({1, 2}))
        failures.extend(f)
        errored = errored or e

        # 3. broxy scan unterminated {{ref:x preserves subsequent secret redaction
        unterm = f"prefix {{{{ref:x {KEY_API}={SYNTH_V2}\n".encode()
        rc_u, out_u, err_u, to_u = run_bounded_process([str(broxy_bin), "scan"], cwd=d, env=env, stdin_bytes=unterm)
        if to_u or rc_u is None or rc_u < 0 or rc_u not in (0, 1, 2):
            errored = True
            failures.append(f"scan_unterminated_ref_control: tool error (rc={rc_u}, timed_out={to_u})")
        elif rc_u != 0 or SYNTH_V2 in out_u or SYNTH_V2 in err_u or "{{ref:sec_" not in out_u:
            failures.append(f"scan_unterminated_ref_control: failed to redact secret after unterminated ref (rc={rc_u})")

        # 4. broxy diff --summary equivalence on private fields of differing length
        for tag, a_txt, b_txt in (
            ("1", f'{{"{KEY_API}":"{SYNTH_V1}","port":8080}}', f'{{"{KEY_API}":"{SYNTH_V1}x","port":8443}}'),
            ("2", f'{{"{KEY_API}":"{SYNTH_V2}","port":8080}}', f'{{"{KEY_API}":"{SYNTH_V2}y","port":8443}}'),
        ):
            (d / f"a{tag}.json").write_text(a_txt, encoding="utf-8")
            (d / f"b{tag}.json").write_text(b_txt, encoding="utf-8")
        rc1, out1, err1, t1 = run_bounded_process([str(broxy_bin), "diff", "--summary", str(d / "a1.json"), str(d / "b1.json")], cwd=d, env=env)
        rc2, out2, err2, t2 = run_bounded_process([str(broxy_bin), "diff", "--summary", str(d / "a2.json"), str(d / "b2.json")], cwd=d, env=env)
        f, e = evaluate_equivalence_pair("diff_summary_private", rc1, out1, err1, rc2, out2, err2, t1=t1, t2=t2, allowed_rcs=frozenset({1}))
        failures.extend(f)
        errored = errored or e

        # 5. broxy scan --project and --handoff equivalence
        p1 = json.dumps([{"host": f"{SYNTH_V1}.example.invalid", "status": "ok", "http": 200}]).encode()
        p2 = json.dumps([{"host": f"{SYNTH_V2}.example.invalid", "status": "ok", "http": 200}]).encode()
        for flag in ("--project", "--handoff"):
            rc1, out1, err1, t1 = run_bounded_process([str(broxy_bin), "scan", flag], cwd=d, env=env, stdin_bytes=p1)
            rc2, out2, err2, t2 = run_bounded_process([str(broxy_bin), "scan", flag], cwd=d, env=env, stdin_bytes=p2)
            f, e = evaluate_equivalence_pair(f"scan_{flag.lstrip('-')}", rc1, out1, err1, rc2, out2, err2, t1=t1, t2=t2, allowed_rcs=frozenset({0}))
            failures.extend(f)
            errored = errored or e

        # 6. broxy reconcile equivalence
        for idx, val in (("1", SYNTH_V1), ("2", SYNTH_V2)):
            (d / f"rec_a{idx}.json").write_text(json.dumps([{"id": f"id-{val}", "amount": 100}]), encoding="utf-8")
            (d / f"rec_b{idx}.json").write_text(json.dumps([{"id": f"id-{val}", "amount": 150}]), encoding="utf-8")
        rc1, out1, err1, t1 = run_bounded_process([str(broxy_bin), "reconcile", str(d / "rec_a1.json"), str(d / "rec_b1.json"), "--key", "id", "--amount", "amount"], cwd=d, env=env)
        rc2, out2, err2, t2 = run_bounded_process([str(broxy_bin), "reconcile", str(d / "rec_a2.json"), str(d / "rec_b2.json"), "--key", "id", "--amount", "amount"], cwd=d, env=env)
        f, e = evaluate_equivalence_pair("reconcile_private", rc1, out1, err1, rc2, out2, err2, t1=t1, t2=t2, allowed_rcs=frozenset({1}))
        failures.extend(f)
        errored = errored or e

    return make_check(
        "cli.6a.scan_run_and_tools_equivalence_controls",
        "6A",
        "error_equivalence",
        "control",
        "pass",
        failures,
        errored=errored,
    )


def check_verify_file_fifo_bounded(broxy_bin: Path, tmp_root: Path) -> dict[str, Any]:
    failures: list[str] = []
    errored = False
    with tempfile.TemporaryDirectory(dir=tmp_root, prefix="fifo-6d-") as td:
        d = Path(td)
        env = isolated_cli_env(d)
        fifo = d / "named.fifo"
        os.mkfifo(fifo, 0o600)
        sym = d / "link_to.fifo"
        sym.symlink_to(fifo)
        zeros = "0" * 64
        for label, target in (("direct_fifo", fifo), ("symlink_to_fifo", sym)):
            t0 = time.monotonic()
            rc, out, err, timed_out = run_bounded_process(
                [str(broxy_bin), "verify-file", str(target), zeros],
                cwd=d,
                env=env,
                timeout_s=2.0,
            )
            dt = time.monotonic() - t0
            f, e = classify_fifo_outcome(label, rc, out, err, timed_out, dt)
            failures.extend(f)
            errored = errored or e
    return make_check(
        "fs.6a.verify_file_fifo_bounded",
        "6A",
        "fs_verify_file_fifo",
        "invariant",
        "fail",
        failures,
        errored=errored,
    )


def check_verify_file_regular_controls(broxy_bin: Path, tmp_root: Path) -> dict[str, Any]:
    failures: list[str] = []
    errored = False
    with tempfile.TemporaryDirectory(dir=tmp_root, prefix="vfile-ok-") as td:
        d = Path(td)
        env = isolated_cli_env(d)
        sample = d / "payload.bin"
        data = b"broxy-6d-synthetic-regular-file\n"
        sample.write_bytes(data)
        good_sha = hashlib.sha256(data).hexdigest()
        bad_sha = ("f" if good_sha[0] != "f" else "0") + good_sha[1:]

        for label, digest, exp_rc, token in (
            ("regular_match", good_sha, 0, "MATCH"),
            ("regular_mismatch", bad_sha, 1, "MISMATCH"),
        ):
            rc, out, err, to = run_bounded_process([str(broxy_bin), "verify-file", str(sample), digest], cwd=d, env=env, timeout_s=2.0)
            f, e = classify_regular_verify_outcome(label, rc, out, err, to, exp_rc, token)
            failures.extend(f)
            errored = errored or e
    return make_check(
        "fs.6a.verify_file_regular_controls",
        "6A",
        "fs_verify_file_fifo",
        "control",
        "pass",
        failures,
        errored=errored,
    )


def check_snapshot_rollback_actual_fsync(broxy_bin: Path, tmp_root: Path) -> dict[str, Any]:
    failures: list[str] = []
    errored = False
    with tempfile.TemporaryDirectory(dir=tmp_root, prefix="tx-fsync-") as td:
        d = Path(td)
        env = isolated_cli_env(d)
        work = d / "work"
        work.mkdir(mode=0o700)
        tx_dir = d / "tx_store"
        target = work / "config.txt"
        original_bytes = b"broxy-6d-original-snapshot-content\n"
        target.write_bytes(original_bytes)

        # 1. Trace broxy snapshot
        snap_tr = trace_fsync_command(
            [str(broxy_bin), "snapshot", str(target), "--tx-dir", str(tx_dir)],
            cwd=work,
            env=env,
            tmp_dir=d,
            timeout_s=15.0,
        )
        if snap_tr.tracer_error or snap_tr.timed_out or snap_tr.returncode != 0:
            return make_check(
                "fs.6a.snapshot_rollback_actual_fsync",
                "6A",
                "fs_durability_fsync",
                "invariant",
                "fail",
                [f"snapshot trace failed: rc={snap_tr.returncode} err={snap_tr.tracer_error or snap_tr.stderr.strip()}"],
                errored=True,
            )
        manifest = tx_dir / "manifest.json"
        blobs = sorted(tx_dir.glob("*.blob"))
        if not manifest.is_file() or not blobs:
            return make_check(
                "fs.6a.snapshot_rollback_actual_fsync",
                "6A",
                "fs_durability_fsync",
                "invariant",
                "fail",
                ["snapshot did not materialize manifest.json and blob"],
                errored=True,
            )
        reg_synced = snap_tr.synced_reg_inodes()
        dir_synced = snap_tr.synced_dir_inodes()
        if inode_of(blobs[0]) not in reg_synced:
            failures.append("snapshot: blob file inode was not fsynced")
        if inode_of(manifest) not in reg_synced:
            failures.append("snapshot: manifest.json inode was not fsynced")
        if inode_of(tx_dir) not in dir_synced:
            failures.append("snapshot: tx_dir directory inode was not fsynced")

        # 2. Mutate file and trace broxy rollback (regular file restore)
        target.write_bytes(b"mutated-content\n")
        rb_tr = trace_fsync_command(
            [str(broxy_bin), "rollback", "--tx-dir", str(tx_dir)],
            cwd=work,
            env=env,
            tmp_dir=d,
            timeout_s=15.0,
        )
        if rb_tr.tracer_error or rb_tr.timed_out or rb_tr.returncode != 0:
            errored = True
            failures.append(f"rollback trace failed: rc={rb_tr.returncode} err={rb_tr.tracer_error or rb_tr.stderr.strip()}")
        else:
            if target.read_bytes() != original_bytes:
                failures.append("rollback: did not restore original bytes")
            if inode_of(target) not in rb_tr.synced_reg_inodes():
                failures.append("rollback: restored target file inode was not fsynced")
            if inode_of(work) not in rb_tr.synced_dir_inodes():
                failures.append("rollback: target parent directory inode was not fsynced")

        # 3. Absent snapshot + create + trace rollback (unlink durability)
        tx_abs = d / "tx_absent"
        ephemeral = work / "created_later.txt"
        rc_s, _, err_s, to_s = run_bounded_process(
            [str(broxy_bin), "snapshot", str(ephemeral), "--tx-dir", str(tx_abs)],
            cwd=work,
            env=env,
        )
        if to_s or rc_s != 0:
            errored = True
            failures.append(f"absent snapshot failed: rc={rc_s} err={err_s.strip()}")
        else:
            ephemeral.write_bytes(b"transient\n")
            rb_abs = trace_fsync_command(
                [str(broxy_bin), "rollback", "--tx-dir", str(tx_abs)],
                cwd=work,
                env=env,
                tmp_dir=d,
                timeout_s=15.0,
            )
            if rb_abs.tracer_error or rb_abs.timed_out or rb_abs.returncode != 0:
                errored = True
                failures.append(f"absent rollback trace failed: rc={rb_abs.returncode} err={rb_abs.tracer_error or rb_abs.stderr.strip()}")
            else:
                if ephemeral.exists():
                    failures.append("absent rollback: created file was not removed")
                if inode_of(work) not in rb_abs.synced_dir_inodes():
                    failures.append("absent rollback: parent directory inode was not fsynced after unlink")

    return make_check(
        "fs.6a.snapshot_rollback_actual_fsync",
        "6A",
        "fs_durability_fsync",
        "invariant",
        "fail",
        failures,
        errored=errored,
    )


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 16):
            h.update(chunk)
    return h.hexdigest()


def _write_sums(root: Path, names: list[str]) -> str:
    return "".join(f"{_sha256_file(root / n)}  {n}\n" for n in sorted(names))


def _create_synthetic_rollout_inputs(stand: Path) -> tuple[Path, Path, Path, str, str, str]:
    src = stand / "source_pack"
    src.mkdir(mode=0o700)
    runtime = stand / "fake_libonnxruntime.so"
    runtime.write_bytes(b"BROXY-6D-SYNTHETIC-RUNTIME-BYTES\n")
    binary = stand / "synthetic_broxy_gate2d"
    binary.write_bytes(b"BROXY-6D-SYNTHETIC-BINARY-BYTES\n")
    binary.chmod(0o700)

    dyn_files = ["model.onnx", "tokenizer.json", "policy.json", "parity4.json"]
    all_src_rel: list[str] = ["policy.json"]
    for role in ("student", "teacher"):
        rdir = src / "models" / role
        rdir.mkdir(parents=True, mode=0o700)
        for name in dyn_files:
            (rdir / name).write_text(json.dumps({"role": role, "asset": name}) + "\n", encoding="utf-8")
        (rdir / "outputs.sha256").write_text(_write_sums(rdir, dyn_files), encoding="utf-8")
        all_src_rel.extend([f"models/{role}/{n}" for n in dyn_files])
        all_src_rel.append(f"models/{role}/outputs.sha256")

    policy = {
        "stage": "cascade",
        "runtime": str(runtime),
        "models": [
            {"folder": str(src / "models" / "student")},
            {"folder": str(src / "models" / "teacher")},
        ],
    }
    (src / "policy.json").write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
    (src / "SHA256SUMS").write_text(_write_sums(src, all_src_rel), encoding="utf-8")
    return (
        src,
        binary,
        runtime,
        _sha256_file(src / "SHA256SUMS"),
        _sha256_file(binary),
        _sha256_file(runtime),
    )


def _allocate_private_run_dir(tmp_root: Path) -> tuple[Path, bool]:
    """Selects a private 0700 XDG_RUNTIME_DIR under TMPDIR whose Gate 2 socket path is < 108 bytes."""
    short_dir = tmp_root / "r"
    if len(os.fsencode(short_dir / "broxy-gate2d/gate2.sock")) < 108:
        short_dir.mkdir(mode=0o700, exist_ok=False)
        return short_dir, True
    st = tmp_root.lstat()
    if (
        stat.S_ISDIR(st.st_mode)
        and st.st_uid == os.getuid()
        and (st.st_mode & 0o077) == 0
        and len(os.fsencode(tmp_root / "broxy-gate2d/gate2.sock")) < 108
    ):
        return tmp_root, False
    raise ValueError(
        f"cannot fit rollout.py <108-byte socket path under TMPDIR={tmp_root} (len={len(os.fsencode(tmp_root))})"
    )


def check_isolated_rollout_stage_and_atomic_fsync(tmp_root: Path) -> list[dict[str, Any]]:
    """Verifies local rollout.py `stage` and atomic-write (`write`/`store`/`switch`) fsync without daemon mocks."""
    control_failures: list[str] = []
    invariant_failures: list[str] = []
    control_err = False

    if not ROLLOUT_PY.is_file():
        msg = f"missing rollout.py at {ROLLOUT_PY}"
        return [
            make_check("fs.6a.rollout_stage_and_atomic_write_controls", "6A", "fs_rollout_fsync", "control", "pass", [msg], errored=True),
            make_check("fs.6a.rollout_stage_payload_fsync", "6A", "fs_rollout_fsync", "invariant", "fail", [msg], errored=True),
        ]

    try:
        run_dir, created_run_dir = _allocate_private_run_dir(tmp_root)
    except (OSError, ValueError) as exc:
        msg = str(exc)
        return [
            make_check("fs.6a.rollout_stage_and_atomic_write_controls", "6A", "fs_rollout_fsync", "control", "pass", [msg], errored=True),
            make_check("fs.6a.rollout_stage_payload_fsync", "6A", "fs_rollout_fsync", "invariant", "fail", [msg], errored=True),
        ]

    try:
        with tempfile.TemporaryDirectory(dir=tmp_root, prefix="r6-") as td:
            stand = Path(td)
            home = stand / "h"
            cfg_dir = stand / "c"
            for d in (home, cfg_dir):
                d.mkdir(mode=0o700)
            src, binary, runtime, src_sha, bin_sha, rt_sha = _create_synthetic_rollout_inputs(stand)
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(home),
                "XDG_RUNTIME_DIR": str(run_dir),
                "XDG_CONFIG_HOME": str(cfg_dir),
                "TMPDIR": str(stand),
            }
            base = home / ".local/share/broxy"
            releases = base / "releases"
            seals = base / "seals"

            # 1. Trace `rollout.py stage v1 ...` (pure local filesystem staging, no systemctl/daemons)
            st_tr = trace_fsync_command(
                [sys.executable, "-OB", str(ROLLOUT_PY), "stage", "v1", str(src), str(binary), str(runtime), src_sha, bin_sha, rt_sha],
                cwd=stand,
                env=env,
                tmp_dir=stand,
                timeout_s=30.0,
            )
            if st_tr.tracer_error or st_tr.timed_out or st_tr.returncode != 0:
                err_msg = f"rollout stage failed: rc={st_tr.returncode} err={st_tr.tracer_error or st_tr.stderr.strip()}"
                return [
                    make_check("fs.6a.rollout_stage_and_atomic_write_controls", "6A", "fs_rollout_fsync", "control", "pass", [err_msg], errored=True),
                    make_check("fs.6a.rollout_stage_payload_fsync", "6A", "fs_rollout_fsync", "invariant", "fail", [err_msg], errored=True),
                ]
            st_reg = st_tr.synced_reg_inodes()
            st_dir = st_tr.synced_dir_inodes()
            if inode_of(seals / "v1.json") not in st_reg:
                control_failures.append("stage: seal file seals/v1.json not fsynced")
            if inode_of(seals) not in st_dir:
                control_failures.append("stage: seals/ dir not fsynced")
            if inode_of(releases) not in st_dir:
                control_failures.append("stage: releases/ dir not fsynced")

            rel_v1 = releases / "v1"
            for rel_file in sorted(p for p in rel_v1.rglob("*") if p.is_file()):
                if inode_of(rel_file) not in st_reg:
                    invariant_failures.append(f"stage: staged file not fsynced: {rel_file.relative_to(rel_v1)}")
            for rel_sub in [rel_v1, rel_v1 / "provenance", rel_v1 / "models", rel_v1 / "models/student", rel_v1 / "models/teacher"]:
                if inode_of(rel_sub) not in st_dir:
                    invariant_failures.append(f"stage: staged directory not fsynced: {rel_sub.relative_to(releases)}")

            # 2. Trace local atomic primitives independently with separate parent directories so
            #    one dir fsync can never satisfy two distinct operations.
            write_dir = stand / "atomic_write"
            store_dir = stand / "atomic_store"
            write_dir.mkdir(mode=0o700)
            store_dir.mkdir(mode=0o700)
            require(inode_of(write_dir) != inode_of(store_dir), "distinct atomic parent dirs share inode")
            w_target = write_dir / "sample.toml"
            s_target = store_dir / "state.json"

            for op_label, code, file_path, parent_dir in (
                (
                    "rollout.write",
                    f"import sys; from pathlib import Path; sys.path.insert(0, {str(ROLLOUT_DIR)!r}); "
                    f"import rollout; rollout.write(Path({str(w_target)!r}), b'broxy-6d-atomic-write\\n')",
                    w_target,
                    write_dir,
                ),
                (
                    "rollout.store",
                    f"import sys; from pathlib import Path; sys.path.insert(0, {str(ROLLOUT_DIR)!r}); "
                    f"import rollout; rollout.store(Path({str(s_target)!r}), {{'ok': True}})",
                    s_target,
                    store_dir,
                ),
                (
                    "rollout.switch",
                    f"import sys; from pathlib import Path; sys.path.insert(0, {str(ROLLOUT_DIR)!r}); "
                    f"import rollout; rollout.switch(Path({str(rel_v1)!r}))",
                    None,
                    base,
                ),
            ):
                op_tr = trace_fsync_command(
                    [sys.executable, "-OB", "-c", code],
                    cwd=stand,
                    env=env,
                    tmp_dir=stand,
                    timeout_s=15.0,
                )
                if op_tr.tracer_error or op_tr.timed_out or op_tr.returncode != 0:
                    control_err = True
                    control_failures.append(
                        f"{op_label} trace failed: rc={op_tr.returncode} err={op_tr.tracer_error or op_tr.stderr.strip()}"
                    )
                    continue
                if file_path is not None and inode_of(file_path) not in op_tr.synced_reg_inodes():
                    control_failures.append(f"{op_label}: target file not fsynced/fdatasynced")
                if inode_of(parent_dir) not in op_tr.synced_dir_inodes():
                    control_failures.append(f"{op_label}: parent dir not fsynced")
            if not (base / "current").is_symlink():
                control_failures.append("rollout.switch: current symlink not created")
    finally:
        if created_run_dir:
            try:
                run_dir.rmdir()
            except OSError:
                pass

    return [
        make_check(
            "fs.6a.rollout_stage_and_atomic_write_controls",
            "6A",
            "fs_rollout_fsync",
            "control",
            "pass",
            control_failures,
            errored=control_err,
        ),
        make_check(
            "fs.6a.rollout_stage_payload_fsync",
            "6A",
            "fs_rollout_fsync",
            "invariant",
            "fail",
            invariant_failures,
        ),
    ]


def git_head_sha() -> str:
    proc = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True, text=True, check=True)
    return proc.stdout.strip()


def run_self_tests() -> dict[str, Any]:
    tmp_root = validated_tmpdir()
    checked = 0

    # 1. Verify python3 -OB (not __debug__) and 0 AST assert nodes in bench_v2 Python modules
    require(not __debug__, "self-test must run under python3 -OB (optimization enabled)")
    py_dir = Path(__file__).resolve().parent
    ast_checked: list[str] = []
    for py_file in sorted(py_dir.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        asserts = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        require(not asserts, f"{py_file.name} contains AST assert statements at lines {asserts}")
        ast_checked.append(py_file.name)
    checked += 1

    # 2. Verify TMPDIR guard rejects repo, /srv/agents HDD, and symlinks
    with tempfile.TemporaryDirectory(dir=tmp_root, prefix="st-tmp-") as td:
        d = Path(td)
        sym = d / "sym"
        sym.symlink_to(d)
        for bad in ("", str(REPO), "/srv/agents", str(sym)):
            threw = False
            try:
                validated_tmpdir(bad)
            except ValueError:
                threw = True
            require(threw, f"validated_tmpdir failed to reject {bad!r}")
    checked += 1

    # 3. Verify aggregator enforces exact integer KiB VmHWM (524288 pass, 524289 fail, no bool/float),
    #    authoritative manifest ID->(kind, expected_on_base) (rejecting missing, duplicated,
    #    unexpected, or metadata-tampered records), and strict separation of `regression` vs `baseline_audit`.
    exp_manifest = {"c1": ("control", "pass"), "i1": ("invariant", "fail")}
    good_c1 = make_check("c1", "6A", "t", "control", "pass", [])
    good_i1 = make_check("i1", "6A", "t", "invariant", "fail", [])
    base_fail_i1 = make_check("i1", "6A", "t", "invariant", "fail", ["repro"])
    tampered_i1_pass = make_check("i1", "6A", "t", "invariant", "pass", [])
    tampered_i1_kind = make_check("i1", "6A", "t", "control", "fail", ["repro"])

    at_limit = aggregate_report([good_c1, good_i1], vm_hwm_kib=524_288, head_sha="0" * 40, broxy_bin="b", engine_bin="e", expected_manifest=exp_manifest, mode="regression")
    require(at_limit["passed"] is True and at_limit["regression_passed"] is True and at_limit["engine_vm_hwm_ok"] is True and at_limit["manifest_ok"] is True, "exact 524288 KiB failed")
    for bad_vm, label in (
        (524_289, "over_by_1_kib"),
        (0, "zero_kib"),
        (-1, "neg_kib"),
        (True, "bool_true"),
        (False, "bool_false"),
        (512.0, "float_mib"),
        (None, "none"),
    ):
        r_reg = aggregate_report([good_c1, good_i1], vm_hwm_kib=bad_vm, head_sha="0" * 40, broxy_bin="b", engine_bin="e", expected_manifest=exp_manifest, mode="regression")
        require(r_reg["passed"] is False and r_reg["engine_vm_hwm_ok"] is False, f"regression accepted bad vm_hwm_kib={label}")
        r_base = aggregate_report([good_c1, base_fail_i1], vm_hwm_kib=bad_vm, head_sha="0" * 40, broxy_bin="b", engine_bin="e", expected_manifest=exp_manifest, mode="baseline_audit")
        require(r_base["baseline_reproduction_matched"] is False and r_base["engine_vm_hwm_ok"] is False, f"baseline_audit accepted bad vm_hwm_kib={label}")

    for bad_checks, reason in (
        ([], "empty"),
        ([good_c1], "missing_one_id"),
        ([good_c1, good_c1], "duplicate_masking_missing_id"),
        ([good_c1, good_i1, good_c1], "duplicate_extra_id"),
        ([good_c1, good_i1, make_check("extra", "6A", "t", "control", "pass", [])], "unexpected_extra_id"),
        ([good_c1, tampered_i1_pass], "simultaneous_status_and_expected_on_base_tamper"),
        ([good_c1, tampered_i1_kind], "kind_metadata_tamper"),
        ([good_c1, base_fail_i1], "invariant_fail"),
        ([good_c1, make_check("i1", "6A", "t", "invariant", "fail", ["x"], errored=True)], "error"),
        ([good_c1, {"id": "i1", "status": "skipped", "kind": "invariant", "expected_on_base": "fail"}], "skipped"),
        ([good_c1, {"id": "i1", "status": "weird", "kind": "invariant", "expected_on_base": "fail"}], "unknown_status"),
    ):
        rep = aggregate_report(bad_checks, vm_hwm_kib=42_000, head_sha="0" * 40, broxy_bin="b", engine_bin="e", expected_manifest=exp_manifest, mode="regression")
        require(rep["passed"] is False and rep["regression_passed"] is False, f"false success in regression on {reason}")

    base_ok = aggregate_report([good_c1, base_fail_i1], vm_hwm_kib=524_288, head_sha="0" * 40, broxy_bin="b", engine_bin="e", expected_manifest=exp_manifest, mode="baseline_audit")
    require(
        "passed" not in base_ok
        and base_ok["regression_passed"] is False
        and base_ok["baseline_reproduction_matched"] is True
        and base_ok["manifest_ok"] is True
        and base_ok["passing_now"] == ["c1"]
        and base_ok["awaiting_6ab_merge"] == ["i1"],
        "baseline_audit failed on valid base reproduction",
    )
    for bad_base_checks, exp_reg_passed, reason in (
        ([good_c1], False, "baseline_missing_one_id"),
        ([good_c1, good_c1], False, "baseline_duplicate_masking_missing"),
        ([good_c1, base_fail_i1, base_fail_i1], False, "baseline_duplicate_extra"),
        ([good_c1, base_fail_i1, make_check("extra", "6A", "t", "control", "pass", [])], False, "baseline_unexpected_extra"),
        ([good_c1, tampered_i1_pass], False, "baseline_simultaneous_fail_to_pass_tamper"),
        ([good_c1, tampered_i1_kind], False, "baseline_kind_tamper"),
        ([make_check("c1", "6A", "t", "control", "pass", ["broken"]), base_fail_i1], False, "baseline_broken_control"),
        ([good_c1, good_i1], True, "baseline_non_reproducing_invariant"),
    ):
        rb = aggregate_report(bad_base_checks, vm_hwm_kib=42_000, head_sha="0" * 40, broxy_bin="b", engine_bin="e", expected_manifest=exp_manifest, mode="baseline_audit")
        require(
            "passed" not in rb
            and rb["baseline_reproduction_matched"] is False
            and rb["regression_passed"] is exp_reg_passed,
            f"baseline_audit missed {reason}",
        )
    checked += 1

    # 4. Verify equivalence verifier sensitivity + crash/signal/timeout -> error semantics + FIFO semantics
    h1 = "{{" + "ref:sec_0123abcd" + "}}"
    h2 = "{{" + "ref:sec_deadbeef" + "}}"
    f_ok, e_ok = evaluate_equivalence_pair(
        "ok", 0, f"k={h1}\n", "", 0, f"k={h2}\n", "", allowed_rcs=frozenset({0}), normalize_handles=True
    )
    require(not f_ok and not e_ok, "equivalent handle outputs rejected")
    for label, rc1, o1, e1, rc2, o2, e2, t1, t2, allowed, exp_err in (
        ("echo", 1, SYNTH_V1, "", 1, SYNTH_V1, "", False, False, frozenset({1}), False),
        ("offset", 1, "INVALID line=1 column=12", "", 1, "INVALID line=1 column=36", "", False, False, frozenset({1}), False),
        ("len", 1, f"len={len(SYNTH_V1)}", "", 1, f"len={len(SYNTH_V1)}", "", False, False, frozenset({1}), False),
        ("rc_diverge", 1, "err", "", 2, "err", "", False, False, frozenset({1, 2}), False),
        ("signal_both_neg9", -9, "", "", -9, "", "", False, False, frozenset({1, 2}), True),
        ("signal_both_segv", -11, "", "", -11, "", "", False, False, frozenset({1, 2}), True),
        ("unsupported_rc_101", 101, "", "", 101, "", "", False, False, frozenset({1, 2}), True),
        ("unsupported_rc_127", 127, "", "", 127, "", "", False, False, frozenset({1, 2}), True),
        ("unexpected_timeout", None, "", "", 1, "", "", True, False, frozenset({1}), True),
    ):
        f_bad, e_bad = evaluate_equivalence_pair(label, rc1, o1, e1, rc2, o2, e2, t1=t1, t2=t2, allowed_rcs=allowed)
        require(bool(f_bad) and e_bad is exp_err, f"equivalence check mismatch for {label}: f={f_bad} e={e_bad}")

    # FIFO semantics: ONLY exact rc=2 + empty stdout + exact FIFO stderr passes (within 2.0s);
    # ONLY timeout is expected base fail; MISMATCH/MATCH/wrong rc/non-empty stdout/unrelated stderr -> error.
    for label, rc, out_s, err_s, to, dt_s, exp_fail, exp_err in (
        ("fifo_timeout_base_fail", None, "", "", True, 2.01, True, False),
        ("fifo_signal_error", -9, "", "", False, 0.1, True, True),
        ("fifo_panic_error", 101, "", "", False, 0.1, True, True),
        ("fifo_zero_match_error", 0, "MATCH\n", "", False, 0.1, True, True),
        ("fifo_rc1_mismatch_must_not_pass", 1, "MISMATCH\n", "", False, 0.1, True, True),
        ("fifo_rc1_empty_must_not_pass", 1, "", "", False, 0.1, True, True),
        ("fifo_rc2_unrelated_err_must_be_error", 2, "", "broxy: permission denied\n", False, 0.1, True, True),
        ("fifo_rc2_empty_stderr_must_be_error", 2, "", "", False, 0.1, True, True),
        ("fifo_rc2_nonempty_stdout_must_be_error", 2, "MISMATCH\n", FIFO_EXPECTED_ERR + "\n", False, 0.1, True, True),
        ("fifo_rc2_extra_space", 2, "", " " + FIFO_EXPECTED_ERR + "\n", False, 0.1, True, True),
        ("fifo_rc2_no_newline", 2, "", FIFO_EXPECTED_ERR, False, 0.1, True, True),
        ("fifo_rc2_extra_line", 2, "", FIFO_EXPECTED_ERR + "\n\n", False, 0.1, True, True),
        ("fifo_rc2_slow_error", 2, "", FIFO_EXPECTED_ERR + "\n", False, 2.5, True, True),
        ("fifo_rc2_at_bound", 2, "", FIFO_EXPECTED_ERR + "\n", False, 2.0, False, False),
        ("fifo_rc2_exact_ok", 2, "", FIFO_EXPECTED_ERR + "\n", False, 0.1, False, False),
    ):
        ff, fe = classify_fifo_outcome(label, rc, out_s, err_s, to, dt_s)
        require(bool(ff) is exp_fail and fe is exp_err, f"fifo classifier mismatch for {label}: f={ff} e={fe}")

    # Regular verify-file exact token check: "MATCH" MUST NOT accept "MISMATCH ..."
    for label, rc, out_s, err_s, to, exp_rc, exp_tok, exp_fail, exp_err in (
        ("reg_match_ok", 0, "MATCH\n", "", False, 0, "MATCH", False, False),
        ("reg_match_sha_ok", 0, "MATCH sha256=" + "0" * 64 + "\n", "", False, 0, "MATCH", False, False),
        ("reg_mismatch_ok", 1, "MISMATCH first_diff_hex_char=0\n", "", False, 1, "MISMATCH", False, False),
        ("reg_match_rejects_mismatch_substring", 0, "MISMATCH first_diff_hex_char=0\n", "", False, 0, "MATCH", True, False),
        ("reg_match_rejects_unmatched_substring", 0, "UNMATCHED\n", "", False, 0, "MATCH", True, False),
        ("reg_mismatch_rejects_match", 1, "MATCH\n", "", False, 1, "MISMATCH", True, False),
        ("reg_signal_error", -9, "", "", False, 0, "MATCH", True, True),
    ):
        rf, re_err = classify_regular_verify_outcome(label, rc, out_s, err_s, to, exp_rc, exp_tok)
        require(bool(rf) is exp_fail and re_err is exp_err, f"regular verify classifier mismatch for {label}: f={rf} e={re_err}")
    checked += 1

    # 5. Verify ptrace fsync/fdatasync rules (reg accepts fsync|fdatasync, dir requires fsync only) & fork tracing
    syn_tr = TraceResult(
        returncode=0,
        timed_out=False,
        stdout="",
        stderr="",
        events=(
            SyncEvent(pid=1, syscall="fdatasync", fd=3, kind="reg", dev_ino=(1, 10), path=None, ret=0),
            SyncEvent(pid=1, syscall="fdatasync", fd=4, kind="dir", dev_ino=(1, 20), path=None, ret=0),
            SyncEvent(pid=1, syscall="fsync", fd=5, kind="dir", dev_ino=(1, 30), path=None, ret=0),
            SyncEvent(pid=1, syscall="fsync", fd=6, kind="reg", dev_ino=(1, 40), path=None, ret=-5),
        ),
    )
    require((1, 10) in syn_tr.synced_reg_inodes(), "fdatasync must be accepted for regular files")
    require((1, 40) not in syn_tr.synced_reg_inodes(), "failed fsync (ret != 0) must be rejected")
    require((1, 20) not in syn_tr.synced_dir_inodes(), "fdatasync must NOT count for directories")
    require((1, 30) in syn_tr.synced_dir_inodes(), "fsync must be accepted for directories")

    with tempfile.TemporaryDirectory(dir=tmp_root, prefix="st-ptrace-") as td:
        d = Path(td)
        p_ok = d / "synced.txt"
        p_no = d / "unsynced.txt"
        p_sub = d / "sub_synced.txt"
        env = dict(os.environ, TMPDIR=str(d))

        tr_ok = trace_fsync_command(
            [
                sys.executable, "-OB", "-c",
                f"import os; fd=os.open({str(p_ok)!r}, os.O_CREAT|os.O_WRONLY, 0o600); "
                f"os.write(fd, b'ok'); os.fsync(fd); os.close(fd); "
                f"dfd=os.open({str(d)!r}, os.O_RDONLY|os.O_DIRECTORY); os.fsync(dfd); os.close(dfd)",
            ],
            cwd=d, env=env, tmp_dir=d, timeout_s=10.0,
        )
        require(tr_ok.tracer_error is None and tr_ok.returncode == 0, f"ptrace positive failed: {tr_ok}")
        require(inode_of(p_ok) in tr_ok.synced_reg_inodes(), "ptrace missed regular file fsync")
        require(inode_of(d) in tr_ok.synced_dir_inodes(), "ptrace missed directory fsync")

        tr_no = trace_fsync_command(
            [
                sys.executable, "-OB", "-c",
                f"import os; fd=os.open({str(p_no)!r}, os.O_CREAT|os.O_WRONLY, 0o600); "
                f"os.write(fd, b'no'); os.close(fd)",
            ],
            cwd=d, env=env, tmp_dir=d, timeout_s=10.0,
        )
        require(tr_no.tracer_error is None and tr_no.returncode == 0, f"ptrace negative failed: {tr_no}")
        require(inode_of(p_no) not in tr_no.synced_reg_inodes(), "ptrace false positive on unsynced file")
        require(inode_of(d) not in tr_no.synced_dir_inodes(), "ptrace false positive on unsynced dir")

        tr_fork = trace_fsync_command(
            [
                sys.executable, "-OB", "-c",
                f"import subprocess, sys; subprocess.run([sys.executable, '-OB', '-c', "
                f"\"import os; fd=os.open({str(p_sub)!r}, os.O_CREAT|os.O_WRONLY, 0o600); "
                f"os.write(fd, b'sub'); os.fsync(fd); os.close(fd)\"], check=True)",
            ],
            cwd=d, env=env, tmp_dir=d, timeout_s=10.0,
        )
        require(tr_fork.tracer_error is None and tr_fork.returncode == 0, f"ptrace fork failed: {tr_fork}")
        require(inode_of(p_sub) in tr_fork.synced_reg_inodes(), "ptrace missed child subprocess fsync")
    checked += 1

    # 6. Verify bounded process timeout reaps hanging process cleanly
    with tempfile.TemporaryDirectory(dir=tmp_root, prefix="st-hang-") as td:
        d = Path(td)
        fifo = d / "hang.fifo"
        os.mkfifo(fifo, 0o600)
        rc_h, _, _, to_h = run_bounded_process(
            [sys.executable, "-OB", "-c", f"open({str(fifo)!r}, 'rb').read()"],
            cwd=d, env=dict(os.environ), timeout_s=0.4,
        )
        require(to_h is True and rc_h is None, "bounded runner failed to catch FIFO hang")
    checked += 1

    return {
        "schema": "broxy.invariants_6d.self_test.v1",
        "self_test_passed": True,
        "python_optimize_flag": not __debug__,
        "ast_zero_assert_files": ast_checked,
        "self_test_groups_passed": checked,
    }


def execute_suite(args: argparse.Namespace, *, mode: str) -> dict[str, Any]:
    tmp_root = validated_tmpdir()
    if args.no_build:
        require(bool(args.broxy_bin) and bool(args.engine_bin), "--no-build requires both --broxy-bin and --engine-bin")
        broxy_bin = Path(args.broxy_bin)
        engine_bin = Path(args.engine_bin)
        require(broxy_bin.is_file() and os.access(broxy_bin, os.X_OK), f"invalid --broxy-bin: {broxy_bin}")
        require(engine_bin.is_file() and os.access(engine_bin, os.X_OK), f"invalid --engine-bin: {engine_bin}")
    else:
        broxy_bin = build_cargo_binary(["-p", "broxy-cli", "--bin", "broxy"], cwd=REPO)
        engine_bin = build_cargo_binary(["--manifest-path", str(ENGINE_MANIFEST)], cwd=REPO)

    with tempfile.TemporaryDirectory(dir=tmp_root, prefix="inv6d-run-") as td:
        run_tmp = Path(td)
        rust_checks, engine_vm_hwm_kib = run_rust_engine_checks(engine_bin, run_tmp)
        checks: list[dict[str, Any]] = list(rust_checks)
        checks.append(check_cli_validate_invalid_equivalence(broxy_bin, run_tmp))
        checks.append(check_cli_validate_valid_controls(broxy_bin, run_tmp))
        checks.append(check_cli_scan_run_invalid_utf8(broxy_bin, run_tmp))
        checks.append(check_cli_equivalence_controls(broxy_bin, run_tmp))
        checks.append(check_verify_file_fifo_bounded(broxy_bin, run_tmp))
        checks.append(check_verify_file_regular_controls(broxy_bin, run_tmp))
        checks.append(check_snapshot_rollback_actual_fsync(broxy_bin, run_tmp))
        checks.extend(check_isolated_rollout_stage_and_atomic_fsync(tmp_root))

    report = aggregate_report(
        checks,
        vm_hwm_kib=engine_vm_hwm_kib,
        head_sha=git_head_sha(),
        broxy_bin=str(broxy_bin),
        engine_bin=str(engine_bin),
        expected_manifest=EXPECTED_MANIFEST,
        mode=mode,
    )
    if args.out:
        out_p = Path(args.out)
        out_p.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def format_summary_lines(report: dict[str, Any]) -> str:
    c = report["counts"]
    extra = ""
    if report.get("mode") == "baseline_audit":
        extra = f" baseline_matched={report.get('baseline_reproduction_matched')}"
    lines = [
        f"schema={report['schema']} mode={report['mode']} regression_passed={report['regression_passed']}{extra} manifest_ok={report['manifest_ok']} engine_vm_hwm_kib={report['engine_vm_hwm_kib']}/{report['engine_vm_hwm_limit_kib']} ({report['engine_vm_hwm_mib_display']} MiB, no-ONNX) ok={report['engine_vm_hwm_ok']}",
        f"counts: total={c['total']}/{c['expected_total']} passed={c['passed']} failed={c['failed']} errored={c['errored']} skipped={c['skipped']} controls={c['controls_passed']}/{c['controls_total']} invariants={c['invariants_passed']}/{c['invariants_total']}",
    ]
    for chk in report["checks"]:
        first = chk["details"][0] if chk["details"] else "-"
        lines.append(
            f"  [{chk['status'].upper():4s}] ({chk['track']}/{chk['kind']}/base={chk['expected_on_base']}) {chk['id']} :: {len(chk['details'])} findings | {first}"
        )
    return "\n".join(lines)


def _add_suite_args(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument("--no-build", action="store_true", help="Skip cargo build (requires --broxy-bin and --engine-bin)")
    subparser.add_argument("--broxy-bin", help="Prebuilt broxy CLI binary path")
    subparser.add_argument("--engine-bin", help="Prebuilt bench-v2-engine binary path")
    subparser.add_argument("--out", help="Optional JSON report output path")
    subparser.add_argument("--summary", action="store_true", help="Print compact text summary to stdout instead of JSON")


def main() -> int:
    parser = argparse.ArgumentParser(description="Track 6D Offline Invariant Suite for Broxy 6A/6B")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run", help="Strict regression run: exit 0 ONLY if 100% pass, 0 errors/skips, VmHWM <= 512 MiB")
    _add_suite_args(p_run)
    p_base = sub.add_parser(
        "baseline-audit",
        help="Unpatched base audit: verifies controls pass and base invariants reproduce failures (regression_passed stays false)",
    )
    _add_suite_args(p_base)
    sub.add_parser("self-test", help="Run fail-closed self-tests for Track 6D checker logic")

    args = parser.parse_args()
    if args.cmd == "self-test":
        res = run_self_tests()
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    mode = "regression" if args.cmd == "run" else "baseline_audit"
    report = execute_suite(args, mode=mode)
    if args.summary:
        print(format_summary_lines(report))
    else:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    if mode == "regression":
        return 0 if report["regression_passed"] else 1
    return 0 if report["baseline_reproduction_matched"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

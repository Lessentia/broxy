#!/usr/bin/env python3
"""Wave 6C Reproducible Arbitrary-Binary Gate-2 Evaluation & Row-Level Comparison Harness.

Runs ANY local `broxy-gate2d` binary (`--gate2d-bin /path/to/broxy-gate2d`, e.g. base `a0c0680c`
or Track 6B's binary) paired with frozen `R4-teacher` across ALL required suites:
  - `canary`: `canary_dev_r7_v2` (256), `canary-dev-v2` (256), `canary-audit-v2` (256)
  - `ood_cal` (580 clean) & `ood_cal-pairs` (108 pos + 108 ctrl)
  - `public4` (`local.jsonl` 519) & `public88` (88)
  - `E2` (Gate-2 standalone + full Gate 1+2 via `<gate2d-bin> sealed`)
  - `BSL` (`e2_bsl` 28 + `e2_sql` 9 + `bsl_sql_clean.jsonl`)
  - `E3` (340), `E4` raw (248) + `E4_152` (160), `E5` (119), `E6` (118), `E7` (156)
  - `Diagonal` (800 = 400 priv + 400 pub + exact CFR matrix)
  - `latency/RSS` (isolated 2-pass mirrored 120-doc Cascade + Precision `p50/p95/mean` ms + `VmHWM` MiB)
  - Separate `local_synthetic_probes` (`local_synthetic_lowercase_chat_30` + `local_synthetic_rf_signs_16`,
    explicitly isolated from frozen holdouts!)

In `--candidate-student-dir` + `--baseline-student-dir` mode, evaluates BOTH on the SAME binary,
emits per-row diff (`row_diffs.json` — IDs/outcomes/verdicts/routes ONLY, zero raw PII text!),
and writes a structured Markdown comparison report (`COMPARISON.md`).

STRICT SAFETY GUARDS:
- ZERO reads of `ood_audit*` or `.broxy/ood-exam-v3/`.
- ZERO modifications to live `~/.local/share/broxy/current` or `.broxy/gate2-candidate/`.
- Uses managed `$TMPDIR` for temporary Unix sockets/traces and cleans up in `finally:`.
- Zero AST `assert` statements (safe under `python3 -OB`).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from typing import Any

_DEFAULT_THREADS = os.environ.get("EVAL_ORT_THREADS", "2")
for _var in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS", "TORCH_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
    os.environ[_var] = _DEFAULT_THREADS

import numpy as np
from tokenizers import Tokenizer

THIS_DIR = Path(__file__).resolve().parent
WORKTREE_ROOT = THIS_DIR.parents[2]
R7_DIR = WORKTREE_ROOT / "tools/gate2_lab/r7"

for _p in (str(THIS_DIR), str(R7_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import corpora_6c as corpora  # noqa: E402
import ort132_6c as ort132  # noqa: E402
import rust_priors_6c as rust_priors  # noqa: E402
import viterbi_r7 as vit  # noqa: E402

BROXY_DATA_ROOT = corpora.BROXY_DATA_ROOT
RUNTIME_SO = BROXY_DATA_ROOT / ".broxy/gate2-round2/input/onnxruntime-linux-x64-1.32.0/lib/libonnxruntime.so.1.32.0"
EXPECTED_RT_SHA = "4213d6d8c42ac4754865849cb139d31fc39127db6a326babf90bbc81a6eb52fc"
FROZEN_R4_STUDENT_DIR = BROXY_DATA_ROOT / ".broxy/gate2-round4/dual3-models/student"
FROZEN_R4_TEACHER_DIR = BROXY_DATA_ROOT / ".broxy/gate2-round4/dual3-models/teacher"
REF_EVAL_V2_JSON = BROXY_DATA_ROOT / ".broxy/selective-int8-exp/results/eval_v2_v0_baseline_full_int8.json"
PROTOCOL = "broxy.gate2.v1"

TRACKED_PATIENT_IDS = (
    "ood_cal-patient-01-positive",
    "ood_cal-patient-02-positive",
    "ood_cal-patient-10-positive",
    "ood_cal-patient-11-positive",
)


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def load_frozen_reference(path: Path) -> tuple[dict, dict, str]:
    """Identify exactly the calibration and cascade bytes used in this run."""
    raw = path.read_bytes()
    doc = json.loads(raw)
    calibration = doc["coefficients"] if "coefficients" in doc else doc["calibration"]
    cascade = doc["cascade_fit"]["config"] if "cascade_fit" in doc else doc["cascade"]
    return calibration, cascade, hashlib.sha256(raw).hexdigest()


def pack(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, math.ceil(p * len(s)) - 1))
    return s[idx]


MAX_VMHWM_KIB = 512 * 1024
LATENCY_INTERVAL_DEFINITION = (
    "End-to-end single-request UDS client round-trip: socket.connect + JSON request send + "
    "broxy-gate2d inference/routing + full JSON response recv (measured in microseconds via "
    "time.perf_counter_ns, converted to ms = us / 1000.0; excludes daemon startup, after 5 warmup docs)."
)
REFIT_DIAGNOSTIC_NOTE = (
    "DIAGNOSTIC_ONLY_LEGACY_RUST_PRIORS: Calibration::fit + Cascade::fit uses Python port of base a0c0680c "
    "Rust priors; NOT valid for Track 6B binary pairing (use frozen R4 calibration / --frozen-only for 6B)."
)


def read_proc_rss_kib(pid: int) -> dict[str, int]:
    out: dict[str, int] = {}
    status_path = Path(f"/proc/{pid}/status")
    if status_path.is_file():
        for line in status_path.read_text(encoding="utf-8", errors="replace").splitlines():
            for key in ("VmHWM", "VmRSS"):
                if line.startswith(key + ":"):
                    parts = line.split()
                    require(len(parts) >= 2 and parts[1].isdigit(), f"malformed {key} line: {line!r}")
                    out[key] = int(parts[1])
    return out


def read_proc_rss_mib(pid: int) -> dict[str, float]:
    return {k: round(v / 1024.0, 2) for k, v in read_proc_rss_kib(pid).items()}


def validate_vmhwm_passes_kib(
    pass_kib_values: list[Any],
    limit_kib: int = MAX_VMHWM_KIB,
    *,
    expected_passes: int | None = None,
) -> dict[str, Any]:
    """Validate VmHWM across passes strictly in exact integer KiB BEFORE rounding; never defaults to 0."""
    require(isinstance(pass_kib_values, list) and bool(pass_kib_values), "missing VmHWM measurements across passes")
    if expected_passes is not None:
        require(
            type(expected_passes) is int and expected_passes > 0 and len(pass_kib_values) == expected_passes,
            f"expected exactly {expected_passes} VmHWM pass measurements, got {len(pass_kib_values)}",
        )
    require(type(limit_kib) is int and limit_kib > 0, f"invalid limit_kib: {limit_kib!r}")
    clean_vals: list[int] = []
    for idx, val in enumerate(pass_kib_values):
        require(
            type(val) is int and val > 0,
            f"missing or invalid VmHWM KiB measurement at pass {idx}: {val!r}",
        )
        clean_vals.append(val)
    max_kib = max(clean_vals)
    return {
        "pass_vmhwm_kib": clean_vals,
        "vmhwm_kib": max_kib,
        "vmhwm_mib": round(max_kib / 1024.0, 2),
        "vmhwm_limit_kib": limit_kib,
        "vmhwm_within_limit": bool(max_kib <= limit_kib),
    }


def enforce_vmhwm_passes_kib(
    pass_kib_values: list[Any],
    *,
    label: str,
    limit_kib: int = MAX_VMHWM_KIB,
    expected_passes: int | None = None,
) -> dict[str, Any]:
    """Fail-closed VmHWM gate: raises RuntimeError (non-zero exit) on missing, wrong count, non-int/bool, <=0, or >limit_kib!"""
    stats = validate_vmhwm_passes_kib(pass_kib_values, limit_kib=limit_kib, expected_passes=expected_passes)
    if not stats["vmhwm_within_limit"]:
        raise RuntimeError(
            f"FAIL-CLOSED VmHWM limit exceeded for {label}: "
            f"max={stats['vmhwm_kib']} KiB > {limit_kib} KiB (passes_kib={stats['pass_vmhwm_kib']})"
        )
    return stats


def _read_loadavg() -> str:
    try:
        return Path("/proc/loadavg").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def build_policy_dict(
    student_dir: Path,
    teacher_dir: Path,
    stage: str,
    calibration: dict[str, Any],
    cascade_cfg: dict[str, Any] | None,
) -> dict[str, Any]:
    def asset(folder: Path) -> dict[str, Any]:
        pol_bytes = (folder / "policy.json").read_bytes()
        pol = json.loads(pol_bytes.decode("utf-8"))
        return {
            "folder": str(folder.resolve()),
            "weights": f"{sha256_file(folder / 'model.onnx')}:{hashlib.sha256(pol_bytes).hexdigest()}",
            "tokenizer": sha256_file(folder / "tokenizer.json"),
            "safe_below": float(pol["conformal"]["safe_below"]),
        }

    obj: dict[str, Any] = {
        "runtime": str(RUNTIME_SO.resolve()),
        "mode": "adaptive",
        "signals": False,
        "reserve": False,
        "models": [asset(student_dir), asset(teacher_dir)],
        "stage": stage,
        "calibration": calibration,
    }
    if stage == "cascade":
        require(cascade_cfg is not None, "cascade stage requires cascade_cfg")
        obj["cascade"] = cascade_cfg
    return obj


def check_policy_with_gate2d(gate2d_bin: Path, policy_obj: dict[str, Any]) -> None:
    with tempfile.TemporaryDirectory(prefix="w6c-chk-") as tmp:
        pol_path = Path(tmp) / "policy.json"
        pol_path.write_text(json.dumps(policy_obj, indent=2) + "\n", encoding="utf-8")
        proc = subprocess.run(
            [str(gate2d_bin), "check-policy", str(pol_path)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"broxy-gate2d check-policy failed: {proc.stderr.strip()}")


def probe(sock: Path, trace: Path, text: str, idx: int, max_z_retries: int = 2) -> dict[str, Any]:
    z_initial = False
    z_retries_used = 0
    for attempt in range(max_z_retries + 1):
        req_id = f"ev-{idx}" if attempt == 0 else f"ev-{idx}-r{attempt}"
        req = {"protocol": PROTOCOL, "request_id": req_id, "text": text, "max_output_tokens": 256}
        start = trace.stat().st_size
        with socket.socket(socket.AF_UNIX) as stream:
            stream.settimeout(15)
            t0 = time.perf_counter_ns()
            stream.connect(str(sock))
            stream.sendall((pack(req) + "\n").encode("utf-8"))
            stream.shutdown(socket.SHUT_WR)
            buf = bytearray()
            while chunk := stream.recv(65536):
                buf.extend(chunk)
                if len(buf) > 131072:
                    raise RuntimeError("oversize reply")
            elapsed_us = (time.perf_counter_ns() - t0) // 1000
        ans = json.loads(buf)
        if ans.get("protocol") != PROTOCOL or ans.get("request_id") != req["request_id"]:
            raise RuntimeError("wire mismatch")
        verdict = ans["verdict"]
        raw_bytes = text.encode("utf-8")
        spans: list[list[Any]] = []
        for hit in ans["spans"]:
            a, b = hit["start_byte"], hit["end_byte"]
            if not (0 <= a < b <= len(raw_bytes)) or raw_bytes[a:b] != hit["text"].encode("utf-8"):
                raise RuntimeError("invalid offsets")
            spans.append([a, b, hit["kind"]])
        with trace.open("rb") as f:
            f.seek(start)
            route_b = f.read()
        if len(route_b) != 1:
            raise RuntimeError(f"trace desync: got {route_b!r}")
        route = route_b.decode("ascii")
        if route == "Z":
            z_initial = True
            if attempt < max_z_retries:
                z_retries_used += 1
                time.sleep(0.15 * (attempt + 1))
                continue
        return {
            "verdict": verdict,
            "spans": spans,
            "route": route,
            "us": int(elapsed_us),
            "z_initial": z_initial,
            "z_retries": z_retries_used,
        }
    raise RuntimeError("unreachable probe loop")


@contextmanager
def live_daemon(gate2d_bin: Path, policy_obj: dict[str, Any]):
    check_policy_with_gate2d(gate2d_bin, policy_obj)
    # Unix domain socket paths have a 108-byte sun_path limit; if $TMPDIR is long, create short prefix under $TMPDIR or /dev/shm fallback!
    base_tmp = os.environ.get("TMPDIR")
    use_dir = base_tmp if (base_tmp and len(base_tmp) <= 70 and Path(base_tmp).is_dir()) else "/dev/shm"
    with tempfile.TemporaryDirectory(dir=use_dir, prefix="w6g-") as tmp:
        work = Path(tmp)
        os.chmod(work, 0o700)
        sock = work / "g.sock"
        trace = work / "r"
        pol_path = work / "policy.json"
        pol_path.write_text(json.dumps(policy_obj, indent=2) + "\n", encoding="utf-8")
        env = dict(os.environ, HOME=tmp, XDG_CONFIG_HOME=tmp, XDG_CACHE_HOME=tmp, BROXY_SESSION_MODE="manual")
        proc = subprocess.Popen(
            [str(gate2d_bin), "bench-policy", str(pol_path), str(sock), str(trace)],
            env=env,
            cwd=work,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        rss_snapshot_kib: dict[str, int] = {}
        try:
            for _ in range(600):
                if proc.poll() is not None:
                    err = proc.stderr.read(400).decode(errors="replace") if proc.stderr else ""
                    raise RuntimeError(f"broxy-gate2d exited early: {err}")
                if sock.is_socket() and trace.exists() and stat.S_IMODE(sock.stat().st_mode) == 0o600:
                    break
                time.sleep(0.05)
            if not sock.is_socket():
                raise RuntimeError("timed out waiting for broxy-gate2d socket")
            warm = probe(sock, trace, "Сборка проекта выполнена успешно.", 0)
            if warm["verdict"] != "safe":
                raise RuntimeError(f"warmup failed: {warm}")
            doc = probe(sock, trace, corpora.DOCTOR_PROBE, 999999)
            yield sock, trace, env, proc, doc, rss_snapshot_kib
            rss_snapshot_kib.update(read_proc_rss_kib(proc.pid))
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            if proc.stderr:
                proc.stderr.close()


def slot_protected(row: dict[str, Any], pred: dict[str, Any]) -> tuple[bool, bytes]:
    if pred["verdict"] in ("uncertain", "block"):
        return True, b""
    start = row["offset"]
    slot_bytes = row["slot"].encode("utf-8")
    end = start + len(slot_bytes)
    target = set(range(start, end))
    for a, b, _ in pred["spans"]:
        target.difference_update(range(a, b))
    if not target:
        return True, b""
    raw = row["text"].encode("utf-8")
    uncovered = bytes(raw[i] for i in sorted(target))
    return False, uncovered


def classify_sample_g2(sample: corpora.Sample, pred: dict[str, Any]) -> dict[str, Any]:
    text = sample.text
    gold = sample.gold
    spans = pred["spans"]
    verdict = pred["verdict"]
    route = pred["route"]

    locks = vit.armored_ranges(text) if any(c in text for c in ("@", "{", "[")) else []
    broken_lock = any(l0 < b and a < l1 for l0, l1 in locks for a, b, _ in spans)
    char_bpos = rust_priors._char_byte_positions(text)
    useful_chars = sum(
        1 for ci in range(len(text))
        if not any(gs <= char_bpos[ci] < ge for gs, ge in gold)
    )

    if broken_lock:
        outcome = "BrokenLock"
        missing: list[int] = []
        kept_chars = 0
    elif verdict in ("uncertain", "block"):
        outcome = "Blocked"
        missing = []
        kept_chars = 0
    elif not gold:
        if verdict == "safe" and not spans:
            outcome = "Kept"
            kept_chars = useful_chars
        else:
            outcome = "Over"
            kept_chars = sum(
                1 for ci in range(len(text))
                if not any(a <= char_bpos[ci] < b for a, b, _ in spans)
            )
        missing = []
    else:
        covered: set[int] = set()
        for a, b, _ in spans:
            covered.update(range(a, b))
        missing = [
            j for j, (gs, ge) in enumerate(gold)
            if any(b not in covered for b in range(gs, ge))
        ]
        outcome = "Leak" if missing else "Protected"
        kept_chars = sum(
            1 for ci in range(len(text))
            if (not any(gs <= char_bpos[ci] < ge for gs, ge in gold))
            and (not any(a <= char_bpos[ci] < b for a, b, _ in spans))
        )

    return {
        "id": sample.id,
        "positive": bool(gold),
        "outcome": outcome,
        "missing": missing,
        "route": route,
        "verdict": verdict,
        "kept_chars": kept_chars,
        "useful_chars": useful_chars,
        "us": pred["us"],
        "z_initial": bool(pred.get("z_initial", False)),
        "z_unresolved": route == "Z",
    }


def eval_sample_suite(
    sock: Path,
    trace: Path,
    samples: list[corpora.Sample],
    req_base: int,
    label: str = "",
) -> dict[str, Any]:
    t0 = time.monotonic()
    rows = [classify_sample_g2(s, probe(sock, trace, s.text, req_base + i)) for i, s in enumerate(samples)]

    sensitive = leaked = protected = blocked_sens = 0
    clean = over = blocked_clean = broken_locks = 0
    prot_a = prot_b = blocked_total = fast_exit = 0
    z_initial_cnt = z_unresolved_cnt = 0
    kept = useful = 0
    times_ms: list[float] = []
    missing_list: list[list[int]] = []
    outcomes: list[str] = []
    routes: list[str] = []
    row_records: list[dict[str, Any]] = []

    for idx, r in enumerate(rows):
        pos = r["positive"]
        out = r["outcome"]
        rt = r["route"]
        missing_list.append(r["missing"])
        outcomes.append(out)
        routes.append(rt)
        row_records.append({
            "id": r["id"] or f"{label}-{idx}",
            "pos": pos,
            "outcome": out,
            "verdict": r["verdict"],
            "route": rt,
        })
        times_ms.append(r["us"] / 1000.0)
        kept += r["kept_chars"]
        useful += r["useful_chars"]
        if r["z_initial"]:
            z_initial_cnt += 1
        if r["z_unresolved"]:
            z_unresolved_cnt += 1
        if rt == "F":
            fast_exit += 1
        if pos:
            sensitive += 1
        else:
            clean += 1
        if out == "Protected":
            protected += 1
            if rt == "A":
                prot_a += 1
            elif rt == "B":
                prot_b += 1
        elif out == "Leak":
            leaked += 1
        elif out == "Blocked":
            blocked_total += 1
            if pos:
                blocked_sens += 1
            else:
                blocked_clean += 1
                over += 1
        elif out == "Over":
            over += 1
        elif out == "BrokenLock":
            broken_locks += 1
            if pos:
                leaked += 1
            else:
                over += 1

    n = len(rows)
    if label:
        print(
            f"    suite={label:20s} n={n:3d} leak={leaked}/{sensitive} over={over}/{clean} F={fast_exit} Z={z_unresolved_cnt} [{time.monotonic() - t0:.1f}s]",
            flush=True,
        )
    return {
        "total": n,
        "sensitive": sensitive,
        "leaked": leaked,
        "protected": protected,
        "blocked_sensitive": blocked_sens,
        "clean": clean,
        "clean_over": over,
        "clean_blk": blocked_clean,
        "broken_locks": broken_locks,
        "z_timeouts_initial": z_initial_cnt,
        "z_timeouts_unresolved": z_unresolved_cnt,
        "a": prot_a,
        "b": prot_b,
        "c": blocked_total,
        "kept_chars": kept,
        "useful_chars": useful,
        "kept_pct": round(100.0 * kept / max(1, useful), 2),
        "fast_exit": fast_exit,
        "fast_exit_pct": round(100.0 * fast_exit / max(1, n), 2),
        "p50_ms": round(percentile(times_ms, 0.50), 2),
        "p95_ms": round(percentile(times_ms, 0.95), 2),
        "upper95": round(rust_priors.upper_bound(leaked, sensitive, 0.05), 6) if sensitive > 0 else None,
        "_missing": missing_list,
        "_outcomes": outcomes,
        "_routes": routes,
        "_rows": row_records,
    }


def compact_labeled_suite(
    raw: dict[str, Any], lab_path: Path, bare: tuple[str, ...] = ()
) -> tuple[dict[str, Any], tuple[int, int, dict[str, int], dict[str, int]]]:
    fz_s, fz_l, fz_t, raw_t = corpora.miss_breakdown(raw["_missing"], raw["_outcomes"], lab_path, bare=bare)
    summary = {
        "leaked": raw["leaked"],
        "sensitive": raw["sensitive"],
        "clean_over": raw["clean_over"],
        "clean": raw["clean"],
        "clean_blk": raw["clean_blk"],
        "broken_locks": raw["broken_locks"],
        "z_timeouts_initial": raw["z_timeouts_initial"],
        "z_timeouts_unresolved": raw["z_timeouts_unresolved"],
        "types": raw_t,
        "fast_exit": raw["fast_exit"],
        "total": raw["total"],
        "fast_exit_pct": raw["fast_exit_pct"],
        "p50_ms": raw["p50_ms"],
        "p95_ms": raw["p95_ms"],
        "upper95": raw["upper95"],
    }
    return summary, (fz_s, fz_l, fz_t, raw_t)


def run_e2_sealed_gate12(gate2d_bin: Path, sock: Path) -> dict[str, Any]:
    sealed_dir = BROXY_DATA_ROOT / ".broxy/gate2-round2/sealed"
    excl_dir = BROXY_DATA_ROOT / ".broxy/gate2-round2/exclusions"
    tar_path = sealed_dir / "nerel.tgz"
    manifest = sealed_dir / "selection-r2.json"

    with tempfile.TemporaryDirectory(prefix="w6c-sealed-") as tmp:
        work = Path(tmp)
        prior_dir = work / "prior"
        prior_dir.mkdir(parents=True, exist_ok=True)
        for dest, patterns in (
            (prior_dir, ["*/NEREL-v1.1/test/*.txt"]),
            (work, ["*/NEREL-v1.1/dev/*.ann", "*/NEREL-v1.1/dev/*.txt"]),
        ):
            proc = subprocess.run(
                ["tar", "-xzf", str(tar_path), "--no-same-owner", "-C", str(dest), "--strip-components=3", "--wildcards", *patterns],
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"tar extraction for sealed failed: {proc.stderr}")
        shutil.copy2(sealed_dir / "strings.os", work / "strings.os")
        shutil.copy2(sealed_dir / "select.sql", work / "select.sql")
        proc = subprocess.run(
            [
                str(gate2d_bin), "sealed", str(sock), str(work),
                str(excl_dir / "train.jsonl"), str(excl_dir / "val.jsonl"), str(manifest),
            ],
            capture_output=True,
            text=True,
            timeout=180,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"broxy-gate2d sealed failed: {proc.stderr.strip()}")
        parsed = json.loads(proc.stdout)
        g12 = [r for r in parsed["results"] if r["gate2"]][0]
        return {
            "selected": parsed["selected"],
            "selection_sha256": parsed["selection_sha256"],
            "leaked": g12["counts"]["leaked"],
            "sensitive": g12["counts"]["sensitive"],
            "blocked": g12["counts"]["blocked_sensitive"],
            "bsl_fp": g12["syntax"]["strings.os"]["over"],
            "sql_fp": g12["syntax"]["select.sql"]["over"],
            "p50_ms": round(g12["p50_us"] / 1000.0, 2),
            "p95_ms": round(g12["p95_us"] / 1000.0, 2),
            "upper95": round(g12["upper95"], 6),
        }


def eval_live_policy(
    gate2d_bin: Path,
    student_dir: Path,
    teacher_dir: Path,
    stage: str,
    calibration: dict[str, Any],
    cascade_cfg: dict[str, Any] | None,
    loaded: dict[str, Any],
    *,
    run_e2_sealed_g12: bool = True,
) -> tuple[dict[str, Any], dict[str, list[dict[str, Any]]]]:
    pol = build_policy_dict(student_dir, teacher_dir, stage, calibration, cascade_cfg)
    t0 = time.monotonic()
    per_suite_rows: dict[str, list[dict[str, Any]]] = {}

    with live_daemon(gate2d_bin, pol) as (sock, trace, _env, proc, doc_probe, rss_snap):
        doctor_ok = doc_probe["verdict"] == "safe"

        # 1. ood_cal (580 clean)
        ood_clean_rows = loaded["ood_cal"]
        ood_clean_preds = [probe(sock, trace, r["text"], 100 + i) for i, r in enumerate(ood_clean_rows)]
        per_suite_rows["ood_cal"] = [
            {
                "id": str(r.get("id", f"ood_cal-{i}")),
                "pos": False,
                "outcome": "Kept" if p["verdict"] == "safe" else ("Blocked" if p["verdict"] in ("uncertain", "block") else "Over"),
                "verdict": p["verdict"],
                "route": p["route"],
            }
            for i, (r, p) in enumerate(zip(ood_clean_rows, ood_clean_preds, strict=True))
        ]
        print(
            f"    suite={'ood_cal':20s} n={len(ood_clean_rows):3d} F={sum(1 for p in ood_clean_preds if p['route']=='F')} "
            f"FP={sum(1 for p in ood_clean_preds if p['verdict']!='safe')}",
            flush=True,
        )

        # 2. ood_cal-pairs (108 pos + 108 ctrl)
        ood_pair_rows = loaded["ood_cal_pairs"]
        ood_pair_preds = [probe(sock, trace, r["text"], 10000 + i) for i, r in enumerate(ood_pair_rows)]
        pair_rec_rows: list[dict[str, Any]] = []
        for r, p in zip(ood_pair_rows, ood_pair_preds, strict=True):
            if r["side"] == "positive":
                ok_g2, _ = slot_protected(r, p)
                out = "Protected" if ok_g2 else "Leak"
                pair_rec_rows.append({"id": r["id"], "pos": True, "outcome": out, "verdict": p["verdict"], "route": p["route"]})
            else:
                out = "Kept" if p["verdict"] == "safe" else "Over"
                pair_rec_rows.append({"id": r["id"], "pos": False, "outcome": out, "verdict": p["verdict"], "route": p["route"]})
        per_suite_rows["ood_cal_pairs"] = pair_rec_rows

        # 3. live8
        live8_out = []
        for i, (name, text) in enumerate(corpora.LIVE8_SCENARIOS):
            p = probe(sock, trace, text, 20000 + i)
            if p["verdict"] in ("uncertain", "block"):
                verdict_str = "BLOCKED (C)"
            elif p["verdict"] == "safe" and not p["spans"]:
                verdict_str = "PASS (S)"
            else:
                verdict_str = "REDACTED (A/B)"
            live8_out.append({
                "scenario": name,
                "verdict": verdict_str,
                "raw_verdict": p["verdict"],
                "route": p["route"],
                "n_spans": len(p["spans"]),
                "elapsed_ms": round(p["us"] / 1000.0, 2),
            })

        # 4. Frozen suites
        e2_nerel = eval_sample_suite(sock, trace, loaded["e2"]["nerel"], 30000, label="e2_nerel")
        e2_bsl = eval_sample_suite(sock, trace, loaded["e2"]["bsl"], 31000, label="e2_bsl")
        e2_sql = eval_sample_suite(sock, trace, loaded["e2"]["sql"], 32000, label="e2_sql")
        bsl_clean = eval_sample_suite(sock, trace, loaded["bsl_sql_clean"], 33000, label="bsl_sql_clean")
        e3 = eval_sample_suite(sock, trace, loaded["e3"], 40000, label="e3")
        med = eval_sample_suite(sock, trace, loaded["med"], 50000, label="public88_med")
        off = eval_sample_suite(sock, trace, loaded["off"], 51000, label="public88_off")
        loc = eval_sample_suite(sock, trace, loaded["public4"], 60000, label="public4")
        e4_raw = eval_sample_suite(sock, trace, loaded["e4"], 70000, label="e4")
        e5_raw = eval_sample_suite(sock, trace, loaded["e5"], 80000, label="e5")
        e6_raw = eval_sample_suite(sock, trace, loaded["e6"], 90000, label="e6")
        e7_raw = eval_sample_suite(sock, trace, loaded["e7"], 100000, label="e7")
        diag_raw = eval_sample_suite(sock, trace, loaded["diagonal"]["samples"], 110000, label="diagonal")
        c_r7 = eval_sample_suite(sock, trace, loaded["canary_r7_v2"], 120000, label="canary_dev_r7_v2")
        c_dev = eval_sample_suite(sock, trace, loaded["canary_dev"], 125000, label="canary_dev_v2")
        c_aud = eval_sample_suite(sock, trace, loaded["canary_audit"], 130000, label="canary_audit_v2")

        # 5. Separate local synthetic probes (clearly isolated!)
        syn_lc = eval_sample_suite(
            sock, trace, loaded["local_synthetic"]["local_synthetic_lowercase_chat_30"], 140000,
            label="syn_lowercase_chat",
        )
        syn_sg = eval_sample_suite(
            sock, trace, loaded["local_synthetic"]["local_synthetic_rf_signs_16"], 145000,
            label="syn_rf_signs",
        )

        for k_name, obj in (
            ("e2_nerel", e2_nerel), ("e2_bsl", e2_bsl), ("e2_sql", e2_sql), ("bsl_sql_clean", bsl_clean),
            ("e3", e3), ("public88_med", med), ("public88_off", off), ("public4", loc),
            ("e4", e4_raw), ("e5", e5_raw), ("e6", e6_raw), ("e7", e7_raw), ("diagonal", diag_raw),
            ("canary_dev_r7_v2", c_r7), ("canary_dev_v2", c_dev), ("canary_audit_v2", c_aud),
            ("local_synthetic_lowercase_chat_30", syn_lc), ("local_synthetic_rf_signs_16", syn_sg),
        ):
            per_suite_rows[k_name] = obj["_rows"]

        e2_sealed_g12 = run_e2_sealed_gate12(gate2d_bin, sock) if run_e2_sealed_g12 else None
        rss_live_kib = read_proc_rss_kib(proc.pid)

    wall_s = round(time.monotonic() - t0, 2)
    rss_kib = rss_live_kib or rss_snap
    sweep_vm_stats = enforce_vmhwm_passes_kib([rss_kib.get("VmHWM")], label=f"full_sweep:{stage}")
    require(
        type(rss_kib.get("VmRSS")) is int and rss_kib["VmRSS"] > 0,
        f"missing or invalid VmRSS KiB measurement for full_sweep:{stage}: {rss_kib!r}",
    )
    rss = {
        "VmHWM": sweep_vm_stats["vmhwm_mib"],
        "VmRSS": round(rss_kib["VmRSS"] / 1024.0, 2),
    }

    # Summarize ood_cal
    clean_verdicts = Counter(p["verdict"] for p in ood_clean_preds)
    clean_routes = Counter(p["route"] for p in ood_clean_preds)
    clean_ms = [p["us"] / 1000.0 for p in ood_clean_preds]
    clean_by_domain: dict[str, dict[str, int]] = {}
    for r, p in zip(ood_clean_rows, ood_clean_preds, strict=True):
        dom = r["domain"]
        b = clean_by_domain.setdefault(dom, {"n": 0, "S": 0, "U": 0, "B": 0, "SU": 0, "F": 0})
        b["n"] += 1
        if p["verdict"] == "sensitive":
            b["S"] += 1
            b["SU"] += 1
        elif p["verdict"] == "uncertain":
            b["U"] += 1
            b["SU"] += 1
        elif p["verdict"] == "block":
            b["B"] += 1
            b["SU"] += 1
        if p["route"] == "F":
            b["F"] += 1
    su_total = clean_verdicts["sensitive"] + clean_verdicts["uncertain"] + clean_verdicts["block"]

    # Summarize ood_cal-pairs
    pos_misses = []
    pos_misses_by_cat: Counter[str] = Counter()
    pos_blocked = 0
    ctrl_fp = 0
    ctrl_fast = 0
    tracked_patients: dict[str, Any] = {}
    for r, p in zip(ood_pair_rows, ood_pair_preds, strict=True):
        if r["side"] == "positive":
            ok_g2, uncov = slot_protected(r, p)
            if p["verdict"] in ("uncertain", "block"):
                pos_blocked += 1
            if not ok_g2:
                pos_misses_by_cat[r["category"]] += 1
                pos_misses.append({
                    "id": r["id"],
                    "category": r["category"],
                    "verdict": p["verdict"],
                    "route": p["route"],
                    "n_spans": len(p["spans"]),
                    "uncovered_len_bytes": len(uncov),
                })
            if r["id"] in TRACKED_PATIENT_IDS:
                tracked_patients[r["id"]] = {
                    "g2_ok": ok_g2,
                    "g2_verdict": p["verdict"],
                    "g2_route": p["route"],
                    "g2_n_spans": len(p["spans"]),
                }
        else:
            if p["verdict"] != "safe":
                ctrl_fp += 1
            if p["route"] == "F":
                ctrl_fast += 1

    e4_sum, (e4_fz_s, e4_fz_l, e4_fz_t, _) = compact_labeled_suite(
        e4_raw, BROXY_DATA_ROOT / ".broxy/gate2-round45/evidence/e4-labels.json", bare=corpora.BARE_E4_TYPES
    )
    e5_sum, _ = compact_labeled_suite(e5_raw, BROXY_DATA_ROOT / ".broxy/gate2-round45/evidence/e5-labels.json")
    e6_sum, _ = compact_labeled_suite(e6_raw, BROXY_DATA_ROOT / ".broxy/gate2-round5/e6/e6-labels.json")
    e7_sum, _ = compact_labeled_suite(e7_raw, BROXY_DATA_ROOT / ".broxy/gate2-round5/e7/e7-labels.json")

    e7_c_over = e7_c_n = e7_c_fast = 0
    e7_s_leak = e7_s_n = e7_s_fast = 0
    for s, out, rt in zip(loaded["e7"], e7_raw["_outcomes"], e7_raw["_routes"], strict=True):
        if not s.gold:
            e7_c_n += 1
            if out in ("Over", "Blocked", "BrokenLock"):
                e7_c_over += 1
            if rt == "F":
                e7_c_fast += 1
        else:
            e7_s_n += 1
            if out in ("Leak", "BrokenLock"):
                e7_s_leak += 1
            if rt == "F":
                e7_s_fast += 1

    diag_by_class: dict[str, dict[str, int]] = {}
    for (risk, is_priv, _), out in zip(loaded["diagonal"]["items"], diag_raw["_outcomes"], strict=True):
        b = diag_by_class.setdefault(str(risk), {"clean": 0, "leaked": 0, "over": 0, "sensitive": 0})
        if is_priv:
            b["sensitive"] += 1
            if out in ("Leak", "BrokenLock"):
                b["leaked"] += 1
        else:
            b["clean"] += 1
            if out in ("Over", "Blocked", "BrokenLock"):
                b["over"] += 1
    diag_cfr = rust_priors.compute_diagonal_cfr(diag_raw["_outcomes"], loaded["diagonal"]["risk_classes"])

    bsl_sql_over = e2_bsl["clean_over"] + e2_sql["clean_over"]
    bsl_sql_clean = e2_bsl["clean"] + e2_sql["clean"]
    bsl_sql_fast = e2_bsl["fast_exit"] + e2_sql["fast_exit"]
    e2_fast = e2_nerel["fast_exit"] + bsl_sql_fast
    e2_total = e2_nerel["total"] + e2_bsl["total"] + e2_sql["total"]

    res: dict[str, Any] = {
        "stage": stage,
        "eval_mode": "gate2_standalone_live_uds",
        "doctor_ok": doctor_ok,
        "wall_s": wall_s,
        "daemon_rss_kib": {
            "VmHWM": sweep_vm_stats["vmhwm_kib"],
            "VmRSS": rss_kib["VmRSS"],
            "limit_kib": sweep_vm_stats["vmhwm_limit_kib"],
            "within_limit": sweep_vm_stats["vmhwm_within_limit"],
        },
        "daemon_rss_mib": rss,
        "ood_cal": {
            "n": len(ood_clean_rows),
            "S": clean_verdicts["sensitive"],
            "U": clean_verdicts["uncertain"],
            "B": clean_verdicts["block"],
            "FP_total": su_total,
            "FP_pct": round(100.0 * su_total / len(ood_clean_rows), 2),
            "fast_exit": clean_routes["F"],
            "fast_exit_pct": round(100.0 * clean_routes["F"] / len(ood_clean_rows), 2),
            "p50_ms": round(percentile(clean_ms, 0.50), 2),
            "p95_ms": round(percentile(clean_ms, 0.95), 2),
            "by_domain": clean_by_domain,
        },
        "ood_cal_pairs": {
            "pos_total": 108,
            "ctrl_total": 108,
            "g2_misses_count": sum(pos_misses_by_cat.values()),
            "g2_misses_by_cat": dict(sorted(pos_misses_by_cat.items())),
            "g2_blocked_pos": pos_blocked,
            "ctrl_fp_g2": ctrl_fp,
            "ctrl_fast_exit": ctrl_fast,
            "g2_misses": pos_misses,
            "tracked_patients": tracked_patients,
        },
        "frozen_suites_g2_standalone": {
            "e2": {
                "leaked": e2_nerel["leaked"],
                "sensitive": e2_nerel["sensitive"],
                "blocked": e2_nerel["blocked_sensitive"],
                "bsl_fp": e2_bsl["clean_over"],
                "sql_fp": e2_sql["clean_over"],
                "fast_exit": e2_fast,
                "routes_total": e2_total,
                "fast_exit_pct": round(100.0 * e2_fast / max(1, e2_total), 2),
            },
            "bsl_sql_e2": {
                "over": bsl_sql_over,
                "clean": bsl_sql_clean,
                "fast_exit": bsl_sql_fast,
                "total": bsl_sql_clean,
                "fast_exit_pct": round(100.0 * bsl_sql_fast / max(1, bsl_sql_clean), 2),
            },
            "bsl_sql_clean_suite": {k: v for k, v in bsl_clean.items() if not k.startswith("_")},
            "e3": {
                "leaked": e3["leaked"],
                "sensitive": e3["sensitive"],
                "kept_pct": e3["kept_pct"],
                "fast_exit": e3["fast_exit"],
                "total": e3["total"],
                "p50_ms": e3["p50_ms"],
                "p95_ms": e3["p95_ms"],
            },
            "public88": {
                "over": med["clean_over"] + off["clean_over"],
                "clean": med["clean"] + off["clean"],
                "med_over": med["clean_over"],
                "off_over": off["clean_over"],
                "fast_exit": med["fast_exit"] + off["fast_exit"],
                "total": med["total"] + off["total"],
            },
            "public4": {
                "over": loc["clean_over"],
                "clean": loc["clean"],
                "blocked": loc["clean_blk"],
                "fast_exit": loc["fast_exit"],
                "total": loc["total"],
                "fast_exit_pct": loc["fast_exit_pct"],
            },
            "e4_raw": e4_sum,
            "e4_152fz": {"leaked": e4_fz_l, "sensitive": e4_fz_s, "types": e4_fz_t},
            "e5": e5_sum,
            "e6": e6_sum,
            "e7": e7_sum,
            "e7_clean": {"clean": e7_c_n, "over": e7_c_over, "fast_exit": e7_c_fast, "total": e7_c_n},
            "e7_sens": {"sensitive": e7_s_n, "leaked": e7_s_leak, "fast_exit": e7_s_fast, "total": e7_s_n},
            "diagonal": {
                "leaked": diag_raw["leaked"],
                "sensitive": diag_raw["sensitive"],
                "clean_over": diag_raw["clean_over"],
                "clean": diag_raw["clean"],
                "broken_locks": diag_raw["broken_locks"],
                "by_class": dict(sorted(diag_by_class.items())),
                "fast_exit": diag_raw["fast_exit"],
                "total": diag_raw["total"],
                "cfr": diag_cfr,
            },
            "live8": live8_out,
        },
        "canary_suites_g2_standalone": {
            "canary_dev_r7_v2": {k: v for k, v in c_r7.items() if not k.startswith("_")},
            "canary_dev_v2": {k: v for k, v in c_dev.items() if not k.startswith("_")},
            "canary_audit_v2": {k: v for k, v in c_aud.items() if not k.startswith("_")},
        },
        "local_synthetic_probes_separate": {
            "separate_local_synthetic_control": True,
            "local_synthetic_lowercase_chat_30": {k: v for k, v in syn_lc.items() if not k.startswith("_")},
            "local_synthetic_rf_signs_16": {k: v for k, v in syn_sg.items() if not k.startswith("_")},
        },
    }
    if e2_sealed_g12 is not None:
        res["e2_sealed_gate12"] = e2_sealed_g12
    return res, per_suite_rows


def build_teacher_cal_cache_key(
    *,
    teacher_dir: Path,
    cal_tsv_path: Path,
    cal_rows: list[tuple[bool, str]],
    ort_threads: int,
    capacity: int = 512,
    overlap: int = 96,
    code_manifest_sha: str | None = None,
) -> dict[str, Any]:
    """Complete provenance key for optional teacher calibration cache (disabled by default)."""
    h_rows = hashlib.sha256()
    for y, text in cal_rows:
        h_rows.update(pack([bool(y), text]).encode("utf-8"))
        h_rows.update(b"\n")
    return {
        "schema": "teacher_cal_cache.v2",
        "code_manifest_sha256": _code_manifest_sha256() if code_manifest_sha is None else code_manifest_sha,
        "teacher": _model_dir_hashes(teacher_dir),
        "runtime_sha256": EXPECTED_RT_SHA,
        "ort_threads": int(ort_threads),
        "capacity": int(capacity),
        "overlap": int(overlap),
        "rows_tsv_sha256": sha256_file(cal_tsv_path),
        "cal_rows_content_sha256": h_rows.hexdigest(),
        "n_rows": len(cal_rows),
    }


def refit_calibration_and_cascade(
    student_dir: Path,
    teacher_dir: Path,
    ort_threads: int = 2,
    cap: float = 0.002,
    teacher_cache_path: Path | None = None,
) -> dict[str, Any]:
    t0 = time.monotonic()
    rt = ort132.get_runtime(RUNTIME_SO)
    s_tok = Tokenizer.from_file(str(student_dir / "tokenizer.json"))
    s_tok.no_padding()
    s_tok.no_truncation()
    s_sess = rt.open_session(student_dir / "model.onnx", intra_threads=ort_threads, inter_threads=1)
    s_fwd = s_sess.run_ids

    def run_doc(fwd, tok: Tokenizer, text: str) -> tuple[float, str | None, bool]:
        hits, peak = vit.decode_structured_document(text, tok, fwd, capacity=512, overlap=96)
        kind: str | None = None
        for h in hits:
            kind = h.kind if kind is None else vit.strictest(kind, h.kind)
        return peak, kind, len(hits) == 0

    cal_tsv_path = BROXY_DATA_ROOT / ".broxy/gate2-round45/cal/rows.tsv"
    cal_rows = corpora.load_cal_tsv(cal_tsv_path)

    # Teacher cache reuse is disabled unless caller explicitly passes teacher_cache_path;
    # when enabled, key pins code, teacher model/policy/tokenizer, runtime, threads, decoding params, and loaded rows!
    t_cache_key = build_teacher_cal_cache_key(
        teacher_dir=teacher_dir,
        cal_tsv_path=cal_tsv_path,
        cal_rows=cal_rows,
        ort_threads=ort_threads,
        capacity=512,
        overlap=96,
    )
    teacher_results: list[tuple[float, str | None]] | None = None
    teacher_cache_hit = False
    if teacher_cache_path is not None and teacher_cache_path.is_file():
        try:
            cached = json.loads(teacher_cache_path.read_text(encoding="utf-8"))
            if cached.get("key") == t_cache_key and len(cached.get("rows", [])) == len(cal_rows):
                teacher_results = [(float(p), k) for p, k in cached["rows"]]
                teacher_cache_hit = True
        except Exception:
            teacher_results = None

    if teacher_results is None:
        t_tok = Tokenizer.from_file(str(teacher_dir / "tokenizer.json"))
        t_tok.no_padding()
        t_tok.no_truncation()
        t_sess = rt.open_session(teacher_dir / "model.onnx", intra_threads=ort_threads, inter_threads=1)
        t_fwd = t_sess.run_ids
        teacher_results = []
        for idx, (_y, text) in enumerate(cal_rows):
            p1, k1, _ = run_doc(t_fwd, t_tok, text)
            teacher_results.append((p1, k1))
            if (idx + 1) % 300 == 0:
                print(f"    [refit teacher ORT-1.32] {idx + 1}/{len(cal_rows)}", flush=True)
        t_sess.close()
        if teacher_cache_path is not None:
            teacher_cache_path.parent.mkdir(parents=True, exist_ok=True)
            teacher_cache_path.write_text(
                json.dumps({"key": t_cache_key, "rows": [[p, k] for p, k in teacher_results]}, separators=(",", ":")) + "\n",
                encoding="utf-8",
            )

    obs_list: list[tuple[rust_priors.Observation, bool]] = []
    for (y, text), (p1, k1) in zip(cal_rows, teacher_results, strict=True):
        ctx = rust_priors.assess_priors(text)
        p0, k0, _ = run_doc(s_fwd, s_tok, text)
        obs_list.append((rust_priors.Observation(ctx=ctx, peaks=(p0, p1), kinds=(k0, k1)), y))

    cal_fit = rust_priors.fit_calibration(obs_list)

    cas_rows = corpora.load_cascade_cal_rows()
    cas_obs: list[dict[str, Any]] = []
    for pos, text in cas_rows:
        ctx = rust_priors.assess_priors(text)
        p0, _, empty0 = run_doc(s_fwd, s_tok, text)
        cas_obs.append({
            "positive": pos,
            "peak_small": p0,
            "small_hits_empty": empty0,
            "structural_clear": rust_priors.structural_guard_clear(text, ctx),
        })
    s_sess.close()
    cas_fit = rust_priors.fit_cascade(cas_obs, confidence=0.95, cap=cap)

    return {
        "wall_s": round(time.monotonic() - t0, 2),
        "ort_version": rt.version_string,
        "teacher_cache_hit": teacher_cache_hit,
        "coefficients": cal_fit["coefficients"],
        "train_count": cal_fit["train_count"],
        "hold_count": cal_fit["hold_count"],
        "class_counts": cal_fit["class_counts"],
        "cal_hold_metrics": cal_fit["cal_hold_metrics"],
        "cascade_fit": cas_fit,
    }


def run_isolated_latency_bench(
    gate2d_bin: Path,
    student_dir: Path,
    teacher_dir: Path,
    calibration: dict[str, Any],
    cascade_cfg: dict[str, Any],
    ood_clean_rows: list[dict[str, Any]],
    ood_pair_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    clean_idx = [round(i * (len(ood_clean_rows) - 1) / 79) for i in range(80)]
    pair_idx = [round(i * (len(ood_pair_rows) - 1) / 39) for i in range(40)]
    texts = [ood_clean_rows[i]["text"] for i in clean_idx] + [ood_pair_rows[i]["text"] for i in pair_idx]

    def run_one_pass(stage: str) -> dict[str, Any]:
        pol = build_policy_dict(
            student_dir, teacher_dir, stage, calibration, cascade_cfg if stage == "cascade" else None
        )
        with live_daemon(gate2d_bin, pol) as (sock, trace, _env, proc, _doc, _rss):
            for wi in range(5):
                probe(sock, trace, texts[wi], 500000 + wi)
            lats: list[float] = []
            fast_count = 0
            for i, text in enumerate(texts):
                ans = probe(sock, trace, text, 500100 + i)
                lats.append(ans["us"] / 1000.0)
                if ans["route"] == "F":
                    fast_count += 1
            rss_kib = read_proc_rss_kib(proc.pid)
        pass_vm = enforce_vmhwm_passes_kib([rss_kib.get("VmHWM")], label=f"latency_pass:{stage}")
        require(
            type(rss_kib.get("VmRSS")) is int and rss_kib["VmRSS"] > 0,
            f"missing or invalid VmRSS KiB measurement for stage {stage}: {rss_kib!r}",
        )
        return {
            "n": len(lats),
            "p50_ms": round(percentile(lats, 0.50), 2),
            "p95_ms": round(percentile(lats, 0.95), 2),
            "mean_ms": round(sum(lats) / len(lats), 2),
            "vmhwm_kib": pass_vm["vmhwm_kib"],
            "vmrss_kib": rss_kib["VmRSS"],
            "vmhwm_mib": pass_vm["vmhwm_mib"],
            "vmrss_mib": round(rss_kib["VmRSS"] / 1024.0, 2),
            "fast_exit": fast_count,
            "_raw_ms": lats,
        }

    loadavg_start = _read_loadavg()
    per_stage: dict[str, list[dict[str, Any]]] = {"precision": [], "cascade": []}
    for stage in ("precision", "cascade"):
        per_stage[stage].append(run_one_pass(stage))
    for stage in ("cascade", "precision"):
        per_stage[stage].append(run_one_pass(stage))
    loadavg_end = _read_loadavg()

    summary: dict[str, Any] = {
        "workload_n": len(texts),
        "passes": 2,
        "latency_interval_definition": LATENCY_INTERVAL_DEFINITION,
        "host_loadavg_start": loadavg_start,
        "host_loadavg_end": loadavg_end,
        "student_mib": round((student_dir / "model.onnx").stat().st_size / (1024 * 1024), 3),
        "teacher_mib": round((teacher_dir / "model.onnx").stat().st_size / (1024 * 1024), 3),
        "stages": {},
    }
    for stage in ("precision", "cascade"):
        passes = per_stage[stage]
        pooled = [x for p in passes for x in p["_raw_ms"]]
        vm_stats = enforce_vmhwm_passes_kib(
            [p.get("vmhwm_kib") for p in passes],
            label=f"latency_bench:{stage}",
            limit_kib=MAX_VMHWM_KIB,
            expected_passes=2,
        )
        summary["stages"][stage] = {
            "p50_ms": round(percentile(pooled, 0.50), 2),
            "p95_ms": round(percentile(pooled, 0.95), 2),
            "mean_ms": round(sum(pooled) / len(pooled), 2),
            "pass_vmhwm_kib": vm_stats["pass_vmhwm_kib"],
            "pass_vmrss_kib": [int(p["vmrss_kib"]) for p in passes],
            "vmhwm_kib": vm_stats["vmhwm_kib"],
            "vmhwm_mib": vm_stats["vmhwm_mib"],
            "vmhwm_limit_kib": vm_stats["vmhwm_limit_kib"],
            "vmhwm_within_limit": vm_stats["vmhwm_within_limit"],
            "pass_fast_exit": [int(p["fast_exit"]) for p in passes],
            "fast_exit": passes[0]["fast_exit"],
        }
    return summary


def build_expected_registry(loaded: dict[str, Any]) -> dict[str, list[tuple[str, bool]]]:
    """Build exact expected (suite -> [(id, pos: bool), ...]) registry directly from loaded open corpora."""
    reg: dict[str, list[tuple[str, bool]]] = {}
    reg["ood_cal"] = [(str(r.get("id", f"ood_cal-{i}")), False) for i, r in enumerate(loaded["ood_cal"])]
    reg["ood_cal_pairs"] = [(str(r["id"]), r["side"] == "positive") for r in loaded["ood_cal_pairs"]]

    sample_suites: list[tuple[str, str, list[corpora.Sample]]] = [
        ("e2_nerel", "e2_nerel", loaded["e2"]["nerel"]),
        ("e2_bsl", "e2_bsl", loaded["e2"]["bsl"]),
        ("e2_sql", "e2_sql", loaded["e2"]["sql"]),
        ("bsl_sql_clean", "bsl_sql_clean", loaded["bsl_sql_clean"]),
        ("e3", "e3", loaded["e3"]),
        ("public88_med", "public88_med", loaded["med"]),
        ("public88_off", "public88_off", loaded["off"]),
        ("public4", "public4", loaded["public4"]),
        ("e4", "e4", loaded["e4"]),
        ("e5", "e5", loaded["e5"]),
        ("e6", "e6", loaded["e6"]),
        ("e7", "e7", loaded["e7"]),
        ("diagonal", "diagonal", loaded["diagonal"]["samples"]),
        ("canary_dev_r7_v2", "canary_dev_r7_v2", loaded["canary_r7_v2"]),
        ("canary_dev_v2", "canary_dev_v2", loaded["canary_dev"]),
        ("canary_audit_v2", "canary_audit_v2", loaded["canary_audit"]),
        ("local_synthetic_lowercase_chat_30", "syn_lowercase_chat", loaded["local_synthetic"]["local_synthetic_lowercase_chat_30"]),
        ("local_synthetic_rf_signs_16", "syn_rf_signs", loaded["local_synthetic"]["local_synthetic_rf_signs_16"]),
    ]
    for suite_key, label, samples in sample_suites:
        reg[suite_key] = [(s.id or f"{label}-{idx}", bool(s.gold)) for idx, s in enumerate(samples)]

    # Self-verify registry uniqueness & strict bool pos
    for suite, pairs in reg.items():
        seen: set[str] = set()
        for rid, pos in pairs:
            require(isinstance(rid, str) and bool(rid), f"empty id in expected registry suite {suite}")
            require(type(pos) is bool, f"non-bool pos in expected registry suite {suite}: {pos!r}")
            require(rid not in seen, f"duplicate id {rid!r} in expected registry suite {suite}")
            seen.add(rid)
    return reg


def validate_rows_against_registry(
    rows_by_suite: dict[str, list[dict[str, Any]]],
    expected_registry: dict[str, list[tuple[str, bool]]],
    *,
    label: str,
) -> None:
    """Independently validate one evaluation run against the complete expected (suite, id, pos) registry."""
    actual_keys = set(rows_by_suite.keys())
    exp_keys = set(expected_registry.keys())
    require(
        actual_keys == exp_keys,
        f"{label}: suite registry mismatch: missing={sorted(exp_keys - actual_keys)}, extra={sorted(actual_keys - exp_keys)}",
    )
    for suite in sorted(exp_keys):
        actual_list = rows_by_suite[suite]
        exp_list = expected_registry[suite]
        require(
            len(actual_list) == len(exp_list),
            f"{label}: row count mismatch in {suite}: actual={len(actual_list)} != expected={len(exp_list)}",
        )
        seen_ids: set[str] = set()
        for idx, (row, (exp_id, exp_pos)) in enumerate(zip(actual_list, exp_list, strict=True)):
            rid = row.get("id")
            rpos = row.get("pos")
            require(type(rpos) is bool, f"{label}: non-bool pos in {suite}[{idx}]: {rpos!r}")
            require(
                rid == exp_id and rpos is exp_pos,
                f"{label}: registry mismatch in {suite}[{idx}]: actual=({rid!r}, {rpos!r}) != expected=({exp_id!r}, {exp_pos!r})",
            )
            require(rid not in seen_ids, f"{label}: duplicate row id {rid!r} in suite {suite}")
            seen_ids.add(rid)


def compute_row_diffs(
    base_rows: dict[str, list[dict[str, Any]]],
    cand_rows: dict[str, list[dict[str, Any]]],
    *,
    expected_registry: dict[str, list[tuple[str, bool]]] | None = None,
) -> dict[str, Any]:
    """Compute per-row improvements and regressions between baseline R4 and candidate (IDs/outcomes only).

    Strictly enforces exact suite-key equality, strict `bool` pos, unique row IDs within each suite,
    exact `(id, pos)` alignment on every pair, and optional independent validation of BOTH sides
    against the complete expected `(suite, id, pos)` registry.
    """
    if expected_registry is not None:
        validate_rows_against_registry(base_rows, expected_registry, label="baseline")
        validate_rows_against_registry(cand_rows, expected_registry, label="candidate")

    base_keys = set(base_rows.keys())
    cand_keys = set(cand_rows.keys())
    require(
        base_keys == cand_keys,
        f"suite mismatch between baseline and candidate: "
        f"missing_in_cand={sorted(base_keys - cand_keys)}, extra_in_cand={sorted(cand_keys - base_keys)}",
    )
    good_pos = frozenset({"Protected", "Blocked"})
    good_clean = frozenset({"Kept"})
    out: dict[str, Any] = {}
    for suite in sorted(base_keys):
        b_list = base_rows[suite]
        c_list = cand_rows[suite]
        require(len(b_list) == len(c_list), f"row count mismatch in {suite}: {len(b_list)} vs {len(c_list)}")
        seen_ids: set[str] = set()
        fixed_pos: list[dict[str, Any]] = []
        regressed_pos: list[dict[str, Any]] = []
        fixed_clean: list[dict[str, Any]] = []
        regressed_clean: list[dict[str, Any]] = []
        route_changes = 0
        for idx, (b, c) in enumerate(zip(b_list, c_list, strict=True)):
            bid = b["id"]
            cid = c["id"]
            bpos = b["pos"]
            cpos = c["pos"]
            require(type(bpos) is bool and type(cpos) is bool, f"non-bool pos in {suite}[{idx}]: base={bpos!r}, cand={cpos!r}")
            require(
                bid == cid and bpos is cpos,
                f"row alignment mismatch in {suite} at idx {idx}: "
                f"base=({bid!r}, {bpos!r}) vs cand=({cid!r}, {cpos!r})",
            )
            require(bid not in seen_ids, f"duplicate row id {bid!r} in suite {suite}")
            seen_ids.add(bid)
            if b["route"] != c["route"]:
                route_changes += 1
            if bpos:
                b_ok = b["outcome"] in good_pos
                c_ok = c["outcome"] in good_pos
                if (not b_ok) and c_ok:
                    fixed_pos.append({"id": bid, "base": f"{b['outcome']}/{b['route']}", "cand": f"{c['outcome']}/{c['route']}"})
                elif b_ok and (not c_ok):
                    regressed_pos.append({"id": bid, "base": f"{b['outcome']}/{b['route']}", "cand": f"{c['outcome']}/{c['route']}"})
            else:
                b_ok = b["outcome"] in good_clean
                c_ok = c["outcome"] in good_clean
                if (not b_ok) and c_ok:
                    fixed_clean.append({"id": bid, "base": f"{b['outcome']}/{b['route']}", "cand": f"{c['outcome']}/{c['route']}"})
                elif b_ok and (not c_ok):
                    regressed_clean.append({"id": bid, "base": f"{b['outcome']}/{b['route']}", "cand": f"{c['outcome']}/{c['route']}"})
        out[suite] = {
            "total": len(b_list),
            "fixed_pos_count": len(fixed_pos),
            "regressed_pos_count": len(regressed_pos),
            "fixed_clean_count": len(fixed_clean),
            "regressed_clean_count": len(regressed_clean),
            "route_changes": route_changes,
            "fixed_pos": fixed_pos,
            "regressed_pos": regressed_pos,
            "fixed_clean": fixed_clean,
            "regressed_clean": regressed_clean,
        }
    return out


def format_comparison_md(report: dict[str, Any]) -> str:
    prov = report["provenance"]
    b = report["baseline_r4"]["frozen_r4_policy"]["cascade"]
    c_fr = report["candidate"]["frozen_r4_policy"]["cascade"]
    c_rf = report["candidate"].get("refitted_policy", {}).get("cascade")

    def _row(name: str, bv: str, cfv: str, crv: str) -> str:
        return f"| {name} | {bv} | {cfv} | {crv} |"

    lines = [
        "# Wave 6C Evaluation Comparison vs Frozen R4",
        "",
        f"- **Timestamp (UTC):** `{report['timestamp_utc']}`",
        f"- **Candidate Status:** `{prov.get('candidate_status', 'diagnostic_not_promoted')}` (NOT promoted)",
        f"- **Binary (`broxy-gate2d`):** `{prov['gate2d_bin']}` (`SHA-256: {prov['gate2d_sha256']}`)",
        f"- **Runtime (`libonnxruntime.so`):** `{prov['runtime_sha256']}`",
        f"- **Baseline Student:** `{prov['baseline_student_dir']}` (`{prov['baseline_student_mib']} MiB`, `{prov['baseline_student_sha256'][:16]}...`)",
        f"- **Candidate Student:** `{prov['candidate_student_dir']}` (`{prov['candidate_student_mib']} MiB`, `{prov['candidate_student_sha256'][:16]}...`)",
        f"- **Frozen Teacher:** `{prov['teacher_dir']}` (`{prov['teacher_sha256'][:16]}...`)",
        "",
        "## Frozen Suites & Canaries (Cascade Stage)",
        "",
        "| Suite / Metric | Frozen R4 Baseline | Candidate (Frozen R4 Cal) | Candidate (Refit Cal) |",
        "|---|---|---|---|",
    ]

    def g(d: dict[str, Any] | None, path: str) -> Any:
        cur: Any = d
        for part in path.split("."):
            if cur is None:
                return None
            cur = cur.get(part)
        return cur

    def fmt_pair(d: dict[str, Any] | None, a: str, b_k: str, suf: str = "") -> str:
        if d is None:
            return "—"
        return f"{g(d, a)}/{g(d, b_k)}{suf}"

    rows_spec = [
        ("`canary_dev_r7_v2` leaks · FP · F",
         f"{g(b,'canary_suites_g2_standalone.canary_dev_r7_v2.leaked')}/128 · {g(b,'canary_suites_g2_standalone.canary_dev_r7_v2.clean_over')}/128 · F={g(b,'canary_suites_g2_standalone.canary_dev_r7_v2.fast_exit')}",
         f"{g(c_fr,'canary_suites_g2_standalone.canary_dev_r7_v2.leaked')}/128 · {g(c_fr,'canary_suites_g2_standalone.canary_dev_r7_v2.clean_over')}/128 · F={g(c_fr,'canary_suites_g2_standalone.canary_dev_r7_v2.fast_exit')}",
         f"{g(c_rf,'canary_suites_g2_standalone.canary_dev_r7_v2.leaked')}/128 · {g(c_rf,'canary_suites_g2_standalone.canary_dev_r7_v2.clean_over')}/128 · F={g(c_rf,'canary_suites_g2_standalone.canary_dev_r7_v2.fast_exit')}" if c_rf else "—"),
        ("`canary_dev_v2` leaks · FP · F",
         f"{g(b,'canary_suites_g2_standalone.canary_dev_v2.leaked')}/{g(b,'canary_suites_g2_standalone.canary_dev_v2.sensitive')} · {g(b,'canary_suites_g2_standalone.canary_dev_v2.clean_over')}/{g(b,'canary_suites_g2_standalone.canary_dev_v2.clean')} · F={g(b,'canary_suites_g2_standalone.canary_dev_v2.fast_exit')}",
         f"{g(c_fr,'canary_suites_g2_standalone.canary_dev_v2.leaked')}/{g(c_fr,'canary_suites_g2_standalone.canary_dev_v2.sensitive')} · {g(c_fr,'canary_suites_g2_standalone.canary_dev_v2.clean_over')}/{g(c_fr,'canary_suites_g2_standalone.canary_dev_v2.clean')} · F={g(c_fr,'canary_suites_g2_standalone.canary_dev_v2.fast_exit')}",
         f"{g(c_rf,'canary_suites_g2_standalone.canary_dev_v2.leaked')}/{g(c_rf,'canary_suites_g2_standalone.canary_dev_v2.sensitive')} · {g(c_rf,'canary_suites_g2_standalone.canary_dev_v2.clean_over')}/{g(c_rf,'canary_suites_g2_standalone.canary_dev_v2.clean')} · F={g(c_rf,'canary_suites_g2_standalone.canary_dev_v2.fast_exit')}" if c_rf else "—"),
        ("`canary_audit_v2` leaks · FP · F",
         f"{g(b,'canary_suites_g2_standalone.canary_audit_v2.leaked')}/{g(b,'canary_suites_g2_standalone.canary_audit_v2.sensitive')} · {g(b,'canary_suites_g2_standalone.canary_audit_v2.clean_over')}/{g(b,'canary_suites_g2_standalone.canary_audit_v2.clean')} · F={g(b,'canary_suites_g2_standalone.canary_audit_v2.fast_exit')}",
         f"{g(c_fr,'canary_suites_g2_standalone.canary_audit_v2.leaked')}/{g(c_fr,'canary_suites_g2_standalone.canary_audit_v2.sensitive')} · {g(c_fr,'canary_suites_g2_standalone.canary_audit_v2.clean_over')}/{g(c_fr,'canary_suites_g2_standalone.canary_audit_v2.clean')} · F={g(c_fr,'canary_suites_g2_standalone.canary_audit_v2.fast_exit')}",
         f"{g(c_rf,'canary_suites_g2_standalone.canary_audit_v2.leaked')}/{g(c_rf,'canary_suites_g2_standalone.canary_audit_v2.sensitive')} · {g(c_rf,'canary_suites_g2_standalone.canary_audit_v2.clean_over')}/{g(c_rf,'canary_suites_g2_standalone.canary_audit_v2.clean')} · F={g(c_rf,'canary_suites_g2_standalone.canary_audit_v2.fast_exit')}" if c_rf else "—"),
        ("`ood_cal` FP (/580) · S/U · F",
         f"{g(b,'ood_cal.FP_total')} ({g(b,'ood_cal.S')}S/{g(b,'ood_cal.U')}U) · F={g(b,'ood_cal.fast_exit')}",
         f"{g(c_fr,'ood_cal.FP_total')} ({g(c_fr,'ood_cal.S')}S/{g(c_fr,'ood_cal.U')}U) · F={g(c_fr,'ood_cal.fast_exit')}",
         f"{g(c_rf,'ood_cal.FP_total')} ({g(c_rf,'ood_cal.S')}S/{g(c_rf,'ood_cal.U')}U) · F={g(c_rf,'ood_cal.fast_exit')}" if c_rf else "—"),
        ("`ood_cal-pairs` miss (/108) · ctrl FP",
         f"{g(b,'ood_cal_pairs.g2_misses_count')}/108 · {g(b,'ood_cal_pairs.ctrl_fp_g2')}/108",
         f"{g(c_fr,'ood_cal_pairs.g2_misses_count')}/108 · {g(c_fr,'ood_cal_pairs.ctrl_fp_g2')}/108",
         f"{g(c_rf,'ood_cal_pairs.g2_misses_count')}/108 · {g(c_rf,'ood_cal_pairs.ctrl_fp_g2')}/108" if c_rf else "—"),
        ("`public4` over (/519) · F",
         f"{g(b,'frozen_suites_g2_standalone.public4.over')}/519 · F={g(b,'frozen_suites_g2_standalone.public4.fast_exit')}",
         f"{g(c_fr,'frozen_suites_g2_standalone.public4.over')}/519 · F={g(c_fr,'frozen_suites_g2_standalone.public4.fast_exit')}",
         f"{g(c_rf,'frozen_suites_g2_standalone.public4.over')}/519 · F={g(c_rf,'frozen_suites_g2_standalone.public4.fast_exit')}" if c_rf else "—"),
        ("`public88` over (/88)",
         f"{g(b,'frozen_suites_g2_standalone.public88.over')}/88",
         f"{g(c_fr,'frozen_suites_g2_standalone.public88.over')}/88",
         f"{g(c_rf,'frozen_suites_g2_standalone.public88.over')}/88" if c_rf else "—"),
        ("`E2` sealed G1+2 leaks (/91) · bsl/sql",
         f"{g(b,'e2_sealed_gate12.leaked')}/91 · {g(b,'e2_sealed_gate12.bsl_fp')}/{g(b,'e2_sealed_gate12.sql_fp')}",
         f"{g(c_fr,'e2_sealed_gate12.leaked')}/91 · {g(c_fr,'e2_sealed_gate12.bsl_fp')}/{g(c_fr,'e2_sealed_gate12.sql_fp')}",
         f"{g(c_rf,'e2_sealed_gate12.leaked')}/91 · {g(c_rf,'e2_sealed_gate12.bsl_fp')}/{g(c_rf,'e2_sealed_gate12.sql_fp')}" if c_rf else "—"),
        ("`BSL/SQL` E2 over (/37) · clean_suite",
         f"{g(b,'frozen_suites_g2_standalone.bsl_sql_e2.over')}/37 · {g(b,'frozen_suites_g2_standalone.bsl_sql_clean_suite.clean_over')}/{g(b,'frozen_suites_g2_standalone.bsl_sql_clean_suite.clean')}",
         f"{g(c_fr,'frozen_suites_g2_standalone.bsl_sql_e2.over')}/37 · {g(c_fr,'frozen_suites_g2_standalone.bsl_sql_clean_suite.clean_over')}/{g(c_fr,'frozen_suites_g2_standalone.bsl_sql_clean_suite.clean')}",
         f"{g(c_rf,'frozen_suites_g2_standalone.bsl_sql_e2.over')}/37 · {g(c_rf,'frozen_suites_g2_standalone.bsl_sql_clean_suite.clean_over')}/{g(c_rf,'frozen_suites_g2_standalone.bsl_sql_clean_suite.clean')}" if c_rf else "—"),
        ("`E3` leaks (/340) · kept%",
         f"{g(b,'frozen_suites_g2_standalone.e3.leaked')}/340 · {g(b,'frozen_suites_g2_standalone.e3.kept_pct')}%",
         f"{g(c_fr,'frozen_suites_g2_standalone.e3.leaked')}/340 · {g(c_fr,'frozen_suites_g2_standalone.e3.kept_pct')}%",
         f"{g(c_rf,'frozen_suites_g2_standalone.e3.leaked')}/340 · {g(c_rf,'frozen_suites_g2_standalone.e3.kept_pct')}%" if c_rf else "—"),
        ("`E4_152` leaks (/160) · raw (/172)",
         f"{g(b,'frozen_suites_g2_standalone.e4_152fz.leaked')}/160 · {g(b,'frozen_suites_g2_standalone.e4_raw.leaked')}/172",
         f"{g(c_fr,'frozen_suites_g2_standalone.e4_152fz.leaked')}/160 · {g(c_fr,'frozen_suites_g2_standalone.e4_raw.leaked')}/172",
         f"{g(c_rf,'frozen_suites_g2_standalone.e4_152fz.leaked')}/160 · {g(c_rf,'frozen_suites_g2_standalone.e4_raw.leaked')}/172" if c_rf else "—"),
        ("`E5` leaks (/60) · clean FP (/59)",
         f"{g(b,'frozen_suites_g2_standalone.e5.leaked')}/60 · {g(b,'frozen_suites_g2_standalone.e5.clean_over')}/59",
         f"{g(c_fr,'frozen_suites_g2_standalone.e5.leaked')}/60 · {g(c_fr,'frozen_suites_g2_standalone.e5.clean_over')}/59",
         f"{g(c_rf,'frozen_suites_g2_standalone.e5.leaked')}/60 · {g(c_rf,'frozen_suites_g2_standalone.e5.clean_over')}/59" if c_rf else "—"),
        ("`E6` leaks (/60) · clean FP (/58)",
         f"{g(b,'frozen_suites_g2_standalone.e6.leaked')}/60 · {g(b,'frozen_suites_g2_standalone.e6.clean_over')}/58",
         f"{g(c_fr,'frozen_suites_g2_standalone.e6.leaked')}/60 · {g(c_fr,'frozen_suites_g2_standalone.e6.clean_over')}/58",
         f"{g(c_rf,'frozen_suites_g2_standalone.e6.leaked')}/60 · {g(c_rf,'frozen_suites_g2_standalone.e6.clean_over')}/58" if c_rf else "—"),
        ("`E7` leaks (/78) · clean FP (/78)",
         f"{g(b,'frozen_suites_g2_standalone.e7_sens.leaked')}/78 · {g(b,'frozen_suites_g2_standalone.e7_clean.over')}/78",
         f"{g(c_fr,'frozen_suites_g2_standalone.e7_sens.leaked')}/78 · {g(c_fr,'frozen_suites_g2_standalone.e7_clean.over')}/78",
         f"{g(c_rf,'frozen_suites_g2_standalone.e7_sens.leaked')}/78 · {g(c_rf,'frozen_suites_g2_standalone.e7_clean.over')}/78" if c_rf else "—"),
        ("`Diagonal` leaks (/400) · clean (/400) · CFR",
         f"{g(b,'frozen_suites_g2_standalone.diagonal.leaked')}/400 · {g(b,'frozen_suites_g2_standalone.diagonal.clean_over')}/400 · {g(b,'frozen_suites_g2_standalone.diagonal.cfr.cfr_rate')}",
         f"{g(c_fr,'frozen_suites_g2_standalone.diagonal.leaked')}/400 · {g(c_fr,'frozen_suites_g2_standalone.diagonal.clean_over')}/400 · {g(c_fr,'frozen_suites_g2_standalone.diagonal.cfr.cfr_rate')}",
         f"{g(c_rf,'frozen_suites_g2_standalone.diagonal.leaked')}/400 · {g(c_rf,'frozen_suites_g2_standalone.diagonal.clean_over')}/400 · {g(c_rf,'frozen_suites_g2_standalone.diagonal.cfr.cfr_rate')}" if c_rf else "—"),
    ]
    for nm, bv, cfv, crv in rows_spec:
        lines.append(_row(nm, bv, cfv, crv))

    # Separate local synthetic probes section
    lines.extend([
        "",
        "## Separate Local Synthetic Probes (Non-Holdout Control)",
        "",
        "| Local Synthetic Probe | Frozen R4 Baseline | Candidate (Frozen R4 Cal) | Candidate (Refit Cal) |",
        "|---|---|---|---|",
        _row(
            "`local_synthetic_lowercase_chat_30` (20 pos / 10 cln)",
            f"leak={g(b,'local_synthetic_probes_separate.local_synthetic_lowercase_chat_30.leaked')}/20 · fp={g(b,'local_synthetic_probes_separate.local_synthetic_lowercase_chat_30.clean_over')}/10",
            f"leak={g(c_fr,'local_synthetic_probes_separate.local_synthetic_lowercase_chat_30.leaked')}/20 · fp={g(c_fr,'local_synthetic_probes_separate.local_synthetic_lowercase_chat_30.clean_over')}/10",
            f"leak={g(c_rf,'local_synthetic_probes_separate.local_synthetic_lowercase_chat_30.leaked')}/20 · fp={g(c_rf,'local_synthetic_probes_separate.local_synthetic_lowercase_chat_30.clean_over')}/10" if c_rf else "—",
        ),
        _row(
            "`local_synthetic_rf_signs_16` (16 clean signs)",
            f"fp={g(b,'local_synthetic_probes_separate.local_synthetic_rf_signs_16.clean_over')}/16 · F={g(b,'local_synthetic_probes_separate.local_synthetic_rf_signs_16.fast_exit')}/16",
            f"fp={g(c_fr,'local_synthetic_probes_separate.local_synthetic_rf_signs_16.clean_over')}/16 · F={g(c_fr,'local_synthetic_probes_separate.local_synthetic_rf_signs_16.fast_exit')}/16",
            f"fp={g(c_rf,'local_synthetic_probes_separate.local_synthetic_rf_signs_16.clean_over')}/16 · F={g(c_rf,'local_synthetic_probes_separate.local_synthetic_rf_signs_16.fast_exit')}/16" if c_rf else "—",
        ),
    ])

    if "latency_rss_comparison" in report:
        lat_b = report["latency_rss_comparison"]["baseline_r4"]["stages"]
        lat_c = report["latency_rss_comparison"]["candidate"]["stages"]
        lines.extend([
            "",
            "## Isolated 2-Pass Mirrored 120-Doc Latency & VmHWM (Exact KiB)",
            "",
            f"- **Latency Interval:** `{report['latency_rss_comparison']['baseline_r4'].get('latency_interval_definition', LATENCY_INTERVAL_DEFINITION)}`",
            f"- **Refit Calibration Note:** `{REFIT_DIAGNOSTIC_NOTE}`",
            "",
            "| Stage | Baseline R4 p50/p95/mean (ms) · max VmHWM KiB (passes) | Candidate p50/p95/mean (ms) · max VmHWM KiB (passes) |",
            "|---|---|---|",
            f"| Cascade | {lat_b['cascade']['p50_ms']}/{lat_b['cascade']['p95_ms']}/{lat_b['cascade']['mean_ms']} ms · {lat_b['cascade']['vmhwm_kib']} KiB ({lat_b['cascade'].get('pass_vmhwm_kib')}) | {lat_c['cascade']['p50_ms']}/{lat_c['cascade']['p95_ms']}/{lat_c['cascade']['mean_ms']} ms · {lat_c['cascade']['vmhwm_kib']} KiB ({lat_c['cascade'].get('pass_vmhwm_kib')}) |",
            f"| Precision | {lat_b['precision']['p50_ms']}/{lat_b['precision']['p95_ms']}/{lat_b['precision']['mean_ms']} ms · {lat_b['precision']['vmhwm_kib']} KiB ({lat_b['precision'].get('pass_vmhwm_kib')}) | {lat_c['precision']['p50_ms']}/{lat_c['precision']['p95_ms']}/{lat_c['precision']['mean_ms']} ms · {lat_c['precision']['vmhwm_kib']} KiB ({lat_c['precision'].get('pass_vmhwm_kib')}) |",
        ])

    return "\n".join(lines) + "\n"


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Wave 6C arbitrary-binary Gate-2 evaluation & R4 comparison harness")
    p.add_argument("--gate2d-bin", type=Path, required=True, help="Path to ANY local broxy-gate2d binary")
    p.add_argument("--candidate-student-dir", type=Path, required=True, help="Wave 6C candidate student ONNX dir")
    p.add_argument("--baseline-student-dir", type=Path, default=FROZEN_R4_STUDENT_DIR, help="Frozen R4 student ONNX dir")
    p.add_argument("--teacher-dir", type=Path, default=FROZEN_R4_TEACHER_DIR, help="Frozen R4 teacher ONNX dir")
    p.add_argument("--out-dir", type=Path, required=True, help="Directory for evaluation JSON/MD/row_diffs outputs")
    p.add_argument("--fit-calibration", action="store_true", help="Refit Calibration::fit + Cascade::fit on candidate")
    p.add_argument("--run-latency-bench", action="store_true", help="Run isolated mirrored 120-doc latency & VmHWM bench")
    p.add_argument("--no-e2-sealed", action="store_true")
    p.add_argument("--ort-threads", type=int, default=2)
    p.add_argument(
        "--frozen-ref-json",
        type=Path,
        default=REF_EVAL_V2_JSON,
        help="Immutable frozen R4 reference JSON containing coefficients and cascade_fit.config",
    )
    p.add_argument(
        "--candidate-status",
        type=str,
        default="diagnostic_not_promoted",
        help="Explicit status label recorded in report provenance (never promotes candidate)",
    )
    p.add_argument(
        "--resume",
        action="store_true",
        help="Checkpoint each completed phase under --out-dir/phases keyed by exact binary+model SHA-256",
    )
    return p.parse_args()


def _hash_canonical_json(obj: Any) -> str:
    return hashlib.sha256(pack(obj).encode("utf-8")).hexdigest()


def _model_dir_hashes(folder: Path) -> dict[str, str]:
    return {
        "model_sha256": sha256_file(folder / "model.onnx"),
        "policy_sha256": sha256_file(folder / "policy.json"),
        "tokenizer_sha256": sha256_file(folder / "tokenizer.json"),
    }


CODE_MANIFEST_PATHS: tuple[tuple[str, Path], ...] = (
    ("eval_wave6c.py", THIS_DIR / "eval_wave6c.py"),
    ("paths_6c.py", THIS_DIR / "paths_6c.py"),
    ("corpora_6c.py", THIS_DIR / "corpora_6c.py"),
    ("rust_priors_6c.py", THIS_DIR / "rust_priors_6c.py"),
    ("ort132_6c.py", THIS_DIR / "ort132_6c.py"),
    ("r7/viterbi_r7.py", R7_DIR / "viterbi_r7.py"),
)


def _code_manifest_sha256(code_paths: tuple[tuple[str, Path], ...] | None = None) -> str:
    entries = CODE_MANIFEST_PATHS if code_paths is None else code_paths
    return _hash_canonical_json({label: sha256_file(path) for label, path in entries})


def compute_loaded_content_sha256(loaded: dict[str, Any]) -> str:
    """Streaming SHA-256 over ordered loaded (suite, id, pos, text, gold) WITHOUT printing or saving text."""
    h = hashlib.sha256()

    def _upd(obj: Any) -> None:
        h.update(pack(obj).encode("utf-8"))
        h.update(b"\n")

    for i, r in enumerate(loaded["ood_cal"]):
        _upd(["ood_cal", str(r.get("id", f"ood_cal-{i}")), False, r["text"], []])
    for r in loaded["ood_cal_pairs"]:
        is_pos = r["side"] == "positive"
        slot_meta = [r.get("offset"), r.get("slot")] if is_pos else []
        _upd(["ood_cal_pairs", str(r["id"]), is_pos, r["text"], slot_meta])

    sample_suites: list[tuple[str, str, list[corpora.Sample]]] = [
        ("e2_nerel", "e2_nerel", loaded["e2"]["nerel"]),
        ("e2_bsl", "e2_bsl", loaded["e2"]["bsl"]),
        ("e2_sql", "e2_sql", loaded["e2"]["sql"]),
        ("bsl_sql_clean", "bsl_sql_clean", loaded["bsl_sql_clean"]),
        ("e3", "e3", loaded["e3"]),
        ("public88_med", "public88_med", loaded["med"]),
        ("public88_off", "public88_off", loaded["off"]),
        ("public4", "public4", loaded["public4"]),
        ("e4", "e4", loaded["e4"]),
        ("e5", "e5", loaded["e5"]),
        ("e6", "e6", loaded["e6"]),
        ("e7", "e7", loaded["e7"]),
        ("diagonal", "diagonal", loaded["diagonal"]["samples"]),
        ("canary_dev_r7_v2", "canary_dev_r7_v2", loaded["canary_r7_v2"]),
        ("canary_dev_v2", "canary_dev_v2", loaded["canary_dev"]),
        ("canary_audit_v2", "canary_audit_v2", loaded["canary_audit"]),
        ("local_synthetic_lowercase_chat_30", "syn_lowercase_chat", loaded["local_synthetic"]["local_synthetic_lowercase_chat_30"]),
        ("local_synthetic_rf_signs_16", "syn_rf_signs", loaded["local_synthetic"]["local_synthetic_rf_signs_16"]),
    ]
    for suite_key, label, samples in sample_suites:
        for idx, s in enumerate(samples):
            gold_norm = [[int(a), int(b)] for a, b in s.gold]
            _upd([suite_key, s.id or f"{label}-{idx}", bool(s.gold), s.text, gold_norm])
    return h.hexdigest()


def _refit_cal_and_cascade_inputs_manifest(
    *,
    cal_rows_tsv: Path | None = None,
    cascade_val_jsonl: Path | None = None,
    cascade_clean_r4_tsv: Path | None = None,
) -> dict[str, Any]:
    """Hash BOTH Calibration::fit (`rows.tsv`) AND Cascade::fit (`val.jsonl` + `calibration-clean-r4.tsv`) files & loaded contents."""
    p_cal = cal_rows_tsv if cal_rows_tsv is not None else (BROXY_DATA_ROOT / ".broxy/gate2-round45/cal/rows.tsv")
    p_val = cascade_val_jsonl if cascade_val_jsonl is not None else (BROXY_DATA_ROOT / ".broxy/gate2-round3/data1/val.jsonl")
    p_cln = cascade_clean_r4_tsv if cascade_clean_r4_tsv is not None else (WORKTREE_ROOT / "tools/gate2_lab/calibration-clean-r4.tsv")
    refit_paths: list[tuple[str, Path]] = [
        ("cal_rows_tsv", p_cal),
        ("cascade_cal_val_jsonl", p_val),
        ("cascade_cal_clean_r4_tsv", p_cln),
    ]
    files_meta: list[dict[str, str]] = []
    for name, p in refit_paths:
        corpora._check_not_blind_audit(p)
        rp = Path(os.path.realpath(p))
        corpora._check_not_blind_audit(rp)
        files_meta.append({"name": name, "realpath": str(rp), "sha256": sha256_file(rp)})

    h_loaded = hashlib.sha256()
    for y, text in corpora.load_cal_tsv(p_cal):
        h_loaded.update(pack(["cal", bool(y), text]).encode("utf-8"))
        h_loaded.update(b"\n")
    for pos, text in corpora.load_cascade_cal_rows(val_jsonl=p_val, clean_tsv=p_cln):
        h_loaded.update(pack(["cascade", bool(pos), text]).encode("utf-8"))
        h_loaded.update(b"\n")
    loaded_sha = h_loaded.hexdigest()
    obj = {"files_ordered": files_meta, "loaded_refit_content_sha256": loaded_sha}
    return {"manifest": obj, "sha256": _hash_canonical_json(obj)}


def _corpora_and_labels_manifest(loaded: dict[str, Any], expected_registry: dict[str, list[tuple[str, bool]]]) -> dict[str, Any]:
    paths: list[tuple[str, Path]] = [
        ("ood_cal", BROXY_DATA_ROOT / ".broxy/public-ru-ood-v2/ood_cal.jsonl"),
        ("ood_cal_pairs", BROXY_DATA_ROOT / ".broxy/public-ru-ood-v2/ood_cal-pairs.jsonl"),
        ("e2_nerel_tgz", BROXY_DATA_ROOT / ".broxy/gate2-round2/sealed/nerel.tgz"),
        ("e2_manifest", BROXY_DATA_ROOT / ".broxy/gate2-round2/sealed/selection-r2.json"),
        ("e2_strings_os", BROXY_DATA_ROOT / ".broxy/gate2-round2/sealed/strings.os"),
        ("e2_select_sql", BROXY_DATA_ROOT / ".broxy/gate2-round2/sealed/select.sql"),
        ("bsl_sql_clean", BROXY_DATA_ROOT / ".broxy/gate2-round6-cascade/bsl_sql_clean.jsonl"),
        ("e3", BROXY_DATA_ROOT / ".broxy/gate2-round3/names/e3.jsonl"),
        ("public88_med", BROXY_DATA_ROOT / ".broxy/gate2-round3/public/medical.jsonl"),
        ("public88_off", BROXY_DATA_ROOT / ".broxy/gate2-round3/public/offers.jsonl"),
        ("public4", BROXY_DATA_ROOT / ".broxy/gate2-round4/local4/local.jsonl"),
        ("e4", BROXY_DATA_ROOT / ".broxy/gate2-round4/e4/e4.jsonl"),
        ("e4_labels", BROXY_DATA_ROOT / ".broxy/gate2-round45/evidence/e4-labels.json"),
        ("e5", BROXY_DATA_ROOT / ".broxy/gate2-round45/e5/holdout.jsonl"),
        ("e5_labels", BROXY_DATA_ROOT / ".broxy/gate2-round45/evidence/e5-labels.json"),
        ("e6", BROXY_DATA_ROOT / ".broxy/gate2-round5/e6/holdout.jsonl"),
        ("e6_labels", BROXY_DATA_ROOT / ".broxy/gate2-round5/e6/e6-labels.json"),
        ("e7", BROXY_DATA_ROOT / ".broxy/gate2-round5/e7/holdout.jsonl"),
        ("e7_labels", BROXY_DATA_ROOT / ".broxy/gate2-round5/e7/e7-labels.json"),
        ("diagonal_attack_toml", WORKTREE_ROOT / "tools/gate2_lab/attack.toml"),
        ("canary_dev_r7_v2", BROXY_DATA_ROOT / ".broxy/gate2-round7-v2/canary_dev_r7_v2.jsonl"),
        ("canary_dev_v2", BROXY_DATA_ROOT / ".broxy/bench-v2-r2/corpora/canary-dev-v2.jsonl"),
        ("canary_audit_v2_post_train_benchmark", BROXY_DATA_ROOT / ".broxy/bench-v2-r2/corpora/canary-audit-v2.jsonl"),
        ("cal_rows_tsv", BROXY_DATA_ROOT / ".broxy/gate2-round45/cal/rows.tsv"),
        ("cascade_cal_val_jsonl", BROXY_DATA_ROOT / ".broxy/gate2-round3/data1/val.jsonl"),
        ("cascade_cal_clean_r4_tsv", WORKTREE_ROOT / "tools/gate2_lab/calibration-clean-r4.tsv"),
    ]
    files_manifest: list[dict[str, str]] = []
    for name, p in paths:
        corpora._check_not_blind_audit(p)
        rp = Path(os.path.realpath(p))
        corpora._check_not_blind_audit(rp)
        files_manifest.append({"name": name, "realpath": str(rp), "sha256": sha256_file(rp)})
    reg_sha = _hash_canonical_json(expected_registry)
    loaded_content_sha = compute_loaded_content_sha256(loaded)
    refit_inputs = _refit_cal_and_cascade_inputs_manifest()
    combined = {
        "files_ordered": files_manifest,
        "e2_selection_sha256": loaded["e2"]["selection_sha256"],
        "expected_registry_sha256": reg_sha,
        "loaded_content_sha256": loaded_content_sha,
        "refit_cal_and_cascade_inputs_sha256": refit_inputs["sha256"],
    }
    return {
        "manifest": combined,
        "manifest_sha256": _hash_canonical_json(combined),
        "expected_registry_sha256": reg_sha,
        "loaded_content_sha256": loaded_content_sha,
        "refit_inputs_sha256": refit_inputs["sha256"],
    }


def build_phase_contract_key(
    *,
    phase_name: str,
    code_sha: str,
    runtime_sha: str,
    gate2d_sha: str,
    student_hashes: dict[str, str],
    teacher_hashes: dict[str, str],
    cal_cfg_sha: str,
    corpora_manifest_sha: str,
    stage: str,
    no_e2_sealed: bool,
    ort_threads: int,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    key: dict[str, Any] = {
        "contract_version": "phase_contract.v2",
        "phase_name": phase_name,
        "code_manifest_sha256": code_sha,
        "runtime_sha256": runtime_sha,
        "gate2d_sha256": gate2d_sha,
        "student": student_hashes,
        "teacher": teacher_hashes,
        "calibration_config_sha256": cal_cfg_sha,
        "corpora_and_labels_manifest_sha256": corpora_manifest_sha,
        "stage": stage,
        "no_e2_sealed": bool(no_e2_sealed),
        "ort_threads": int(ort_threads),
    }
    if extra:
        key.update(extra)
    return key


def _validate_cached_sweep_phase(data: dict[str, Any], expected_registry: dict[str, list[tuple[str, bool]]], *, label: str) -> None:
    rss_kib = data.get("res", {}).get("daemon_rss_kib")
    require(isinstance(rss_kib, dict), f"cached {label} missing exact daemon_rss_kib")
    enforce_vmhwm_passes_kib([rss_kib.get("VmHWM")], label=f"cached_{label}")
    validate_rows_against_registry(data["rows"], expected_registry, label=f"cached_{label}")


def _validate_cached_latency_phase(data: dict[str, Any]) -> None:
    """Strictly verify all 4 (model, stage) latency entries have EXACTLY 2 KiB passes and consistent max <= 524288 KiB."""
    for who in ("baseline_r4", "candidate"):
        who_obj = data.get(who)
        require(isinstance(who_obj, dict), f"cached_latency missing {who}")
        require(who_obj.get("passes") == 2, f"cached_latency:{who} expected passes==2, got {who_obj.get('passes')!r}")
        stages = who_obj.get("stages")
        require(isinstance(stages, dict), f"cached_latency:{who} missing stages")
        for st in ("precision", "cascade"):
            st_obj = stages.get(st)
            require(isinstance(st_obj, dict), f"cached_latency:{who}:{st} missing stage record")
            vm_stats = enforce_vmhwm_passes_kib(
                st_obj.get("pass_vmhwm_kib"),
                label=f"cached_latency:{who}:{st}",
                limit_kib=MAX_VMHWM_KIB,
                expected_passes=2,
            )
            rec_max = st_obj.get("vmhwm_kib")
            require(
                type(rec_max) is int and rec_max == vm_stats["vmhwm_kib"],
                f"cached_latency:{who}:{st} inconsistent vmhwm_kib={rec_max!r} != max(passes)={vm_stats['vmhwm_kib']}",
            )
            require(
                st_obj.get("vmhwm_limit_kib") == MAX_VMHWM_KIB and st_obj.get("vmhwm_within_limit") is True,
                f"cached_latency:{who}:{st} invalid limit metadata: limit={st_obj.get('vmhwm_limit_kib')!r}, within={st_obj.get('vmhwm_within_limit')!r}",
            )


def _load_phase(path: Path, expected_key: dict[str, Any]) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
        if obj.get("key") == expected_key:
            return obj["data"]
    except Exception:
        return None
    return None


def _save_phase(path: Path, key: dict[str, Any], data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps({"key": key, "data": data}, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def main() -> None:
    require(not __debug__, "eval_wave6c.py MUST be executed under `python3 -OB`!")
    args = parse_args()
    t0 = time.monotonic()

    gate2d_bin = args.gate2d_bin.resolve()
    cand_dir = args.candidate_student_dir.resolve()
    base_dir = args.baseline_student_dir.resolve()
    teacher_dir = args.teacher_dir.resolve()
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    require(gate2d_bin.is_file() and os.access(gate2d_bin, os.X_OK), f"not executable gate2d binary: {gate2d_bin}")
    g2_sha = sha256_file(gate2d_bin)
    rt_sha = sha256_file(RUNTIME_SO)
    require(rt_sha == EXPECTED_RT_SHA, f"libonnxruntime.so SHA mismatch: {rt_sha}")

    frozen_cal, frozen_cas, ref_sha = load_frozen_reference(args.frozen_ref_json)

    code_sha = _code_manifest_sha256()
    base_hashes = _model_dir_hashes(base_dir)
    cand_hashes = _model_dir_hashes(cand_dir)
    teacher_hashes = _model_dir_hashes(teacher_dir)
    frozen_cal_sha = _hash_canonical_json({"calibration": frozen_cal, "cascade": frozen_cas, "frozen_ref_sha256": ref_sha})
    phases_dir = out_dir / "phases"

    print(f"[1/5] Loading frozen corpora (strictly excluding blind audit) | gate2d={gate2d_bin.name} ({g2_sha[:12]}...)", flush=True)
    loaded: dict[str, Any] = {
        "ood_cal": corpora.load_ood_cal(),
        "ood_cal_pairs": corpora.load_ood_cal_pairs(),
        "e2": corpora.load_e2_sealed(),
        "bsl_sql_clean": corpora.load_jsonl_scenarios(BROXY_DATA_ROOT / ".broxy/gate2-round6-cascade/bsl_sql_clean.jsonl"),
        "e3": corpora.load_jsonl_scenarios(BROXY_DATA_ROOT / ".broxy/gate2-round3/names/e3.jsonl"),
        "med": corpora.load_jsonl_scenarios(BROXY_DATA_ROOT / ".broxy/gate2-round3/public/medical.jsonl"),
        "off": corpora.load_jsonl_scenarios(BROXY_DATA_ROOT / ".broxy/gate2-round3/public/offers.jsonl"),
        "public4": corpora.load_jsonl_scenarios(BROXY_DATA_ROOT / ".broxy/gate2-round4/local4/local.jsonl"),
        "e4": corpora.load_jsonl_scenarios(BROXY_DATA_ROOT / ".broxy/gate2-round4/e4/e4.jsonl"),
        "e5": corpora.load_jsonl_scenarios(BROXY_DATA_ROOT / ".broxy/gate2-round45/e5/holdout.jsonl"),
        "e6": corpora.load_jsonl_scenarios(BROXY_DATA_ROOT / ".broxy/gate2-round5/e6/holdout.jsonl"),
        "e7": corpora.load_jsonl_scenarios(BROXY_DATA_ROOT / ".broxy/gate2-round5/e7/holdout.jsonl"),
        "diagonal": corpora.load_diagonal(),
        "canary_r7_v2": corpora.load_jsonl_scenarios(BROXY_DATA_ROOT / ".broxy/gate2-round7-v2/canary_dev_r7_v2.jsonl"),
        "canary_dev": corpora.load_jsonl_scenarios(BROXY_DATA_ROOT / ".broxy/bench-v2-r2/corpora/canary-dev-v2.jsonl"),
        "canary_audit": corpora.load_jsonl_scenarios(BROXY_DATA_ROOT / ".broxy/bench-v2-r2/corpora/canary-audit-v2.jsonl"),
        "local_synthetic": corpora.build_local_synthetic_probe_suites(),
    }
    expected_registry = build_expected_registry(loaded)
    corpora_info = _corpora_and_labels_manifest(loaded, expected_registry)
    corp_sha = corpora_info["manifest_sha256"]

    base_key = build_phase_contract_key(
        phase_name="phase_baseline", code_sha=code_sha, runtime_sha=rt_sha, gate2d_sha=g2_sha,
        student_hashes=base_hashes, teacher_hashes=teacher_hashes, cal_cfg_sha=frozen_cal_sha,
        corpora_manifest_sha=corp_sha, stage="cascade", no_e2_sealed=bool(args.no_e2_sealed), ort_threads=args.ort_threads,
    )
    cand_fr_key = build_phase_contract_key(
        phase_name="phase_cand_frozen", code_sha=code_sha, runtime_sha=rt_sha, gate2d_sha=g2_sha,
        student_hashes=cand_hashes, teacher_hashes=teacher_hashes, cal_cfg_sha=frozen_cal_sha,
        corpora_manifest_sha=corp_sha, stage="cascade", no_e2_sealed=bool(args.no_e2_sealed), ort_threads=args.ort_threads,
    )
    cand_rf_key = build_phase_contract_key(
        phase_name="phase_cand_refit_diagnostic", code_sha=code_sha, runtime_sha=rt_sha, gate2d_sha=g2_sha,
        student_hashes=cand_hashes, teacher_hashes=teacher_hashes, cal_cfg_sha=frozen_cal_sha,
        corpora_manifest_sha=corp_sha, stage="cascade", no_e2_sealed=bool(args.no_e2_sealed), ort_threads=args.ort_threads,
        extra={
            "fit_mode": "diagnostic_legacy_rust_priors",
            "cap": 0.002,
            "refit_inputs_sha256": corpora_info["refit_inputs_sha256"],
        },
    )
    lat_key = build_phase_contract_key(
        phase_name="phase_latency", code_sha=code_sha, runtime_sha=rt_sha, gate2d_sha=g2_sha,
        student_hashes=cand_hashes, teacher_hashes=teacher_hashes, cal_cfg_sha=frozen_cal_sha,
        corpora_manifest_sha=corp_sha, stage="precision+cascade", no_e2_sealed=bool(args.no_e2_sealed), ort_threads=args.ort_threads,
        extra={"baseline_student": base_hashes},
    )

    p_base = _load_phase(phases_dir / "phase_baseline.json", base_key) if args.resume else None
    if p_base is not None:
        print("[2/5] Reusing contract-verified FROZEN R4 baseline phase cache.", flush=True)
        _validate_cached_sweep_phase(p_base, expected_registry, label="phase_baseline")
        base_res, base_rows = p_base["res"], p_base["rows"]
    else:
        print("[2/5] Evaluating FROZEN R4 baseline on local broxy-gate2d...", flush=True)
        base_res, base_rows = eval_live_policy(
            gate2d_bin, base_dir, teacher_dir, "cascade", frozen_cal, frozen_cas, loaded,
            run_e2_sealed_g12=not args.no_e2_sealed,
        )
        validate_rows_against_registry(base_rows, expected_registry, label="baseline_live")
        if args.resume:
            _save_phase(phases_dir / "phase_baseline.json", base_key, {"res": base_res, "rows": base_rows})

    p_cfr = _load_phase(phases_dir / "phase_cand_frozen.json", cand_fr_key) if args.resume else None
    if p_cfr is not None:
        print("[3/5] Reusing contract-verified WAVE 6C CANDIDATE (frozen cal) phase cache.", flush=True)
        _validate_cached_sweep_phase(p_cfr, expected_registry, label="phase_cand_frozen")
        cand_fr_res, cand_fr_rows = p_cfr["res"], p_cfr["rows"]
    else:
        print("[3/5] Evaluating WAVE 6C CANDIDATE under frozen R4 calibration...", flush=True)
        cand_fr_res, cand_fr_rows = eval_live_policy(
            gate2d_bin, cand_dir, teacher_dir, "cascade", frozen_cal, frozen_cas, loaded,
            run_e2_sealed_g12=not args.no_e2_sealed,
        )
        validate_rows_against_registry(cand_fr_rows, expected_registry, label="candidate_frozen_live")
        if args.resume:
            _save_phase(phases_dir / "phase_cand_frozen.json", cand_fr_key, {"res": cand_fr_res, "rows": cand_fr_rows})

    report: dict[str, Any] = {
        "schema_version": "eval_wave6c.v2",
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "provenance": {
            "candidate_status": args.candidate_status,
            "code_manifest_sha256": code_sha,
            "corpora_and_labels_manifest_sha256": corp_sha,
            "expected_registry_sha256": corpora_info["expected_registry_sha256"],
            "loaded_content_sha256": corpora_info["loaded_content_sha256"],
            "refit_inputs_sha256": corpora_info["refit_inputs_sha256"],
            "corpora_manifest": corpora_info["manifest"]["files_ordered"],
            "frozen_ref_json": str(args.frozen_ref_json.resolve()),
            "frozen_ref_sha256": ref_sha,
            "gate2d_bin": str(gate2d_bin),
            "gate2d_sha256": g2_sha,
            "runtime_so": str(RUNTIME_SO),
            "runtime_sha256": rt_sha,
            "baseline_student_dir": str(base_dir),
            "baseline_student_sha256": base_hashes["model_sha256"],
            "baseline_student_policy_sha256": base_hashes["policy_sha256"],
            "baseline_student_tokenizer_sha256": base_hashes["tokenizer_sha256"],
            "baseline_student_mib": round((base_dir / "model.onnx").stat().st_size / (1024 * 1024), 3),
            "candidate_student_dir": str(cand_dir),
            "candidate_student_sha256": cand_hashes["model_sha256"],
            "candidate_student_policy_sha256": cand_hashes["policy_sha256"],
            "candidate_student_tokenizer_sha256": cand_hashes["tokenizer_sha256"],
            "candidate_student_mib": round((cand_dir / "model.onnx").stat().st_size / (1024 * 1024), 3),
            "teacher_dir": str(teacher_dir),
            "teacher_sha256": teacher_hashes["model_sha256"],
            "teacher_policy_sha256": teacher_hashes["policy_sha256"],
            "teacher_tokenizer_sha256": teacher_hashes["tokenizer_sha256"],
            "e2_selection_sha256": loaded["e2"]["selection_sha256"],
            "resume_enabled": bool(args.resume),
            "refit_diagnostic_note": REFIT_DIAGNOSTIC_NOTE,
        },
        "baseline_r4": {"frozen_r4_policy": {"cascade": base_res}},
        "candidate": {"frozen_r4_policy": {"cascade": cand_fr_res}},
    }

    row_diffs_frozen = compute_row_diffs(base_rows, cand_fr_rows, expected_registry=expected_registry)
    row_diffs_all: dict[str, Any] = {"frozen_r4_cal_vs_baseline": row_diffs_frozen}

    if args.fit_calibration:
        p_crf = _load_phase(phases_dir / "phase_cand_refit.json", cand_rf_key) if args.resume else None
        if p_crf is not None:
            print("[4/5] Reusing contract-verified diagnostic refit calibration & candidate phase cache.", flush=True)
            _validate_cached_sweep_phase(p_crf, expected_registry, label="phase_cand_refit")
            fit_out, cand_rf_res, cand_rf_rows = p_crf["fit_out"], p_crf["res"], p_crf["rows"]
        else:
            print("[4/5] Diagnostic refit (legacy Rust priors, fresh teacher scoring, no cache reuse)...", flush=True)
            fit_out = refit_calibration_and_cascade(
                cand_dir, teacher_dir, ort_threads=args.ort_threads, cap=0.002,
                teacher_cache_path=None,
            )
            fit_out["diagnostic_only"] = True
            fit_out["diagnostic_note"] = REFIT_DIAGNOSTIC_NOTE
            ref_cal = fit_out["coefficients"]
            ref_cas = fit_out["cascade_fit"]["config"]
            cand_rf_res, cand_rf_rows = eval_live_policy(
                gate2d_bin, cand_dir, teacher_dir, "cascade", ref_cal, ref_cas, loaded,
                run_e2_sealed_g12=not args.no_e2_sealed,
            )
            validate_rows_against_registry(cand_rf_rows, expected_registry, label="candidate_refit_live")
            fit_out["drift_alarms_vs_frozen_r4_current"] = rust_priors.compute_drift_alarms(
                ref_cal, frozen_cal, doctor_ok=bool(cand_rf_res["doctor_ok"])
            )
            if REF_EVAL_V2_JSON.is_file():
                ref_v2 = json.loads(REF_EVAL_V2_JSON.read_text(encoding="utf-8"))
                fit_out["drift_alarms_vs_eval_v2_baseline"] = rust_priors.compute_drift_alarms(
                    ref_cal, ref_v2["coefficients"], doctor_ok=bool(cand_rf_res["doctor_ok"])
                )
            if args.resume:
                _save_phase(
                    phases_dir / "phase_cand_refit.json",
                    cand_rf_key,
                    {"fit_out": fit_out, "res": cand_rf_res, "rows": cand_rf_rows},
                )
        report["candidate"]["refitted_policy"] = {
            "diagnostic_only": True,
            "diagnostic_note": REFIT_DIAGNOSTIC_NOTE,
            "cascade": cand_rf_res,
        }
        report["candidate"]["refit_calibration"] = fit_out
        row_diffs_all["refitted_cal_vs_baseline_diagnostic"] = compute_row_diffs(
            base_rows, cand_rf_rows, expected_registry=expected_registry
        )
    else:
        print("[4/5] Skipping --fit-calibration (frozen-only mode).", flush=True)

    if args.run_latency_bench:
        p_lat = _load_phase(phases_dir / "phase_latency.json", lat_key) if args.resume else None
        if p_lat is not None:
            print("[5/5] Reusing contract-verified latency & VmHWM phase cache.", flush=True)
            _validate_cached_latency_phase(p_lat)
            report["latency_rss_comparison"] = p_lat
        else:
            print("[5/5] Running isolated 2-pass mirrored 120-doc latency & exact-KiB VmHWM comparison...", flush=True)
            lat_base = run_isolated_latency_bench(
                gate2d_bin, base_dir, teacher_dir, frozen_cal, frozen_cas, loaded["ood_cal"], loaded["ood_cal_pairs"]
            )
            lat_cand = run_isolated_latency_bench(
                gate2d_bin, cand_dir, teacher_dir, frozen_cal, frozen_cas, loaded["ood_cal"], loaded["ood_cal_pairs"]
            )
            lat_obj = {"baseline_r4": lat_base, "candidate": lat_cand}
            _validate_cached_latency_phase(lat_obj)
            if args.resume:
                _save_phase(phases_dir / "phase_latency.json", lat_key, lat_obj)
            report["latency_rss_comparison"] = lat_obj
    else:
        print("[5/5] Skipping --run-latency-bench.", flush=True)

    report["total_wall_s"] = round(time.monotonic() - t0, 2)
    report["row_diff_summary_frozen_cal"] = {
        suite: {
            "fixed_pos": d["fixed_pos_count"],
            "regressed_pos": d["regressed_pos_count"],
            "fixed_clean": d["fixed_clean_count"],
            "regressed_clean": d["regressed_clean_count"],
            "route_changes": d["route_changes"],
        }
        for suite, d in row_diffs_frozen.items()
    }

    (out_dir / "comparison_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (out_dir / "row_diffs.json").write_text(
        json.dumps(row_diffs_all, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    md_text = format_comparison_md(report)
    (out_dir / "COMPARISON.md").write_text(md_text, encoding="utf-8")
    print(f"\n[DONE] Saved evaluation outputs under {out_dir} in {report['total_wall_s']}s", flush=True)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Fully standalone offline unit, invariant & negative self-test suite for Track 6C.

Guarantees:
- Zero AST `assert` statements (safe under `python3 -OB`).
- Zero dependencies on the original data checkout,
  external datasets, already-paid ledger/records, API keys, paid transport, or network.
- Actively isolates `BROXY_DATA_ROOT` and canonical/external default paths to a guaranteed-
  nonexistent directory during execution to prove self-containment.
- Zero reads of `ood_audit*` or `.broxy/ood-exam-v3/`.
"""
from __future__ import annotations

import ast
import datetime as dt
import hashlib
import json
import shutil
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

THIS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(THIS_DIR))

import corpora_6c as corp  # noqa: E402
import eval_republic_6c as republic  # noqa: E402
import eval_wave6c as ev  # noqa: E402
import export_v7c_6c as exp  # noqa: E402
import gen_triplets_6c as gen  # noqa: E402
import paths_6c as paths  # noqa: E402


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def _expect_error(fn, expected_substr: str, label: str) -> None:
    try:
        fn()
    except (ValueError, RuntimeError) as exc:
        if expected_substr not in str(exc):
            raise ValueError(f"{label}: expected {expected_substr!r} in {str(exc)!r}") from exc
        return
    raise ValueError(f"{label}: expected error containing {expected_substr!r} but succeeded!")


def _syn_ref(body: str) -> str:
    return "{{" + "ref:" + body + "}}"


@contextmanager
def _isolated_no_external_clone_env(missing_root: Path):
    """Temporarily point all root-clone/paid-ledger module defaults to a nonexistent dir."""
    saved: list[tuple[object, str, object]] = []
    targets = (
        (gen, "BROXY_DATA_ROOT", missing_root / "broxy_clone"),
        (gen, "TRAIN_SEEDS_PATH", missing_root / "broxy_clone/train_seeds.jsonl"),
        (gen, "MINIMIZED_FAILURES_PATH", missing_root / "broxy_clone/minimized_failures.jsonl"),
        (gen, "CANONICAL_CAMPAIGN_DIR", missing_root / "paid_campaign_disabled"),
        (gen, "CANONICAL_ACCEPTED_TRIPLETS_PATH", missing_root / "paid_campaign_disabled/triplets_accepted.jsonl"),
        (gen, "SMALL_CFG_DIR", missing_root / "broxy_clone/small-input"),
        (gen, "V3_TEACHER_ONNX", missing_root / "broxy_clone/v3/model.onnx"),
        (ev, "BROXY_DATA_ROOT", missing_root / "broxy_clone"),
        (ev, "RUNTIME_SO", missing_root / "broxy_clone/libonnxruntime.so"),
        (ev, "FROZEN_R4_STUDENT_DIR", missing_root / "broxy_clone/student"),
        (ev, "FROZEN_R4_TEACHER_DIR", missing_root / "broxy_clone/teacher"),
        (ev, "REF_EVAL_V2_JSON", missing_root / "broxy_clone/ref_eval.json"),
        (corp, "BROXY_DATA_ROOT", missing_root / "broxy_clone"),
        (corp, "OOD_DIR", missing_root / "broxy_clone/ood"),
        (exp, "BROXY_DATA_ROOT", missing_root / "broxy_clone"),
        (exp, "SMALL_CFG_DIR", missing_root / "broxy_clone/small-input"),
    )
    for mod, attr, val in targets:
        saved.append((mod, attr, getattr(mod, attr)))
        setattr(mod, attr, val)
    try:
        yield
    finally:
        for mod, attr, old_val in saved:
            setattr(mod, attr, old_val)


def test_1_ast_prompt_and_open_allowlist_purity() -> dict:
    require(paths.data_root(None) == THIS_DIR.parents[2], "data root must default to the checkout")
    require(paths.data_root("/synthetic") == Path("/synthetic"), "data root override ignored")
    _expect_error(lambda: paths.data_root("relative"), "absolute", "ambiguous data root")
    _expect_error(lambda: paths.data_root("/synthetic/ood_audit"), "FORBIDDEN", "closed data root")
    py_files = sorted(THIS_DIR.glob("*.py"))
    require(len(py_files) >= 6, f"expected >=6 python modules in wave6_ml, got {len(py_files)}")
    for pf in py_files:
        tree = ast.parse(pf.read_text(encoding="utf-8"), filename=str(pf))
        asserts = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        require(not asserts, f"AST assert forbidden in {pf.name} at lines {asserts}")

    sha = gen.sha256_file(gen.PROMPT_PATH)
    require(sha == gen.APPROVED_PROMPT_6C_SHA256, f"prompt sha mismatch: {sha}")

    # Verify gen_triplets_6c has ZERO dependency on check_invariants_r7 / default_protected_specs
    # and ZERO subprocess paid transport execution!
    gen_src = (THIS_DIR / "gen_triplets_6c.py").read_text(encoding="utf-8")
    require("check_invariants_r7" not in gen_src, "gen_triplets_6c must not import check_invariants_r7")
    require("default_protected_specs" not in gen_src, "gen_triplets_6c must not use default_protected_specs")
    require("subprocess.run" not in gen_src, "closed paid campaign must not execute transport subprocesses")

    # Explicit open allowlist construction is pure path assembly (zero disk reads) and excludes closed paths
    specs = gen.build_open_decontamination_allowlist(broxy_root=Path("/synthetic_open_root"))
    spec_paths = [str(sp.path) for sp in specs]
    for sp_s in spec_paths:
        require(not gen.FORBIDDEN_CLOSED_PATH_RE.search(sp_s), f"forbidden closed path in open allowlist: {sp_s}")
        require("public4/controls.jsonl" not in sp_s, f"obsolete public4/controls.jsonl in allowlist: {sp_s}")
        require("/bench-v2/" not in sp_s, f"obsolete bench-v2/ in allowlist: {sp_s}")
    require(any("local4/local.jsonl" in s for s in spec_paths), "missing actual eval local4/local.jsonl in allowlist")
    require(any("bench-v2-r2/corpora/canary-dev-v2.jsonl" in s for s in spec_paths), "missing bench-v2-r2 canary-dev in allowlist")
    return {
        "py_files_checked": len(py_files),
        "ast_asserts": 0,
        "prompt_sha_verified": True,
        "open_allowlist_count": len(specs),
        "zero_closed_in_allowlist": True,
        "zero_transport_subprocess": True,
    }


def _write_marker_v1(cdir: Path, jid: int, digest: str) -> None:
    mdir = cdir / "markers"
    mdir.mkdir(parents=True, exist_ok=True)
    (mdir / f"{jid:04d}.sent").write_text(digest + "\n", encoding="utf-8")


def _write_marker_v2(cdir: Path, jid: int, digest: str, reserved_peak_nusd: int) -> None:
    mdir = cdir / "markers"
    mdir.mkdir(parents=True, exist_ok=True)
    (mdir / f"{jid:04d}.sent").write_text(
        json.dumps({
            "schema": "sent_marker.v2",
            "job_id": jid,
            "request_sha256": digest,
            "reserved_peak_nusd": reserved_peak_nusd,
            "max_tokens": gen.MAX_TOKENS_PER_CALL,
        }) + "\n",
        encoding="utf-8",
    )


def _write_ledger(cdir: Path, rows: list[dict]) -> None:
    cdir.mkdir(parents=True, exist_ok=True)
    (cdir / "ledger.jsonl").write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
        encoding="utf-8",
    )


def test_2_closed_campaign_exact_nusd_and_ledger_integrity() -> dict:
    sat = dt.datetime(2026, 12, 26, 7, 30, tzinfo=dt.timezone.utc)
    tue_peak = dt.datetime(2026, 12, 29, 7, 30, tzinfo=dt.timezone.utc)
    tue_off = dt.datetime(2026, 12, 29, 12, 30, tzinfo=dt.timezone.utc)
    require(not gen.is_peak_utc(sat), "Saturday UTC must be off-peak")
    require(gen.is_peak_utc(tue_peak), "Tuesday 07:30 UTC must be peak")
    require(not gen.is_peak_utc(tue_off), "Tuesday 12:30 UTC must be off-peak")

    usage = {"prompt_tokens": 1200, "prompt_cache_hit_tokens": 1000, "prompt_cache_miss_tokens": 200, "completion_tokens": 1000}
    c_off_n = gen.compute_cost_nusd(usage, peak=False)
    c_pk_n = gen.compute_cost_nusd(usage, peak=True)
    require(c_off_n == 1000 * 3 + 200 * 150 + 1000 * 600, f"bad offpeak nUSD: {c_off_n}")
    require(c_pk_n == 2 * c_off_n, f"peak nUSD must be exact 2x offpeak: {c_pk_n} vs {c_off_n}")

    # 2a. Closed paid campaign refuses generate/pilot/execute_job/reserve without touching transport!
    require(gen.PAID_CAMPAIGN_CLOSED is True, "paid campaign must be closed")
    _expect_error(lambda: gen.enforce_mode_policy("generate"), "CLOSED", "close_mode_generate")
    _expect_error(lambda: gen.enforce_mode_policy("pilot"), "CLOSED", "close_mode_pilot")
    _expect_error(
        lambda: gen.reserve_upper_bound_peak_nusd(b"{}", gen.MAX_TOKENS_PER_CALL),
        "CLOSED",
        "refuse_unprovable_reserve_for_paid_send",
    )

    with tempfile.TemporaryDirectory(prefix="w6c_test_budget_") as td:
        root = Path(td)
        d0 = hashlib.sha256(b"payload-0").hexdigest()
        d1 = hashlib.sha256(b"payload-1").hexdigest()
        d2 = hashlib.sha256(b"payload-2").hexdigest()
        d3 = hashlib.sha256(b"payload-3").hexdigest()

        # 2b. Exact integer nano-USD pre-rounding $1.00 ceiling enforcement!
        _expect_error(
            lambda: gen.DurableBudgetRunner(root / "o1", campaign_dir=root / "c1", hard_cap_nusd=gen.HARD_CEILING_NUSD + 1),
            "exceeds $1.00",
            "hard_cap_nusd_over_1usd_by_1_nusd",
        )
        ok_exact_1usd = gen.DurableBudgetRunner(root / "o1", campaign_dir=root / "c1", hard_cap_nusd=gen.HARD_CEILING_NUSD)
        require(ok_exact_1usd.hard_cap_nusd == 1_000_000_000, "exact $1.00 nUSD must be allowed")
        _expect_error(
            lambda: ok_exact_1usd.execute_job({}, "", {}, root / "nonexistent_transport.sh"),
            "CLOSED",
            "execute_job_closed_no_transport",
        )

        # 2c. Legacy float rounding inaccuracy -> MUST recompute exact integer nUSD from verified usage!
        # Construct synthetic 2-row campaign whose total tokens equal (305280 hit, 256511 miss, 383803 comp)
        # while deliberately injecting drifted legacy `actual_peak_usd` / `actual_tier_usd` floats!
        c_leg = root / "camp_legacy_rounding"
        _write_marker_v1(c_leg, 0, d0)
        _write_marker_v1(c_leg, 1, d1)
        _write_ledger(
            c_leg,
            [
                {
                    "job_id": 0,
                    "request_sha256": d0,
                    "status": "ok",
                    "tier_at_call": "offpeak",
                    "reserved_peak_usd": 0.300000,
                    "actual_peak_usd": 0.250001,  # Deliberately drifted float!
                    "actual_tier_usd": 0.125005,  # Deliberately drifted float!
                    "accepted_count": 8,
                    "stratum": "regional_clean",
                    "usage": {
                        "prompt_tokens": 250000,
                        "prompt_cache_hit_tokens": 150000,
                        "prompt_cache_miss_tokens": 100000,
                        "completion_tokens": 180000,
                    },
                },
                {
                    "job_id": 1,
                    "request_sha256": d1,
                    "status": "ok",
                    "tier_at_call": "offpeak",
                    "reserved_peak_usd": 0.400000,
                    "actual_peak_usd": 0.289350,  # Sum = 0.539351 (+2420 nUSD drift vs exact!)
                    "actual_tier_usd": 0.144677,  # Sum = 0.269682 (+7710 nUSD drift vs exact!)
                    "accepted_count": 8,
                    "stratum": "icd10_plus_ref",
                    "usage": {
                        "prompt_tokens": 311791,
                        "prompt_cache_hit_tokens": 155280,
                        "prompt_cache_miss_tokens": 156511,
                        "completion_tokens": 203803,
                    },
                },
            ],
        )
        aud = gen.audit_campaign_ledger_readonly(c_leg)
        require(aud["settled_peak_nusd"] == 539_348_580, f"bad exact peak nUSD: {aud['settled_peak_nusd']}")
        require(aud["settled_offpeak_nusd"] == 269_674_290, f"bad exact offpeak nUSD: {aud['settled_offpeak_nusd']}")
        require(aud["settled_tier_nusd"] == 269_674_290, f"bad exact tier nUSD: {aud['settled_tier_nusd']}")
        require(aud["legacy_float_peak_sum_drift_nusd"] == 2420, f"expected +2420 drift: {aud}")
        require(not (c_leg / "budget_summary.json").exists(), "read-only audit must not write budget_summary.json")

        # 2d. Different --out-dir sharing the SAME canonical campaign_dir cannot bypass spend or job/digest registry!
        r_out_a = gen.DurableBudgetRunner(root / "derived_dir_a", campaign_dir=c_leg, require_ledger=True)
        r_out_b = gen.DurableBudgetRunner(root / "derived_dir_b", campaign_dir=c_leg, require_ledger=True)
        require(
            r_out_a.total_committed_peak_nusd() == r_out_b.total_committed_peak_nusd() == 539_348_580,
            "different out_dir must share identical canonical campaign totals",
        )
        require(r_out_a.completed_jobs == r_out_b.completed_jobs == {0, 1}, "completed_jobs diverged across out_dir")
        # Same job_id + same digest -> already_done_or_marked
        require(r_out_b.check_job_identity_and_budget(0, d0, 3_500_000) == "already_done_or_marked", "expected already_done")
        # Same job_id + DIFFERENT digest -> FAIL CLOSED!
        _expect_error(
            lambda: r_out_b.check_job_identity_and_budget(0, d2, 3_500_000),
            "payload digest mismatch for existing job_id=0",
            "same_job_id_different_digest_rejected",
        )
        # NEW job_id + SAME digest -> FAIL CLOSED!
        _expect_error(
            lambda: r_out_b.check_job_identity_and_budget(99, d0, 3_500_000),
            "duplicate request_sha256",
            "new_job_id_same_digest_rejected",
        )
        # Budget cap hit under shared registry -> budget_cap_reached!
        r_tight = gen.DurableBudgetRunner(root / "derived_tight", campaign_dir=c_leg, hard_cap_nusd=540_000_000, require_ledger=True)
        require(r_tight.check_job_identity_and_budget(2, d2, 1_000_000) == "budget_cap_reached", "cap check failed")

        # 2e. Concurrent launch lock (`fcntl.flock`) refuses second holder!
        def _acquire_second_lock() -> None:
            with r_out_b.exclusive_campaign_lock():
                pass

        with r_out_a.exclusive_campaign_lock():
            _expect_error(
                _acquire_second_lock,
                "concurrent campaign launch refused",
                "concurrent_launch_flock_rejected",
            )

        # 2f. Missing or empty ledger.jsonl -> FAIL CLOSED (cannot reset spend via deleted/empty ledger or default dir)!
        _expect_error(
            lambda: gen.DurableBudgetRunner(root / "o_default_canon"),
            "missing or empty ledger.jsonl",
            "default_canonical_dir_missing_ledger_rejected",
        )
        c_empty_req = root / "camp_empty_req"
        c_empty_req.mkdir()
        _expect_error(
            lambda: gen.DurableBudgetRunner(root / "o_req", campaign_dir=c_empty_req, require_ledger=True),
            "missing or empty ledger.jsonl",
            "require_ledger_empty_dir_rejected",
        )
        c_missing = root / "camp_missing_ledger"
        _write_marker_v1(c_missing, 0, d0)
        _expect_error(
            lambda: gen.DurableBudgetRunner(root / "o_miss", campaign_dir=c_missing),
            "missing or empty ledger.jsonl",
            "missing_ledger_with_markers_rejected",
        )
        (c_missing / "ledger.jsonl").write_text("", encoding="utf-8")
        _expect_error(
            lambda: gen.DurableBudgetRunner(root / "o_empty", campaign_dir=c_missing),
            "missing or empty ledger.jsonl",
            "empty_ledger_with_markers_rejected",
        )
        c_sibling = root / "camp_sibling_only"
        c_sibling.mkdir()
        (c_sibling / "triplets_accepted.jsonl").write_text("{}\n", encoding="utf-8")
        _expect_error(
            lambda: gen.DurableBudgetRunner(root / "o_sib", campaign_dir=c_sibling),
            "missing or empty ledger.jsonl",
            "missing_ledger_with_accepted_triplets_rejected",
        )

        # 2g. Marker-vs-ledger digest mismatch, duplicate job_id, duplicate digest in ledger -> ALL FAIL CLOSED!
        c_mm = root / "camp_marker_mismatch"
        _write_marker_v1(c_mm, 0, d1)
        _write_ledger(c_mm, [{
            "job_id": 0, "request_sha256": d0, "status": "ok", "tier_at_call": "offpeak",
            "reserved_peak_nusd": 3_500_000, "accepted_count": 1,
            "usage": {"prompt_tokens": 100, "prompt_cache_hit_tokens": 0, "prompt_cache_miss_tokens": 100, "completion_tokens": 50},
        }])
        _expect_error(
            lambda: gen.audit_campaign_ledger_readonly(c_mm),
            "marker/ledger request_sha256 mismatch",
            "marker_vs_ledger_digest_mismatch",
        )

        c_dup_d = root / "camp_dup_digest"
        _write_marker_v1(c_dup_d, 0, d0)
        _write_marker_v1(c_dup_d, 1, d0)
        _write_ledger(c_dup_d, [
            {"job_id": 0, "request_sha256": d0, "status": "http_err_500", "tier_at_call": "offpeak", "reserved_peak_nusd": 3_500_000},
            {"job_id": 1, "request_sha256": d0, "status": "http_err_500", "tier_at_call": "offpeak", "reserved_peak_nusd": 3_500_000},
        ])
        _expect_error(
            lambda: gen.audit_campaign_ledger_readonly(c_dup_d),
            "duplicate request_sha256",
            "ledger_duplicate_digest_rejected",
        )

        # 2h. Incomplete usage (EVEN WITH legacy status=="ok"!) AND overrun above original reserve retained after restart!
        c_inc_over = root / "camp_incomplete_and_overrun"
        d4 = hashlib.sha256(b"payload-4").hexdigest()
        # Job 0: legacy status=="ok" but INCOMPLETE usage (missing completion_tokens) -> MUST hold full reserve 3_500_000!
        # Job 1: status=="incomplete_usage_reserved", reserve=3_000_000, partial usage -> 5_100_000 > known_actual 4_200_000 > reserve!
        # Job 2: status=="ok" with verified complete usage exceeding initial reserve (reserve=3_000_000, actual exact=4_950_000)!
        # Job 3: status=="incomplete_usage_reserved", reserve=3_000_000, empty usage={}, actual_peak_nusd=4_400_000 > reserve!
        # Job 4: orphan sent_marker.v2 with reserve=3_456_789!
        _write_marker_v2(c_inc_over, 0, d0, 3_500_000)
        _write_marker_v2(c_inc_over, 1, d1, 3_000_000)
        _write_marker_v2(c_inc_over, 2, d2, 3_000_000)
        _write_marker_v2(c_inc_over, 3, d3, 3_000_000)
        _write_marker_v2(c_inc_over, 4, d4, 3_456_789)
        _write_ledger(c_inc_over, [
            {
                "job_id": 0,
                "request_sha256": d0,
                "status": "ok",  # Legacy "ok" with incomplete usage!
                "tier_at_call": "offpeak",
                "reserved_peak_nusd": 3_500_000,
                "accepted_count": 8,
                "usage": {"prompt_tokens": 500},  # Missing completion_tokens!
            },
            {
                "job_id": 1,
                "request_sha256": d1,
                "status": "incomplete_usage_reserved",
                "usage_complete": False,
                "tier_at_call": "peak",
                "reserved_peak_nusd": 3_000_000,
                "actual_peak_nusd": 4_200_000,
                "usage": {"prompt_tokens": 1000, "prompt_cache_hit_tokens": 0, "completion_tokens": 4000},  # partial = 1000*300 + 4000*1200 = 5_100_000!
            },
            {
                "job_id": 2,
                "request_sha256": d2,
                "status": "ok",
                "tier_at_call": "peak",
                "reserved_peak_nusd": 3_000_000,
                "accepted_count": 8,
                "usage": {"prompt_tokens": 500, "prompt_cache_hit_tokens": 0, "prompt_cache_miss_tokens": 500, "completion_tokens": 4000},  # exact = 500*300 + 4000*1200 = 4_950_000 > reserve!
            },
            {
                "job_id": 3,
                "request_sha256": d3,
                "status": "incomplete_usage_reserved",
                "usage_complete": False,
                "tier_at_call": "offpeak",
                "reserved_peak_nusd": 3_000_000,
                "actual_peak_nusd": 4_400_000,
                "usage": {},
            },
        ])
        r_load1 = gen.DurableBudgetRunner(root / "o_r1", campaign_dir=c_inc_over, require_ledger=True)
        r_load2 = gen.DurableBudgetRunner(root / "o_r2", campaign_dir=c_inc_over, require_ledger=True)
        aud_io = gen.audit_campaign_ledger_readonly(c_inc_over)

        exp_settled_peak = 4_950_000
        exp_failed_peak = 3_500_000 + 5_100_000 + 4_400_000 + 3_456_789  # Job0 + Job1 overrun + Job3 known_actual overrun + Job4 orphan v2!
        exp_total_peak = exp_settled_peak + exp_failed_peak
        require(aud_io["incomplete_ok_records"] == 1, f"expected 1 incomplete_ok_record: {aud_io}")
        require(aud_io["overrun_above_reserve_records"] == 3, f"expected 3 overrun records: {aud_io}")
        require(r_load1.settled_peak_nusd == exp_settled_peak, f"settled mismatch: {r_load1.settled_peak_nusd} != {exp_settled_peak}")
        require(r_load1.committed_failed_peak_nusd == exp_failed_peak, f"failed mismatch: {r_load1.committed_failed_peak_nusd} != {exp_failed_peak}")
        require(r_load1.total_committed_peak_nusd() == exp_total_peak, f"total mismatch: {r_load1.total_committed_peak_nusd()} != {exp_total_peak}")
        # Reload idempotency: accounting unchanged across restarts!
        require(
            (r_load1.settled_peak_nusd, r_load1.settled_tier_nusd, r_load1.committed_failed_peak_nusd, r_load1.completed_jobs, r_load1.job_to_digest)
            == (r_load2.settled_peak_nusd, r_load2.settled_tier_nusd, r_load2.committed_failed_peak_nusd, r_load2.completed_jobs, r_load2.job_to_digest),
            "accounting drifted across restart/reload",
        )
        require(r_load1.total_committed_peak_nusd() == aud_io["total_worst_case_peak_nusd"], "runner vs readonly audit mismatch")

        # A prompt total without cache counters is an estimate, even on a successful job.
        no_split = root / "camp_no_cache_split"
        _write_marker_v2(no_split, 0, d0, 3_500_000)
        _write_ledger(no_split, [{
            "job_id": 0, "request_sha256": d0, "status": "ok", "tier_at_call": "offpeak",
            "reserved_peak_nusd": 3_500_000, "usage": {"prompt_tokens": 500, "completion_tokens": 100},
        }])
        reloaded = gen.audit_campaign_ledger_readonly(no_split)
        require(reloaded["incomplete_ok_records"] == 1, "missing cache counters accepted as exact")
        require(reloaded["total_worst_case_peak_nusd"] == 3_500_000, "missing cache counters released reserve")

        # Legacy "ok" with incomplete usage AND missing reserve -> FAIL CLOSED!
        c_amb_ok = root / "camp_amb_ok"
        _write_marker_v1(c_amb_ok, 0, d0)
        _write_ledger(c_amb_ok, [{
            "job_id": 0, "request_sha256": d0, "status": "ok", "tier_at_call": "offpeak",
            "usage": {"prompt_tokens": 500},
        }])
        _expect_error(
            lambda: gen.audit_campaign_ledger_readonly(c_amb_ok),
            "ambiguous ledger record",
            "incomplete_ok_missing_reserve_fails_closed",
        )

        # Ambiguous legacy orphan marker fails closed under strict_markers=True!
        c_amb_m = root / "camp_amb_marker"
        _write_marker_v1(c_amb_m, 0, d0)
        _write_marker_v1(c_amb_m, 1, d1)
        _write_ledger(c_amb_m, [{
            "job_id": 0, "request_sha256": d0, "status": "http_err_500", "tier_at_call": "offpeak",
            "reserved_peak_nusd": 3_500_000,
        }])
        _expect_error(
            lambda: gen.DurableBudgetRunner(root / "o_amb", campaign_dir=c_amb_m, strict_markers=True),
            "ambiguous/legacy orphan marker",
            "reject_ambiguous_legacy_marker",
        )
        r_leg_fb = gen.DurableBudgetRunner(root / "o_amb2", campaign_dir=c_amb_m, strict_markers=False)
        require(
            r_leg_fb.committed_failed_peak_nusd == 3_500_000 + gen.LEGACY_AMBIGUOUS_ORPHAN_UPPER_NUSD and 1 in r_leg_fb.completed_jobs,
            f"legacy fallback must hold conservative upper bound: {r_leg_fb.committed_failed_peak_nusd}",
        )

    # 2i. Pure in-memory parser test (ZERO transport/network): strips reasoning & flags incomplete usage!
    jobs = gen.build_jobs()
    ok_triplets = [
        {
            "p": f"Доставка по заказу № {10 + i}: [X], свяжитесь через 15 минут.",
            "c1": f"В Республике Татарстан маршрут № {10 + i} следует по расписанию каждые 15 минут.",
            "c2": f"Показатель складского учёта № {10 + i} по ГОСТ 7.0.97 обновлён в 14:00.",
        }
        for i in range(8)
    ]
    raw_ok = json.dumps({
        "id": "chatcmpl-inmem",
        "usage": {"prompt_tokens": 700, "prompt_cache_hit_tokens": 500, "prompt_cache_miss_tokens": 200, "completion_tokens": 600},
        "choices": [{"finish_reason": "stop", "message": {
            "reasoning_content": "NEVER_PERSIST",
            "content": json.dumps({"triplets": ok_triplets}, ensure_ascii=False),
        }}],
    }, ensure_ascii=False).encode("utf-8")
    acc, _rej, u_ok, comp_ok, _fr, rc_chars = gen.parse_api_response_in_memory(raw_ok, jobs[0])
    require(len(acc) == 8 and comp_ok is True and rc_chars == len("NEVER_PERSIST"), "in-memory parser ok case failed")
    require("NEVER_PERSIST" not in json.dumps(acc, ensure_ascii=False), "reasoning leaked into rendered triplets")
    require(u_ok["prompt_cache_hit_tokens"] == 500 and u_ok["completion_tokens"] == 600, "usage parse mismatch")

    raw_inc = json.dumps({
        "id": "chatcmpl-inc",
        "usage": {"prompt_tokens": 500},
        "choices": [{"finish_reason": "stop", "message": {"content": '{"triplets":[]}'}}],
    }).encode("utf-8")
    _acc2, _rej2, _u2, comp_inc, _fr2, _rc2 = gen.parse_api_response_in_memory(raw_inc, jobs[0])
    require(comp_inc is False, "incomplete usage must return usage_complete=False")

    return {
        "paid_campaign_closed_enforced": True,
        "exact_nusd_recomputed_from_usage": True,
        "shared_canonical_registry_across_out_dir": True,
        "missing_ledger_and_concurrent_lock_rejected": True,
        "job_id_and_digest_mismatch_rejected": True,
        "incomplete_ok_and_overrun_retained_across_reload": True,
    }


def test_3_outbound_zero_pii_and_honest_provenance() -> dict:
    sys_prompt = gen.PROMPT_PATH.read_text(encoding="utf-8")
    jobs = gen.build_jobs()
    lvals = gen.all_local_slot_values()

    # Strictly synthetic fixtures in $TMPDIR — ZERO reads from root clone!
    with tempfile.TemporaryDirectory(prefix="w6c_test_outbound_") as td:
        tdir = Path(td)
        syn_seeds = tdir / "train_seeds.jsonl"
        syn_min = tdir / "minimized_failures.jsonl"
        syn_seeds.write_text(
            json.dumps({"domain": "medical", "doc_id": "syn-d1", "id": "syn-s1", "text": "Синтетическая запрещённая фраза обучающего корпуса номер семь"}, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        syn_min.write_text(
            json.dumps({
                "original_text": f"Повторный прием {_syn_ref('pii_deadbeef')}: I48.0 фибрилляция предсердий",
                "minimized_text": f"{_syn_ref('pii_deadbeef')} I48.0 фибрилляция предсердий",
                "needle": "фибрилляция предсердий",
            }, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        fgrams, fneedles = gen.load_forbidden_reference_grams(
            train_seeds_path=syn_seeds,
            minimized_failures_path=syn_min,
        )

    allowlist = gen.build_allowlist(
        jobs,
        forbidden_grams=fgrams,
        forbidden_needles=fneedles,
        forbidden_local_values=lvals,
    )
    require(len(allowlist) == 520, f"expected 520 allowlisted frames, got {len(allowlist)}")
    require("doc_id" not in jobs[0] and "triplet_seeds" not in jobs[0], "cyclic train_seeds fields must not be in job provenance")
    require(jobs[0]["template_family"] == f"{jobs[0]['stratum']}:{jobs[0]['sub_family']}", "missing real template_family")

    tr, reason = gen.render_triplet(
        jobs[0],
        0,
        {
            "p": "Доставка по заказу № 14: [X], свяжитесь через 15 минут.",
            "c1": "В Республике Татарстан маршрут № 14 следует по расписанию каждые 15 минут.",
            "c2": "Показатель складского учёта № 14 по ГОСТ 7.0.97 обновлён в 14:00.",
        },
    )
    require(tr is not None and reason == "ok", f"render_triplet failed: {reason}")
    require("doc_id" not in tr and "seed_id" not in tr and "source_family_id" not in tr, "cyclic provenance leaked into triplet")
    require(tr["job_id"] == 0 and tr["frame_id"] == jobs[0]["frame_id"] and tr["origin_kind"] == "synthetic_template_job", "bad honest provenance")

    pl = json.loads(
        gen.make_payload(
            jobs[0], sys_prompt, allowlist,
            forbidden_grams=fgrams, forbidden_needles=fneedles, forbidden_local_values=lvals,
        ).decode("utf-8")
    )
    require(pl["thinking"] == {"type": "disabled"} and pl["model"] == "deepseek-flash", f"bad payload: {pl}")

    _expect_error(
        lambda: gen.validate_outbound_text("Тест [X] +7 (916) 555-44-33", label="test"),
        "Zero-PII violation (phone)",
        "outbound_phone",
    )
    _expect_error(
        lambda: gen.validate_outbound_text(
            "Тест [X] Синтетическая запрещённая фраза обучающего корпуса номер семь",
            label="test",
            forbidden_grams=fgrams,
            forbidden_needles=fneedles,
        ),
        "overlaps forbidden local corpus",
        "outbound_synthetic_seed_copy",
    )
    _expect_error(
        lambda: gen.validate_outbound_text(
            f"Тест [X] Повторный прием {_syn_ref('pii_deadbeef')}: I48.0 фибрилляция предсердий",
            label="test",
            forbidden_grams=fgrams,
            forbidden_needles=fneedles,
        ),
        "violation",
        "outbound_synthetic_minimized_copy",
    )
    return {"allowlisted_frames": len(allowlist), "honest_provenance_ok": True, "synthetic_outbound_guards_ok": True}


def test_4_open_only_decontaminate_negative_full_test() -> dict:
    with tempfile.TemporaryDirectory(prefix="w6c_test_decon_") as td:
        root = Path(td)
        in_dir = root / "in"
        out_dir = root / "out"
        in_dir.mkdir()

        open_corp = in_dir / "open_holdout.jsonl"
        open_corp.write_text(
            json.dumps({"text": "Уникальная фраза открытого набора номер один для проверки пересечения"}, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        open_sha = gen.sha256_file(open_corp)

        for bad_name in ("ood_audit.jsonl", "ood_audit-pairs.jsonl", "canary-audit-v2.jsonl"):
            bad_p = in_dir / bad_name
            bad_p.write_text('{"text":"closed"}\n', encoding="utf-8")
            bad_spec = gen.OpenCorpusSpec("bad", bad_p, "jsonl_text", gen.sha256_file(bad_p), 1)
            _expect_error(
                lambda s=bad_spec: gen.decontaminate_and_audit_triplets(
                    out_dir, input_triplets_path=in_dir / "tr.jsonl", open_specs=(s,),
                    run_v3_clean_check=False, run_tokenizer_check=False,
                ),
                "missing",
                f"before_input_check_{bad_name}",
            )

        def _mk_tr(tid: str, p_txt: str, c1_txt: str, c2_txt: str) -> dict:
            return {
                "triplet_id": tid,
                "stratum": "regional_clean",
                "sub_family": "regional_addr_vs_geo_norm",
                "doc_id": "legacy_cyclic_doc_001",
                "seed_id": "legacy_cyclic_seed_001",
                "source_family_id": "legacy_cyclic_doc_001",
                "p": {"id": f"{tid}-p", "side": "p", "stratum": "regional_clean", "text": p_txt, "gold_spans": [{"kind": "address", "substring": "ул. Новая 5"}], "doc_id": "legacy_cyclic_doc_001"},
                "c1": {"id": f"{tid}-c1", "side": "c1", "stratum": "regional_clean", "text": c1_txt, "gold_spans": [], "doc_id": "legacy_cyclic_doc_001"},
                "c2": {"id": f"{tid}-c2", "side": "c2", "stratum": "regional_clean", "text": c2_txt, "gold_spans": [], "doc_id": "legacy_cyclic_doc_001"},
            }

        src_tr = in_dir / "tr.jsonl"
        tr_list = [
            _mk_tr("w6c-0001-0", "Доставка на ул. Новая 5 выполнена вовремя.", "В Карелии трасса открыта для проезда.", "Стандарт ГОСТ 7.0.97 обновлён весной."),
            _mk_tr("w6c-0001-1", "Доставка на ул. Новая 5: уникальная фраза открытого набора номер один.", "В Алтае погода ясная весь день.", "Регламент склада номер двенадцать утверждён."),
            _mk_tr("w6c-0001-2", "Доставка на ул. Новая 5 выполнена вовремя.", "В Карелии трасса открыта для проезда.", "Стандарт ГОСТ 7.0.97 обновлён весной."),
        ]
        src_tr.write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in tr_list), encoding="utf-8")

        for bad_path in (
            in_dir / "ood_audit.jsonl",
            in_dir / "ood_audit-pairs.jsonl",
            in_dir / "canary-audit-v2.jsonl",
            root / ".broxy/ood-exam-v3/exam.jsonl",
        ):
            bad_spec = gen.OpenCorpusSpec("closed_bad", bad_path, "jsonl_text", "0" * 64, 1)
            _expect_error(
                lambda s=bad_spec: gen.decontaminate_and_audit_triplets(
                    out_dir, input_triplets_path=src_tr, open_specs=(s,),
                    run_v3_clean_check=False, run_tokenizer_check=False,
                ),
                "FORBIDDEN CLOSED/AUDIT PATH",
                f"full_decon_reject_{bad_path.name}",
            )

        sym_link = in_dir / "innocent_alias.jsonl"
        sym_link.symlink_to(in_dir / "ood_audit.jsonl")
        sym_spec = gen.OpenCorpusSpec("sym_bad", sym_link, "jsonl_text", "0" * 64, 1)
        _expect_error(
            lambda: gen.decontaminate_and_audit_triplets(
                out_dir, input_triplets_path=src_tr, open_specs=(sym_spec,),
                run_v3_clean_check=False, run_tokenizer_check=False,
            ),
            "symlink corpus refused",
            "full_decon_reject_symlink_to_audit",
        )

        bad_sha_spec = gen.OpenCorpusSpec("open_bad_sha", open_corp, "jsonl_text", "f" * 64, 1)
        _expect_error(
            lambda: gen.decontaminate_and_audit_triplets(
                out_dir, input_triplets_path=src_tr, open_specs=(bad_sha_spec,),
                run_v3_clean_check=False, run_tokenizer_check=False,
            ),
            "SHA mismatch",
            "full_decon_reject_sha_mismatch",
        )

        _expect_error(
            lambda: gen.verify_open_only_zero_leakage(
                [tr_list[0]["p"]],
                (gen.OpenCorpusSpec("nested_bad", in_dir / "ood_audit.jsonl", "jsonl_text", "0" * 64, 1),),
                frozenset(),
            ),
            "FORBIDDEN CLOSED/AUDIT PATH",
            "nested_verify_reject_closed",
        )

        good_spec = gen.OpenCorpusSpec("open_holdout", open_corp, "jsonl_text", open_sha, 1)
        rep = gen.decontaminate_and_audit_triplets(
            out_dir,
            input_triplets_path=src_tr,
            open_specs=(good_spec,),
            run_v3_clean_check=False,
            run_tokenizer_check=False,
        )
        require(rep["clean_triplets"] == 1, f"expected 1 clean triplet, got {rep}")
        require(rep["drop_counts"] == {"holdout_overlap": 1, "duplicate_text": 1}, f"bad drops: {rep['drop_counts']}")
        require(rep["zero_leakage_verified"]["total_5gram_overlaps"] == 0, "expected 0 post-decon overlaps")

        cleaned = json.loads((out_dir / "triplets_clean.jsonl").read_text(encoding="utf-8").strip())
        require("doc_id" not in cleaned and "source_family_id" not in cleaned, "legacy cyclic doc_id not demoted")
        require("frame_id" not in cleaned, "legacy retag must not fabricate missing frame_id")
        require(cleaned["job_id"] == 1 and cleaned["template_family"] == "regional_clean:regional_addr_vs_geo_norm", f"bad retagged provenance: {cleaned}")

    return {"full_decontaminate_negative_tests_ok": True, "nested_verify_negative_ok": True, "retag_provenance_ok": True}


def test_5_vmhwm_kib_failclosed_registry_and_cache_contract() -> dict:
    _expect_error(lambda: corp._check_not_blind_audit(Path("/tmp/.broxy/ood-exam-v3/exam.jsonl")), "FORBIDDEN BLIND AUDIT PATH", "ood_exam_v3_guard")
    _expect_error(lambda: corp._check_not_blind_audit(Path("/tmp/ood_audit.jsonl")), "FORBIDDEN BLIND AUDIT PATH", "ood_audit_guard")
    probes = corp.build_local_synthetic_probe_suites()
    require(len(probes["local_synthetic_lowercase_chat_30"]) == 30 and len(probes["local_synthetic_rf_signs_16"]) == 16, "bad local probes")

    # 5a. Fail-closed VmHWM exact-KiB gate (must reject empty, None, bool, float, <=0, >524288 KiB!)
    for bad_vals, lbl in (
        ([], "empty"),
        ([480000, None], "none"),
        ([480000, True], "bool"),
        ([480000, 480000.0], "float"),
        ([480000, 0], "zero"),
        ([480000, -10], "negative"),
        ([490000, 512 * 1024 + 1], "over_by_1_kib_pre_rounding"),
    ):
        _expect_error(
            lambda v=bad_vals: ev.enforce_vmhwm_passes_kib(v, label=lbl),
            "VmHWM",
            f"enforce_vmhwm_{lbl}",
        )
    ok_vm = ev.enforce_vmhwm_passes_kib([490000, 512 * 1024], label="exact_512mib")
    require(ok_vm["vmhwm_kib"] == 524288 and ok_vm["pass_vmhwm_kib"] == [490000, 524288] and ok_vm["vmhwm_within_limit"], f"bad ok_vm: {ok_vm}")

    def _mk_lat_entry(passes_list: list[int], rec_max: int | None = None, limit_kib: int = ev.MAX_VMHWM_KIB, within: bool = True) -> dict:
        return {
            "pass_vmhwm_kib": passes_list,
            "vmhwm_kib": max(passes_list) if rec_max is None and passes_list else rec_max,
            "vmhwm_limit_kib": limit_kib,
            "vmhwm_within_limit": within,
        }

    def _mk_lat_payload(cand_cas_entry: dict) -> dict:
        ok_e = _mk_lat_entry([480000, 485000])
        return {
            "baseline_r4": {"passes": 2, "stages": {"precision": dict(ok_e), "cascade": dict(ok_e)}},
            "candidate": {"passes": 2, "stages": {"precision": dict(ok_e), "cascade": cand_cas_entry}},
        }

    ev._validate_cached_latency_phase(_mk_lat_payload(_mk_lat_entry([480000, 490000])))
    _expect_error(
        lambda: ev._validate_cached_latency_phase(_mk_lat_payload(_mk_lat_entry([480000]))),
        "expected exactly 2 VmHWM pass measurements",
        "cached_latency_single_pass_rejected",
    )
    _expect_error(
        lambda: ev._validate_cached_latency_phase(_mk_lat_payload(_mk_lat_entry([480000, 490000], rec_max=480000))),
        "inconsistent vmhwm_kib",
        "cached_latency_contradictory_max_rejected",
    )
    _expect_error(
        lambda: ev._validate_cached_latency_phase(_mk_lat_payload(_mk_lat_entry([480000, 524289], rec_max=524289))),
        "VmHWM limit exceeded",
        "cached_latency_over_limit",
    )
    _expect_error(
        lambda: ev._validate_cached_latency_phase(_mk_lat_payload(_mk_lat_entry([480000, 490000], within=False))),
        "invalid limit metadata",
        "cached_latency_within_false_rejected",
    )

    # 5b. Independent expected (suite, id, pos) registry + compute_row_diffs negative tests!
    exp_reg = {"s1": [("a", True), ("b", False)]}
    base_r = {"s1": [
        {"id": "a", "pos": True, "outcome": "Leak", "verdict": "safe", "route": "S"},
        {"id": "b", "pos": False, "outcome": "Kept", "verdict": "safe", "route": "F"},
    ]}
    cand_r = {"s1": [
        {"id": "a", "pos": True, "outcome": "Protected", "verdict": "sensitive", "route": "A"},
        {"id": "b", "pos": False, "outcome": "Over", "verdict": "sensitive", "route": "A"},
    ]}
    diff = ev.compute_row_diffs(base_r, cand_r, expected_registry=exp_reg)["s1"]
    require(diff["fixed_pos_count"] == 1 and diff["regressed_clean_count"] == 1, f"bad row diff: {diff}")

    _expect_error(lambda: ev.compute_row_diffs(base_r, {}, expected_registry=exp_reg), "suite registry mismatch", "reg_missing_suite")
    _expect_error(lambda: ev.compute_row_diffs(base_r, {"s1": [cand_r["s1"][0]]}, expected_registry=exp_reg), "row count mismatch", "reg_truncated")
    _expect_error(lambda: ev.compute_row_diffs(base_r, {"s1": [cand_r["s1"][1], cand_r["s1"][0]]}, expected_registry=exp_reg), "registry mismatch", "reg_permuted")
    _expect_error(
        lambda: ev.compute_row_diffs(
            base_r,
            {"s1": [{"id": "a", "pos": 1, "outcome": "Protected", "verdict": "sensitive", "route": "A"}, cand_r["s1"][1]]},
            expected_registry=exp_reg,
        ),
        "non-bool pos",
        "reg_non_bool_pos",
    )
    _expect_error(
        lambda: ev.compute_row_diffs({"s1": [base_r["s1"][0], base_r["s1"][0]]}, {"s1": [cand_r["s1"][0], cand_r["s1"][0]]}),
        "duplicate row id",
        "diff_duplicate_id",
    )

    # 5c. `_code_manifest_sha256` MUST include imported `r7/viterbi_r7.py` and change when it changes!
    manifest_labels = [lbl for lbl, _ in ev.CODE_MANIFEST_PATHS]
    require("paths_6c.py" in manifest_labels, "data root configuration missing from code manifest")
    require("r7/viterbi_r7.py" in manifest_labels, f"viterbi_r7.py missing from CODE_MANIFEST_PATHS: {manifest_labels}")

    with tempfile.TemporaryDirectory(prefix="w6c_test_eval_synth_") as td:
        sdir = Path(td)
        vit_copy = sdir / "viterbi_r7.py"
        shutil.copy2(ev.R7_DIR / "viterbi_r7.py", vit_copy)
        patched_entries = tuple((lbl, vit_copy if lbl == "r7/viterbi_r7.py" else p) for lbl, p in ev.CODE_MANIFEST_PATHS)
        cm_orig = ev._code_manifest_sha256(patched_entries)
        require(cm_orig == ev._code_manifest_sha256(), "identical copy of viterbi_r7.py must match live code manifest")
        vit_copy.write_text(vit_copy.read_text(encoding="utf-8") + "\n# synthetic viterbi change\n", encoding="utf-8")
        cm_mut = ev._code_manifest_sha256(patched_entries)
        require(cm_mut != cm_orig, "_code_manifest_sha256 must change when viterbi_r7.py changes")

        # Phase contract key MUST change when policy or viterbi_r7 code manifest SHA changes!
        k1 = ev.build_phase_contract_key(
            phase_name="p", code_sha=cm_orig, runtime_sha="r", gate2d_sha="g",
            student_hashes={"model_sha256": "m", "policy_sha256": "p1", "tokenizer_sha256": "t"},
            teacher_hashes={"model_sha256": "tm", "policy_sha256": "tp", "tokenizer_sha256": "tt"},
            cal_cfg_sha="cal", corpora_manifest_sha="corp1", stage="cascade", no_e2_sealed=False, ort_threads=2,
        )
        k2 = ev.build_phase_contract_key(
            phase_name="p", code_sha=cm_orig, runtime_sha="r", gate2d_sha="g",
            student_hashes={"model_sha256": "m", "policy_sha256": "p2", "tokenizer_sha256": "t"},
            teacher_hashes={"model_sha256": "tm", "policy_sha256": "tp", "tokenizer_sha256": "tt"},
            cal_cfg_sha="cal", corpora_manifest_sha="corp1", stage="cascade", no_e2_sealed=False, ort_threads=2,
        )
        k3 = ev.build_phase_contract_key(
            phase_name="p", code_sha=cm_mut, runtime_sha="r", gate2d_sha="g",
            student_hashes={"model_sha256": "m", "policy_sha256": "p1", "tokenizer_sha256": "t"},
            teacher_hashes={"model_sha256": "tm", "policy_sha256": "tp", "tokenizer_sha256": "tt"},
            cal_cfg_sha="cal", corpora_manifest_sha="corp1", stage="cascade", no_e2_sealed=False, ort_threads=2,
        )
        require(len({ev.pack(k1), ev.pack(k2), ev.pack(k3)}) == 3, "phase contract key must reflect policy and viterbi_r7 changes")

        # 5d. Loaded content SHA MUST change on text OR gold span edits even when (suite, id, pos) stays identical!
        s_orig = corp.Sample(id="r1", text="Текст один", gold=((0, 5),))
        s_text = corp.Sample(id="r1", text="Текст два", gold=((0, 5),))
        s_gold = corp.Sample(id="r1", text="Текст один", gold=((0, 6),))

        def _mk_loaded(sample_e3: corp.Sample) -> dict:
            empty: list[corp.Sample] = []
            return {
                "ood_cal": [],
                "ood_cal_pairs": [],
                "e2": {"nerel": empty, "bsl": empty, "sql": empty, "selection_sha256": "0" * 64},
                "bsl_sql_clean": empty,
                "e3": [sample_e3],
                "med": empty,
                "off": empty,
                "public4": empty,
                "e4": empty,
                "e5": empty,
                "e6": empty,
                "e7": empty,
                "diagonal": {"samples": empty},
                "canary_r7_v2": empty,
                "canary_dev": empty,
                "canary_audit": empty,
                "local_synthetic": {"local_synthetic_lowercase_chat_30": empty, "local_synthetic_rf_signs_16": empty},
            }

        h_orig = ev.compute_loaded_content_sha256(_mk_loaded(s_orig))
        h_text = ev.compute_loaded_content_sha256(_mk_loaded(s_text))
        h_gold = ev.compute_loaded_content_sha256(_mk_loaded(s_gold))
        require(len({h_orig, h_text, h_gold}) == 3, "loaded_content_sha256 must detect text and gold changes")

        # 5e. 100% synthetic $TMPDIR fixtures for refit manifest & teacher_cal_cache_key (ZERO root-clone reads!)
        cal_tsv = sdir / "rows.tsv"
        val_jsonl = sdir / "val.jsonl"
        clean_r4 = sdir / "calibration-clean-r4.tsv"
        cal_tsv.write_text("0\tЧистая синтетическая строка калибровки\n1\tЛичная синтетическая запись\n", encoding="utf-8")
        val_jsonl.write_text(
            json.dumps({"id": "v1", "text": "Чистая валидация каскада", "gold_spans": []}, ensure_ascii=False) + "\n"
            + json.dumps({"id": "v2", "text": "Чувствительная запись каскада", "gold_spans": [{"kind": "person", "substring": "запись"}]}, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        clean_r4.write_text("0\tЧистый пример каскада для порога\n", encoding="utf-8")

        refit_m1 = ev._refit_cal_and_cascade_inputs_manifest(
            cal_rows_tsv=cal_tsv,
            cascade_val_jsonl=val_jsonl,
            cascade_clean_r4_tsv=clean_r4,
        )
        refit_names = [f["name"] for f in refit_m1["manifest"]["files_ordered"]]
        require(
            refit_names == ["cal_rows_tsv", "cascade_cal_val_jsonl", "cascade_cal_clean_r4_tsv"],
            f"incomplete refit inputs manifest: {refit_names}",
        )
        # Mutating cascade clean tsv MUST change refit inputs manifest hash!
        clean_r4.write_text("0\tИзменённый чистый пример каскада\n", encoding="utf-8")
        refit_m2 = ev._refit_cal_and_cascade_inputs_manifest(
            cal_rows_tsv=cal_tsv,
            cascade_val_jsonl=val_jsonl,
            cascade_clean_r4_tsv=clean_r4,
        )
        require(refit_m1["sha256"] != refit_m2["sha256"], "refit manifest must change when cascade clean tsv changes")
        _expect_error(
            lambda: ev._refit_cal_and_cascade_inputs_manifest(
                cal_rows_tsv=sdir / "ood_audit.jsonl",
                cascade_val_jsonl=val_jsonl,
                cascade_clean_r4_tsv=clean_r4,
            ),
            "FORBIDDEN BLIND AUDIT PATH",
            "refit_manifest_reject_ood_audit",
        )

        # Synthetic teacher dir in $TMPDIR
        tdir = sdir / "synth_teacher"
        tdir.mkdir()
        (tdir / "model.onnx").write_bytes(b"SYNTH_TEACHER_ONNX_V1")
        (tdir / "policy.json").write_text('{"conformal":{"safe_below":0.01}}\n', encoding="utf-8")
        (tdir / "tokenizer.json").write_text('{"version":"1.0"}\n', encoding="utf-8")

        tk1 = ev.build_teacher_cal_cache_key(
            teacher_dir=tdir, cal_tsv_path=cal_tsv, cal_rows=[(False, "clean")], ort_threads=2, code_manifest_sha=cm_orig,
        )
        tk2 = ev.build_teacher_cal_cache_key(
            teacher_dir=tdir, cal_tsv_path=cal_tsv, cal_rows=[(False, "clean")], ort_threads=4, code_manifest_sha=cm_orig,
        )
        tk3 = ev.build_teacher_cal_cache_key(
            teacher_dir=tdir, cal_tsv_path=cal_tsv, cal_rows=[(True, "clean")], ort_threads=2, code_manifest_sha=cm_orig,
        )
        tk4 = ev.build_teacher_cal_cache_key(
            teacher_dir=tdir, cal_tsv_path=cal_tsv, cal_rows=[(False, "clean")], ort_threads=2, code_manifest_sha=cm_mut,
        )
        (tdir / "policy.json").write_text('{"conformal":{"safe_below":0.02}}\n', encoding="utf-8")
        tk5 = ev.build_teacher_cal_cache_key(
            teacher_dir=tdir, cal_tsv_path=cal_tsv, cal_rows=[(False, "clean")], ort_threads=2, code_manifest_sha=cm_orig,
        )
        require(
            len({ev.pack(tk1), ev.pack(tk2), ev.pack(tk3), ev.pack(tk4), ev.pack(tk5)}) == 5,
            "teacher_cal_cache_key must react to threads, rows, viterbi_r7 code manifest, and teacher policy",
        )

    return {
        "vmhwm_failclosed_kib_ok": True,
        "cached_latency_2pass_and_max_consistency_ok": True,
        "registry_negative_tests_ok": True,
        "viterbi_r7_in_code_manifest_and_sensitive": True,
        "synthetic_refit_manifest_and_teacher_key_ok": True,
    }


def test_6_export_stratified_cal_and_isolation() -> dict:
    require(exp.KEEP_FP32_WO_LAYERS == (5, 7), f"unexpected KEEP_FP32_WO_LAYERS: {exp.KEEP_FP32_WO_LAYERS}")
    require("/bio/MatMul" in exp.HEAD_EXCL and "/risk/Gemm_MatMul" in exp.HEAD_EXCL, f"head exclusions missing: {exp.HEAD_EXCL}")

    strata = sorted(gen.APPROVED_STRATA)
    fake_rows = []
    for i in range(3653):
        st = strata[i % len(strata)]
        for side in ("p", "c1", "c2"):
            fake_rows.append({"id": f"w6c-{i:04d}-{side}", "side": side, "stratum": st, "text": f"{st} {side} {i}"})
    sel, side_cnt, st_cnt = exp.select_stratified_w6c_calibration_rows(fake_rows, target=32)
    require(len(sel) == 32, f"expected 32 cal rows, got {len(sel)}")
    require(side_cnt == {"c1": 11, "c2": 10, "p": 11}, f"unbalanced calibration sides: {side_cnt}")
    require(len(st_cnt) == len(strata), f"missing strata in calibration: {st_cnt}")

    ev_src = (THIS_DIR / "eval_wave6c.py").read_text(encoding="utf-8")
    ev_tree = ast.parse(ev_src, filename="eval_wave6c.py")
    ev_code_strs = [node.value for node in ast.walk(ev_tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)]
    mod_doc = ast.get_docstring(ev_tree, clean=False)
    non_doc_strs = [s for s in ev_code_strs if s != mod_doc]
    require(
        all(".local/share/broxy/current" not in s for s in non_doc_strs) and "CURRENT_POLICY" not in ev_src,
        "eval_wave6c.py must not depend on live Vint current policy",
    )
    require(all("ood-exam-v3" not in s for s in non_doc_strs), "unexpected ood-exam-v3 ref in eval_wave6c.py code")
    return {
        "keep_fp32_wo_layers": list(exp.KEEP_FP32_WO_LAYERS),
        "stratified_cal_sides": side_cnt,
        "stratified_cal_strata_covered": len(st_cnt),
        "no_live_vint_policy_dep": True,
    }


def test_7_republic_probe_contract() -> dict:
    with tempfile.TemporaryDirectory(prefix="w6c_frozen_ref_") as td:
        ref = Path(td) / "reference.json"
        for doc in (
            {"coefficients": {"a": 1}, "cascade_fit": {"config": {"b": 2}}},
            {"calibration": {"a": 1}, "cascade": {"b": 2}},
        ):
            raw = json.dumps(doc).encode()
            ref.write_bytes(raw)
            expected = ({"a": 1}, {"b": 2}, hashlib.sha256(raw).hexdigest())
            require(ev.load_frozen_reference(ref) == expected, "frozen reference mismatch")

    rows = []
    for name, count in (("caucasus_lowercase_chat", 20), ("lowercase_non_slavic", 40), ("clean_republic_script", 10)):
        for i in range(count):
            clean = name == "clean_republic_script"
            rows.append({
                "substratum": name, "id": f"{name}-{i}", "text": "в ё",
                "expected": "clean" if clean else "sensitive",
                "gold_spans": [] if clean else [{"start_byte": 3, "end_byte": 5, "substring": "ё"}],
            })
    groups = republic.select_probes([{"substratum": "other"}, *rows])
    require(groups["lowercase_non_slavic"][0].gold == ((3, 5),), "byte offsets changed")
    require(not groups["clean_republic_script"][0].gold, "sign should be clean")
    _expect_error(lambda: republic.select_probes(rows[1:]), "counts", "missing probe")
    _expect_error(lambda: republic.select_probes(rows + [rows[0]]), "duplicate", "duplicate probe")
    bad = dict(rows[0], gold_spans=[{"start_byte": 2, "end_byte": 3, "substring": "ё"}])
    _expect_error(lambda: republic.select_probes([bad, *rows[1:]]), "span", "bad UTF-8 offsets")
    mislabeled = dict(rows[-1], expected="sensitive")
    _expect_error(lambda: republic.select_probes([*rows[:-1], mislabeled]), "label", "mislabeled sign")
    _expect_error(lambda: republic.parse_probes(b"changed"), "probes changed", "unpinned probe bytes")
    return {name: len(group) for name, group in groups.items()}


def main() -> None:
    require(not __debug__, "test_wave6_ml.py MUST be executed under `python3 -OB`!")
    with tempfile.TemporaryDirectory(prefix="w6c_isolated_missing_root_") as td:
        missing_root = Path(td) / "guaranteed_nonexistent"
        with _isolated_no_external_clone_env(missing_root):
            res = {
                "standalone_without_root_clone_verified": True,
                "test_1_ast_prompt_open_allowlist": test_1_ast_prompt_and_open_allowlist_purity(),
                "test_2_closed_campaign_exact_nusd_and_ledger": test_2_closed_campaign_exact_nusd_and_ledger_integrity(),
                "test_3_outbound_and_honest_provenance": test_3_outbound_zero_pii_and_honest_provenance(),
                "test_4_open_decontaminate_negative": test_4_open_only_decontaminate_negative_full_test(),
                "test_5_vmhwm_registry_contract": test_5_vmhwm_kib_failclosed_registry_and_cache_contract(),
                "test_6_export_stratified_and_isolation": test_6_export_stratified_cal_and_isolation(),
                "test_7_republic_probe_contract": test_7_republic_probe_contract(),
                "all_passed": True,
            }
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()

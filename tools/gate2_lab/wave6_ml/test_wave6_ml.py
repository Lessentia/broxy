#!/usr/bin/env python3
"""Offline unit & invariant test suite for Track 6C (`tools/gate2_lab/wave6_ml/`).

Zero AST `assert` statements (safe under `python3 -OB`).
Zero DeepSeek API calls, zero Colab calls, zero reads of `.broxy/ood-exam-v3/` or `ood_audit*`.
"""
from __future__ import annotations

import ast
import datetime as dt
import json
import sys
import tempfile
from pathlib import Path

THIS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(THIS_DIR))

import corpora_6c as corp  # noqa: E402
import eval_wave6c as ev  # noqa: E402
import export_v7c_6c as exp  # noqa: E402
import gen_triplets_6c as gen  # noqa: E402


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


def test_1_zero_ast_asserts_and_prompt_pin() -> dict:
    py_files = sorted(THIS_DIR.glob("*.py"))
    require(len(py_files) >= 6, f"expected >=6 python modules in wave6_ml, got {len(py_files)}")
    for pf in py_files:
        tree = ast.parse(pf.read_text(encoding="utf-8"), filename=str(pf))
        asserts = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        require(not asserts, f"AST assert forbidden in {pf.name} at lines {asserts}")
    sha = gen.sha256_file(gen.PROMPT_PATH)
    require(sha == gen.APPROVED_PROMPT_6C_SHA256, f"prompt sha mismatch: {sha}")
    return {"py_files_checked": len(py_files), "ast_asserts": 0, "prompt_sha_verified": True}


def test_2_pricing_budget_reservation_and_no_retry() -> dict:
    # Verify Peak vs Off-Peak schedule (Saturday = off-peak, Tuesday 07:00 UTC = peak, Tuesday 12:00 UTC = off-peak)
    sat = dt.datetime(2026, 12, 26, 7, 30, tzinfo=dt.timezone.utc)
    tue_peak = dt.datetime(2026, 12, 29, 7, 30, tzinfo=dt.timezone.utc)
    tue_off = dt.datetime(2026, 12, 29, 12, 30, tzinfo=dt.timezone.utc)
    require(not gen.is_peak_utc(sat), "Saturday UTC must be off-peak")
    require(gen.is_peak_utc(tue_peak), "Tuesday 07:30 UTC must be peak")
    require(not gen.is_peak_utc(tue_off), "Tuesday 12:30 UTC must be off-peak")

    usage = {"prompt_cache_hit_tokens": 1000, "prompt_cache_miss_tokens": 200, "completion_tokens": 1000}
    c_off = gen.compute_cost_usd(usage, peak=False)
    c_pk = gen.compute_cost_usd(usage, peak=True)
    require(abs(c_pk - 2.0 * c_off) < 1e-9, f"peak must be 2x offpeak: {c_pk} vs {c_off}")

    # Test DurableBudgetRunner: pre-request reservation, zero retry on failure, zero saved raw responses/reasoning!
    sys_prompt = gen.PROMPT_PATH.read_text(encoding="utf-8")
    jobs = gen.build_jobs()
    allowlist = gen.build_allowlist(jobs[:4])

    with tempfile.TemporaryDirectory(prefix="w6c_test_budget_") as td:
        out = Path(td)
        # 2a. Fail-closed on hard_cap > $1.00
        _expect_error(
            lambda: gen.DurableBudgetRunner(out, hard_cap_usd=1.05),
            "exceeds $1.00",
            "hard_cap_over_1usd",
        )

        pl0 = gen.make_payload(jobs[0], sys_prompt, allowlist)
        r0 = gen.reserve_upper_bound_peak_usd(pl0, gen.MAX_TOKENS_PER_CALL)
        runner = gen.DurableBudgetRunner(out, hard_cap_usd=round(r0 * 2.15, 6), target_accepted=100)

        # Fake failing transport (HTTP 500) -> MUST mark .sent, commit reserve_usd, NEVER retry!
        fail_tr = out / "fail_transport.sh"
        fail_tr.write_text("exit 22\n", encoding="utf-8")
        st1 = runner.execute_job(jobs[0], sys_prompt, allowlist, fail_tr)
        require(st1 == "http_err_22", f"expected http_err_22, got {st1}")
        require(runner.committed_failed_peak_usd > 0.0, "failed call must retain upper-bound reservation")
        # Second call on same job MUST NOT retry!
        st1_retry = runner.execute_job(jobs[0], sys_prompt, allowlist, fail_tr)
        require(st1_retry == "already_done_or_marked", f"failed job retried: {st1_retry}")

        # Fake OK transport returning thinking/reasoning_content + 8 valid triplets -> MUST strip reasoning & save 0 raw files!
        ok_triplets = [
            {
                "p": f"Доставка по заказу № {10 + i}: [X], свяжитесь через 15 минут.",
                "c1": f"В Республике Татарстан маршрут № {10 + i} следует по расписанию каждые 15 минут.",
                "c2": f"Показатель складского учёта № {10 + i} по ГОСТ 7.0.97 обновлён в 14:00.",
            }
            for i in range(8)
        ]
        ok_resp = {
            "id": "chatcmpl-test",
            "model": "deepseek-flash",
            "usage": {"prompt_cache_hit_tokens": 500, "prompt_cache_miss_tokens": 200, "completion_tokens": 600},
            "choices": [{
                "index": 0,
                "finish_reason": "stop",
                "message": {
                    "role": "assistant",
                    "reasoning_content": "SHOULD_NEVER_BE_PERSISTED_TO_DISK",
                    "content": json.dumps({"triplets": ok_triplets}, ensure_ascii=False),
                },
            }],
        }
        ok_tr = out / "ok_transport.sh"
        ok_tr.write_text(f"cat <<'JSON'\n{json.dumps(ok_resp, ensure_ascii=False)}\nJSON\n", encoding="utf-8")
        st2 = runner.execute_job(jobs[1], sys_prompt, allowlist, ok_tr)
        require(st2 == "ok", f"expected ok, got {st2}")
        require(runner.accepted_total == 8, f"expected 8 accepted triplets, got {runner.accepted_total}")

        # Verify ZERO raw API responses & ZERO reasoning_content persisted anywhere in out!
        for p in out.rglob("*"):
            if p.is_file() and p.suffix != ".sh":
                txt = p.read_text(encoding="utf-8", errors="ignore")
                require("SHOULD_NEVER_BE_PERSISTED_TO_DISK" not in txt, f"reasoning leaked in {p.name}")
                require("chatcmpl-test" not in txt, f"raw API envelope leaked in {p.name}")

        # Third job exceeds tight $0.005 cap (since failed reserve + settled + next reserve > 0.005) -> MUST refuse!
        st3 = runner.execute_job(jobs[2], sys_prompt, allowlist, ok_tr)
        require(st3 == "budget_cap_reached", f"expected budget_cap_reached, got {st3}")

    return {"peak_offpeak_ok": True, "no_retry_ok": True, "zero_raw_response_or_reasoning_saved": True, "cap_enforced": True}


def _syn_ref(body: str) -> str:
    return "{{" + "ref:" + body + "}}"


def test_3_outbound_zero_pii_and_minimized_failures_isolation() -> dict:
    sys_prompt = gen.PROMPT_PATH.read_text(encoding="utf-8")
    jobs = gen.build_jobs()
    fgrams, fneedles = gen.load_forbidden_reference_grams()
    lvals = gen.all_local_slot_values()
    allowlist = gen.build_allowlist(
        jobs,
        forbidden_grams=fgrams,
        forbidden_needles=fneedles,
        forbidden_local_values=lvals,
    )
    require(len(allowlist) == 520, f"expected 520 allowlisted frames, got {len(allowlist)}")

    # Verify payload structure: thinking={"type":"disabled"}, B=8, max_tokens=1600!
    pl = json.loads(
        gen.make_payload(
            jobs[0], sys_prompt, allowlist,
            forbidden_grams=fgrams, forbidden_needles=fneedles, forbidden_local_values=lvals,
        ).decode("utf-8")
    )
    require(pl["thinking"] == {"type": "disabled"}, f"bad thinking payload: {pl['thinking']}")
    require(pl["model"] == "deepseek-flash", f"bad model: {pl['model']}")
    require(pl["max_tokens"] == gen.MAX_TOKENS_PER_CALL, f"bad max_tokens: {pl['max_tokens']}")

    # Outbound MUST reject raw phone or minimized_failures string!
    _expect_error(
        lambda: gen.validate_outbound_text("Тест [X] +7 (916) 555-44-33", label="test"),
        "Zero-PII violation (phone)",
        "outbound_phone",
    )
    _expect_error(
        lambda: gen.validate_outbound_text(
            f"Тест [X] Повторный прием {_syn_ref('pii_deadbeef')}: I48.0 фибрилляция предсердий",
            label="test",
            forbidden_grams=fgrams,
            forbidden_needles=fneedles,
        ),
        "violation",
        "outbound_minimized_copy",
    )
    return {"allowlisted_frames": len(allowlist), "thinking_disabled_verified": True, "outbound_guards_ok": True}


def test_4_blind_audit_guard_and_row_diffs() -> dict:
    _expect_error(
        lambda: corp._check_not_blind_audit(Path("/tmp/.broxy/ood-exam-v3/exam.jsonl")),
        "FORBIDDEN BLIND AUDIT PATH",
        "ood_exam_v3_guard",
    )
    _expect_error(
        lambda: corp._check_not_blind_audit(Path("/tmp/ood_audit.jsonl")),
        "FORBIDDEN BLIND AUDIT PATH",
        "ood_audit_guard",
    )
    probes = corp.build_local_synthetic_probe_suites()
    require(len(probes["local_synthetic_lowercase_chat_30"]) == 30, "bad lc probe len")
    require(len(probes["local_synthetic_rf_signs_16"]) == 16, "bad rf signs probe len")

    # Row diffs sanity
    base_r = {"s1": [
        {"id": "a", "pos": True, "outcome": "Leak", "verdict": "safe", "route": "S"},
        {"id": "b", "pos": False, "outcome": "Kept", "verdict": "safe", "route": "F"},
    ]}
    cand_r = {"s1": [
        {"id": "a", "pos": True, "outcome": "Protected", "verdict": "sensitive", "route": "A"},
        {"id": "b", "pos": False, "outcome": "Over", "verdict": "sensitive", "route": "A"},
    ]}
    diff = ev.compute_row_diffs(base_r, cand_r)["s1"]
    require(diff["fixed_pos_count"] == 1 and diff["regressed_clean_count"] == 1, f"bad row diff: {diff}")

    # Negative self-tests for compute_row_diffs: missing suite, permuted ID, mismatched pos, duplicate ID
    _expect_error(
        lambda: ev.compute_row_diffs({**base_r, "extra": []}, cand_r),
        "suite mismatch",
        "row_diff_missing_suite",
    )
    _expect_error(
        lambda: ev.compute_row_diffs(base_r, {"s1": [cand_r["s1"][1], cand_r["s1"][0]]}),
        "row alignment mismatch",
        "row_diff_permuted_id",
    )
    _expect_error(
        lambda: ev.compute_row_diffs(
            base_r,
            {"s1": [
                {"id": "a", "pos": False, "outcome": "Kept", "verdict": "safe", "route": "F"},
                cand_r["s1"][1],
            ]},
        ),
        "row alignment mismatch",
        "row_diff_mismatched_pos",
    )
    _expect_error(
        lambda: ev.compute_row_diffs(
            {"s1": [base_r["s1"][0], base_r["s1"][0]]},
            {"s1": [cand_r["s1"][0], cand_r["s1"][0]]},
        ),
        "duplicate row id",
        "row_diff_duplicate_id",
    )

    # Negative & pre-rounding KiB boundary self-tests for VmHWM
    _expect_error(
        lambda: ev.validate_vmhwm_passes_kib([]),
        "missing VmHWM",
        "vmhwm_empty",
    )
    _expect_error(
        lambda: ev.validate_vmhwm_passes_kib([480000, None]),
        "missing or invalid VmHWM",
        "vmhwm_missing_none",
    )
    _expect_error(
        lambda: ev.validate_vmhwm_passes_kib([480000, 0]),
        "missing or invalid VmHWM",
        "vmhwm_zero",
    )
    ok_lim = ev.validate_vmhwm_passes_kib([490000, 512 * 1024])
    require(ok_lim["vmhwm_kib"] == 524288 and ok_lim["vmhwm_within_limit"], f"exact 512 MiB must pass: {ok_lim}")
    over_lim = ev.validate_vmhwm_passes_kib([490000, 512 * 1024 + 1])
    require(
        over_lim["vmhwm_kib"] == 524289
        and over_lim["vmhwm_mib"] == 512.0
        and not over_lim["vmhwm_within_limit"],
        f"524289 KiB must fail pre-rounding check: {over_lim}",
    )
    return {
        "blind_audit_guards_ok": True,
        "local_probes_ok": True,
        "row_diffs_ok": True,
        "row_diff_negative_tests_ok": True,
        "vmhwm_kib_negative_tests_ok": True,
    }


def test_5_export_v7c_config_and_eval_isolation() -> dict:
    require(exp.KEEP_FP32_WO_LAYERS == (5, 7), f"unexpected KEEP_FP32_WO_LAYERS: {exp.KEEP_FP32_WO_LAYERS}")
    require(
        "/bio/MatMul" in exp.HEAD_EXCL and "/risk/Gemm_MatMul" in exp.HEAD_EXCL,
        f"head exclusions missing: {exp.HEAD_EXCL}",
    )
    ev_src = (THIS_DIR / "eval_wave6c.py").read_text(encoding="utf-8")
    ev_tree = ast.parse(ev_src, filename="eval_wave6c.py")
    ev_code_strs = [
        node.value for node in ast.walk(ev_tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]
    # Skip module docstring (raw uncleaned text)
    mod_doc = ast.get_docstring(ev_tree, clean=False)
    non_doc_strs = [s for s in ev_code_strs if s != mod_doc]
    require(
        all(".local/share/broxy/current" not in s for s in non_doc_strs) and "CURRENT_POLICY" not in ev_src,
        "eval_wave6c.py must not depend on live Vint current policy",
    )
    require(
        all("ood-exam-v3" not in s for s in non_doc_strs),
        "unexpected ood-exam-v3 ref in eval_wave6c.py code",
    )
    return {"keep_fp32_wo_layers": list(exp.KEEP_FP32_WO_LAYERS), "no_live_vint_policy_dep": True}


def main() -> None:
    require(not __debug__, "test_wave6_ml.py MUST be executed under `python3 -OB`!")
    res = {
        "test_1_ast_and_prompt": test_1_zero_ast_asserts_and_prompt_pin(),
        "test_2_budget_and_no_retry": test_2_pricing_budget_reservation_and_no_retry(),
        "test_3_outbound_zero_pii": test_3_outbound_zero_pii_and_minimized_failures_isolation(),
        "test_4_blind_audit_and_diffs": test_4_blind_audit_guard_and_row_diffs(),
        "test_5_export_and_isolation": test_5_export_v7c_config_and_eval_isolation(),
        "all_passed": True,
    }
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()

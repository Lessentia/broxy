#!/usr/bin/env python3
"""Offline unit, invariant & negative self-test suite for Track 6C (`tools/gate2_lab/wave6_ml/`).

Zero AST `assert` statements (safe under `python3 -OB`).
Zero DeepSeek API calls, zero Colab calls, ZERO reads of `ood_audit*` or `.broxy/ood-exam-v3/`.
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


def _syn_ref(body: str) -> str:
    return "{{" + "ref:" + body + "}}"


def test_1_ast_prompt_and_open_allowlist_purity() -> dict:
    py_files = sorted(THIS_DIR.glob("*.py"))
    require(len(py_files) >= 6, f"expected >=6 python modules in wave6_ml, got {len(py_files)}")
    for pf in py_files:
        tree = ast.parse(pf.read_text(encoding="utf-8"), filename=str(pf))
        asserts = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        require(not asserts, f"AST assert forbidden in {pf.name} at lines {asserts}")

    sha = gen.sha256_file(gen.PROMPT_PATH)
    require(sha == gen.APPROVED_PROMPT_6C_SHA256, f"prompt sha mismatch: {sha}")

    # Verify gen_triplets_6c has ZERO dependency on check_invariants_r7 / default_protected_specs!
    gen_src = (THIS_DIR / "gen_triplets_6c.py").read_text(encoding="utf-8")
    require("check_invariants_r7" not in gen_src, "gen_triplets_6c must not import check_invariants_r7")
    require("default_protected_specs" not in gen_src, "gen_triplets_6c must not use default_protected_specs")

    # Verify explicit open allowlist excludes closed/audit paths & obsolete public4/bench-v2 paths!
    specs = gen.build_open_decontamination_allowlist()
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
    }


def test_2_exact_nusd_budget_markers_and_incomplete_usage() -> dict:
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

    sys_prompt = gen.PROMPT_PATH.read_text(encoding="utf-8")
    jobs = gen.build_jobs()
    allowlist = gen.build_allowlist(jobs[:6])

    with tempfile.TemporaryDirectory(prefix="w6c_test_budget_") as td:
        out = Path(td)

        # 2a. Exact integer nano-USD pre-rounding $1.00 ceiling enforcement!
        _expect_error(
            lambda: gen.DurableBudgetRunner(out / "over1", hard_cap_nusd=gen.HARD_CEILING_NUSD + 1),
            "exceeds $1.00",
            "hard_cap_nusd_over_1usd_by_1_nusd",
        )
        ok_exact_1usd = gen.DurableBudgetRunner(out / "exact1", hard_cap_nusd=gen.HARD_CEILING_NUSD)
        require(ok_exact_1usd.hard_cap_nusd == 1_000_000_000, "exact $1.00 nUSD must be allowed")

        pl0 = gen.make_payload(jobs[0], sys_prompt, allowlist)
        r0_n = gen.reserve_upper_bound_peak_nusd(pl0, gen.MAX_TOKENS_PER_CALL)
        require(r0_n > 3_000_000, f"conservative reserve must exceed old $0.0030: {r0_n}")

        # 2b. HTTP error -> pre-send sent_marker.v2 written with exact digest & reserved_peak_nusd, full reserve held, ZERO retry!
        run_dir = out / "run_main"
        runner = gen.DurableBudgetRunner(run_dir, hard_cap_nusd=r0_n * 3 + 500_000, target_accepted=100)
        fail_tr = out / "fail_transport.sh"
        fail_tr.write_text("exit 22\n", encoding="utf-8")
        st1 = runner.execute_job(jobs[0], sys_prompt, allowlist, fail_tr)
        require(st1 == "http_err_22", f"expected http_err_22, got {st1}")
        require(runner.committed_failed_peak_nusd == r0_n, f"expected full reserve {r0_n}, got {runner.committed_failed_peak_nusd}")

        m0_doc = json.loads((run_dir / "markers/0000.sent").read_text(encoding="utf-8"))
        require(m0_doc["schema"] == "sent_marker.v2", f"bad marker schema: {m0_doc}")
        require(m0_doc["reserved_peak_nusd"] == r0_n and len(m0_doc["request_sha256"]) == 64, f"bad marker content: {m0_doc}")

        st1_retry = runner.execute_job(jobs[0], sys_prompt, allowlist, fail_tr)
        require(st1_retry == "already_done_or_marked", f"failed job retried: {st1_retry}")

        # 2c. Incomplete usage block -> MUST hold FULL reserve_nusd, accept 0 triplets, NEVER retry!
        inc_resp = {
            "id": "chatcmpl-incomplete",
            "model": "deepseek-flash",
            "usage": {"prompt_tokens": 500},  # Missing completion_tokens!
            "choices": [{
                "index": 0,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": '{"triplets":[]}'},
            }],
        }
        inc_tr = out / "inc_transport.sh"
        inc_tr.write_text(f"cat <<'JSON'\n{json.dumps(inc_resp)}\nJSON\n", encoding="utf-8")
        pl1 = gen.make_payload(jobs[1], sys_prompt, allowlist)
        r1_n = gen.reserve_upper_bound_peak_nusd(pl1, gen.MAX_TOKENS_PER_CALL)
        st_inc = runner.execute_job(jobs[1], sys_prompt, allowlist, inc_tr)
        require(st_inc == "incomplete_usage_reserved", f"expected incomplete_usage_reserved, got {st_inc}")
        require(runner.committed_failed_peak_nusd == r0_n + r1_n, "incomplete usage did not hold full reserve")
        require(runner.execute_job(jobs[1], sys_prompt, allowlist, inc_tr) == "already_done_or_marked", "incomplete job retried")

        # 2d. Valid OK response with reasoning_content -> strips reasoning, 0 raw saved, settles exact nUSD!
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
            "usage": {"prompt_tokens": 700, "prompt_cache_hit_tokens": 500, "prompt_cache_miss_tokens": 200, "completion_tokens": 600},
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
        st2 = runner.execute_job(jobs[2], sys_prompt, allowlist, ok_tr)
        require(st2 == "ok" and runner.accepted_total == 8, f"expected ok + 8 accepted, got {st2}/{runner.accepted_total}")
        for p in run_dir.rglob("*"):
            if p.is_file():
                txt = p.read_text(encoding="utf-8", errors="ignore")
                require("SHOULD_NEVER_BE_PERSISTED_TO_DISK" not in txt, f"reasoning leaked in {p.name}")
                require("chatcmpl-test" not in txt, f"raw API envelope leaked in {p.name}")

        # 2e. Next job exceeds integer cap -> refused BEFORE touching transport!
        st3 = runner.execute_job(jobs[3], sys_prompt, allowlist, ok_tr)
        require(st3 == "budget_cap_reached", f"expected budget_cap_reached, got {st3}")

        # 2f. Crash recovery: valid orphan sent_marker.v2 reserves exact nUSD; ambiguous legacy marker FAILS CLOSED!
        rec_dir = out / "recover_v2"
        (rec_dir / "markers").mkdir(parents=True)
        (rec_dir / "markers/0004.sent").write_text(
            json.dumps({
                "schema": "sent_marker.v2",
                "job_id": 4,
                "request_sha256": "a" * 64,
                "reserved_peak_nusd": 3_456_789,
                "max_tokens": 2000,
            }),
            encoding="utf-8",
        )
        r_v2 = gen.DurableBudgetRunner(rec_dir, hard_cap_nusd=10_000_000)
        require(r_v2.committed_failed_peak_nusd == 3_456_789 and 4 in r_v2.completed_jobs, "orphan v2 exact reserve failed")

        amb_dir = out / "recover_legacy_ambiguous"
        (amb_dir / "markers").mkdir(parents=True)
        (amb_dir / "markers/0005.sent").write_text("b" * 64, encoding="utf-8")
        _expect_error(
            lambda: gen.DurableBudgetRunner(amb_dir, hard_cap_nusd=10_000_000, strict_markers=True),
            "ambiguous/legacy orphan marker",
            "reject_ambiguous_legacy_marker",
        )
        r_leg = gen.DurableBudgetRunner(amb_dir, hard_cap_nusd=10_000_000, strict_markers=False)
        require(
            r_leg.committed_failed_peak_nusd == gen.LEGACY_AMBIGUOUS_ORPHAN_UPPER_NUSD and 5 in r_leg.completed_jobs,
            f"legacy fallback must hold conservative upper bound: {r_leg.committed_failed_peak_nusd}",
        )

    return {
        "exact_nusd_ok": True,
        "incomplete_usage_holds_full_reserve": True,
        "sent_marker_v2_and_ambiguous_reject_ok": True,
        "zero_raw_response_or_reasoning_saved": True,
    }


def test_3_outbound_zero_pii_and_honest_provenance() -> dict:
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
            f"Тест [X] Повторный прием {_syn_ref('pii_deadbeef')}: I48.0 фибрилляция предсердий",
            label="test",
            forbidden_grams=fgrams,
            forbidden_needles=fneedles,
        ),
        "violation",
        "outbound_minimized_copy",
    )
    return {"allowlisted_frames": len(allowlist), "honest_provenance_ok": True, "outbound_guards_ok": True}


def test_4_open_only_decontaminate_negative_full_test() -> dict:
    with tempfile.TemporaryDirectory(prefix="w6c_test_decon_") as td:
        root = Path(td)
        in_dir = root / "in"
        out_dir = root / "out"
        in_dir.mkdir()

        # Synthetic open corpus + forbidden closed files (NEVER allowed to be opened!)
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

        # Create synthetic accepted triplets input (1 clean, 1 open 5-gram overlap, 1 duplicate)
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

        # 4a. Negative: FULL decontaminate MUST refuse closed/audit paths & symlinks BEFORE load!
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

        # 4b. Negative: wrong SHA-256 on open corpus fails closed!
        bad_sha_spec = gen.OpenCorpusSpec("open_bad_sha", open_corp, "jsonl_text", "f" * 64, 1)
        _expect_error(
            lambda: gen.decontaminate_and_audit_triplets(
                out_dir, input_triplets_path=src_tr, open_specs=(bad_sha_spec,),
                run_v3_clean_check=False, run_tokenizer_check=False,
            ),
            "SHA mismatch",
            "full_decon_reject_sha_mismatch",
        )

        # 4c. Negative: nested verify_open_only_zero_leakage refuses unlisted/closed path directly!
        _expect_error(
            lambda: gen.verify_open_only_zero_leakage(
                [tr_list[0]["p"]],
                (gen.OpenCorpusSpec("nested_bad", in_dir / "ood_audit.jsonl", "jsonl_text", "0" * 64, 1),),
                frozenset(),
            ),
            "FORBIDDEN CLOSED/AUDIT PATH",
            "nested_verify_reject_closed",
        )

        # 4d. Positive: FULL end-to-end open-only decontaminate succeeds cleanly!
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

        # Verify legacy cyclic provenance was demoted and real job_id/template_family attached!
        cleaned = json.loads((out_dir / "triplets_clean.jsonl").read_text(encoding="utf-8").strip())
        require("doc_id" not in cleaned and "source_family_id" not in cleaned, "legacy cyclic doc_id not demoted")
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

    # Cached phase VmHWM enforcement MUST require EXACTLY 2 passes & consistent max <= 524288 KiB!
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

    # Missing suite / truncated suite / duplicate ID / permuted ID / non-bool pos (1 instead of True)!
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

    # 5c. Phase contract key MUST change when policy, tokenizer, or corpora SHA changes!
    k1 = ev.build_phase_contract_key(
        phase_name="p", code_sha="c", runtime_sha="r", gate2d_sha="g",
        student_hashes={"model_sha256": "m", "policy_sha256": "p1", "tokenizer_sha256": "t"},
        teacher_hashes={"model_sha256": "tm", "policy_sha256": "tp", "tokenizer_sha256": "tt"},
        cal_cfg_sha="cal", corpora_manifest_sha="corp1", stage="cascade", no_e2_sealed=False, ort_threads=2,
    )
    k2 = ev.build_phase_contract_key(
        phase_name="p", code_sha="c", runtime_sha="r", gate2d_sha="g",
        student_hashes={"model_sha256": "m", "policy_sha256": "p2", "tokenizer_sha256": "t"},
        teacher_hashes={"model_sha256": "tm", "policy_sha256": "tp", "tokenizer_sha256": "tt"},
        cal_cfg_sha="cal", corpora_manifest_sha="corp1", stage="cascade", no_e2_sealed=False, ort_threads=2,
    )
    require(k1 != k2, "phase contract key must reflect policy SHA change")

    # 5d. Loaded content SHA MUST change on text OR gold span edits even when (suite, id, pos) stays identical!
    s_orig = corp.Sample(id="r1", text="Текст один", gold=[(0, 5)])
    s_text = corp.Sample(id="r1", text="Текст два", gold=[(0, 5)])
    s_gold = corp.Sample(id="r1", text="Текст один", gold=[(0, 6)])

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

    # 5e. Refit inputs manifest MUST include BOTH cal rows.tsv AND cascade val.jsonl + calibration-clean-r4.tsv;
    # and teacher_cal_cache_key MUST change on policy/threads/rows changes!
    refit_m = ev._refit_cal_and_cascade_inputs_manifest()
    refit_names = [f["name"] for f in refit_m["manifest"]["files_ordered"]]
    require(
        refit_names == ["cal_rows_tsv", "cascade_cal_val_jsonl", "cascade_cal_clean_r4_tsv"],
        f"incomplete refit inputs manifest: {refit_names}",
    )
    tk1 = ev.build_teacher_cal_cache_key(
        teacher_dir=ev.FROZEN_R4_TEACHER_DIR,
        cal_tsv_path=ev.BROXY_DATA_ROOT / ".broxy/gate2-round45/cal/rows.tsv",
        cal_rows=[(False, "clean")],
        ort_threads=2,
    )
    tk2 = ev.build_teacher_cal_cache_key(
        teacher_dir=ev.FROZEN_R4_TEACHER_DIR,
        cal_tsv_path=ev.BROXY_DATA_ROOT / ".broxy/gate2-round45/cal/rows.tsv",
        cal_rows=[(False, "clean")],
        ort_threads=4,
    )
    tk3 = ev.build_teacher_cal_cache_key(
        teacher_dir=ev.FROZEN_R4_TEACHER_DIR,
        cal_tsv_path=ev.BROXY_DATA_ROOT / ".broxy/gate2-round45/cal/rows.tsv",
        cal_rows=[(True, "clean")],
        ort_threads=2,
    )
    require(tk1 != tk2 and tk1 != tk3 and "policy_sha256" in tk1["teacher"] and "code_manifest_sha256" in tk1, "weak teacher cache key")

    return {
        "vmhwm_failclosed_kib_ok": True,
        "cached_latency_2pass_and_max_consistency_ok": True,
        "registry_negative_tests_ok": True,
        "phase_contract_and_loaded_content_hash_ok": True,
        "refit_manifest_and_teacher_key_ok": True,
    }


def test_6_export_stratified_cal_and_isolation() -> dict:
    require(exp.KEEP_FP32_WO_LAYERS == (5, 7), f"unexpected KEEP_FP32_WO_LAYERS: {exp.KEEP_FP32_WO_LAYERS}")
    require("/bio/MatMul" in exp.HEAD_EXCL and "/risk/Gemm_MatMul" in exp.HEAD_EXCL, f"head exclusions missing: {exp.HEAD_EXCL}")

    # Prove stratified sampler fixes old stride-342 bug (32 pos / 0 clean on 10,959 interleaved [p,c1,c2] rows)!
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


def main() -> None:
    require(not __debug__, "test_wave6_ml.py MUST be executed under `python3 -OB`!")
    res = {
        "test_1_ast_prompt_open_allowlist": test_1_ast_prompt_and_open_allowlist_purity(),
        "test_2_exact_nusd_budget_and_markers": test_2_exact_nusd_budget_markers_and_incomplete_usage(),
        "test_3_outbound_and_honest_provenance": test_3_outbound_zero_pii_and_honest_provenance(),
        "test_4_open_decontaminate_negative": test_4_open_only_decontaminate_negative_full_test(),
        "test_5_vmhwm_registry_contract": test_5_vmhwm_kib_failclosed_registry_and_cache_contract(),
        "test_6_export_stratified_and_isolation": test_6_export_stratified_cal_and_isolation(),
        "all_passed": True,
    }
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()

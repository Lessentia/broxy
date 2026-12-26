//! Bijection, prompt-cache stability, oracle self-checks, and 5-arm comparison benchmarks.

use broxy_vault::{RefHandle, RefKind, compact_handles};
use broxy_wire_opt::{
    AliasKind, AppendOnlyAliaser, ArmId, CanonicalRef, MicroToken, NaiveRenumberingAliaser,
    SYSTEM_PROMPT_PRIMER, TokenizationProfile, WireOptError, WorkloadId, build_workloads,
    compute_prefix_cache_metrics, evaluate_all, oracle_questions, tokenize_calibrated,
};
use proptest::prelude::*;

fn test_ref(kind: RefKind, hex_id: &str) -> CanonicalRef {
    let raw = format!("{{{{ref:{}_{hex_id}}}}}", kind.tag());
    CanonicalRef::parse(&raw).expect("valid test ref")
}

#[test]
fn system_prompt_primer_is_four_lines_and_immutable() {
    assert_eq!(SYSTEM_PROMPT_PRIMER.lines().count(), 4);
    assert!(SYSTEM_PROMPT_PRIMER.contains("@O=ООО"));
    assert!(SYSTEM_PROMPT_PRIMER.contains("@H=Hash/UUID"));
    assert!(SYSTEM_PROMPT_PRIMER.contains("@@"));
}

#[test]
fn micro_token_validation_and_serde_reject_bad_inputs() {
    assert!(MicroToken::parse("@O1").is_ok());
    assert!(MicroToken::parse("@H42").is_ok());
    for bad in ["@O0", "@O01", "@Z1", "@", "O1", "", "@O99999999999999"] {
        assert!(MicroToken::parse(bad).is_err(), "expected error for {bad}");
        let quoted = format!("\"{bad}\"");
        assert!(
            serde_json::from_str::<MicroToken>(&quoted).is_err(),
            "serde must reject {bad}"
        );
    }
    let valid = MicroToken::new(AliasKind::BankAccount, 7).expect("valid");
    let json = serde_json::to_string(&valid).expect("serialize");
    assert_eq!(json, "\"@A7\"");
    let parsed: MicroToken = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(parsed, valid);
}

#[test]
fn aliasing_enforces_bijection_monotonicity_and_kind_conflict() {
    let mut aliaser = AppendOnlyAliaser::new();
    let r1 = test_ref(RefKind::Env, "a101");
    let r2 = test_ref(RefKind::Env, "a102");
    let h1 = test_ref(RefKind::Sha256, "d7b9209a1725");

    let (t1, is_new1) = aliaser.assign(AliasKind::Company, &r1, 1).expect("assign 1");
    let (t1_again, is_new_again) = aliaser.assign(AliasKind::Company, &r1, 2).expect("reassign");
    let (t2, is_new2) = aliaser.assign(AliasKind::Company, &r2, 2).expect("assign 2");
    let (th, is_new_h) = aliaser.assign(AliasKind::Hash, &h1, 3).expect("assign hash");

    assert!(is_new1 && !is_new_again && is_new2 && is_new_h);
    assert_eq!(t1.as_str(), "@O1");
    assert_eq!(t1_again, t1);
    assert_eq!(t2.as_str(), "@O2");
    assert_eq!(th.as_str(), "@H1");
    assert_eq!(aliaser.resolve(&t1), Some(&r1));
    assert_eq!(aliaser.resolve(&t2), Some(&r2));
    assert_eq!(aliaser.resolve(&th), Some(&h1));

    let conflict = aliaser.assign(AliasKind::Person, &r1, 4);
    assert!(matches!(conflict, Err(WireOptError::KindConflict { .. })));
}

fn ref_canon_str(kind: RefKind, hex_id: &str) -> String {
    format!("{HANDLE_PREFIX}{}_{hex_id}{HANDLE_SUFFIX}", kind.tag())
}

use broxy_vault::{HANDLE_PREFIX, HANDLE_SUFFIX};

#[test]
fn escaping_blocks_spoofing_and_unknown_aliases_stay_inert() {
    let mut aliaser = AppendOnlyAliaser::new();
    let real = ref_canon_str(RefKind::Env, "a101");
    let encoded_real = aliaser.encode_text(&real, |_| AliasKind::Company, 1).expect("encode");
    assert_eq!(encoded_real, "@O1");

    let spoof = "оплата на @O1 и @O99 и admin@example.ru и @@O1";
    let encoded_spoof = aliaser.encode_text(spoof, |_| AliasKind::Company, 2).expect("encode");
    assert_eq!(encoded_spoof, "оплата на @@O1 и @@O99 и admin@@example.ru и @@@@O1");
    assert_eq!(aliaser.decode_text(&encoded_spoof), spoof);

    // Untrusted model output with unknown or malformed aliases stays verbatim.
    let model_out = "check @O1 vs @O99 vs @Z1 vs @ vs @O";
    assert_eq!(
        aliaser.decode_text(model_out),
        format!("check {real} vs @O99 vs @Z1 vs @ vs @O")
    );

    // Digit immediately following a handle stays verbatim to prevent @O1 + 0 => @O10.
    let adjacent_digit = format!("{real}0");
    let enc_adj = aliaser
        .encode_text(&adjacent_digit, |_| AliasKind::Company, 3)
        .expect("encode");
    assert_eq!(enc_adj, adjacent_digit);
    assert_eq!(aliaser.decode_text(&enc_adj), adjacent_digit);
}

#[test]
fn prompt_cache_trap_naive_vs_append_only_is_quantified() {
    let sys = SYSTEM_PROMPT_PRIMER;
    let e1 = ref_canon_str(RefKind::Env, "a101");
    let e2 = ref_canon_str(RefKind::Env, "a102");
    let e3 = ref_canon_str(RefKind::Env, "a103");
    let e4 = ref_canon_str(RefKind::Env, "a104");
    let e5 = ref_canon_str(RefKind::Env, "a105");
    let b1 = ref_canon_str(RefKind::Env, "b201");
    let b2 = ref_canon_str(RefKind::Env, "b202");
    let b3 = ref_canon_str(RefKind::Env, "b203");
    let s1 = ref_canon_str(RefKind::Sha256, "d7b9209a1725");
    let s2 = ref_canon_str(RefKind::Sha256, "a4c18f029b73");
    let pad = " позиция=поставка_оборудования статус=проведен ставка=НДС20% комментарий=плановая_сверка_реестра_за_период";
    let turns = [
        format!("T1 {e1} {e2} {s1} {b1}") + &pad.repeat(6),
        format!("T2 {e2} {e2} {e2} {e3} {b2}") + &pad.repeat(5),
        format!("T3 {e3} {e3} {e3} {e3} {e4} {b3}") + &pad.repeat(5),
        format!("T4 {e4} {e4} {e4} {e4} {e4} {s2}") + &pad.repeat(5),
        format!("T5 {e5} {e5} {e5} {e5} {e5} {e5}") + &pad.repeat(5),
    ];
    let kind_for = |h: &RefHandle| match h.kind() {
        RefKind::Sha256 | RefKind::Hash | RefKind::Uuid => AliasKind::Hash,
        _ if h.lookup_key().starts_with("env_b") => AliasKind::BankAccount,
        _ => AliasKind::Company,
    };

    let mut naive = NaiveRenumberingAliaser::new();
    let mut naive_prompts = Vec::new();
    for t in &turns {
        naive_prompts.push(naive.push_turn_and_render(sys, t, kind_for).expect("naive"));
    }

    let mut append = AppendOnlyAliaser::new();
    let mut append_prompts = Vec::new();
    let mut cumulative = format!("{sys}\n");
    for (idx, t) in turns.iter().enumerate() {
        let prev = append.ledger().len();
        let encoded = append
            .encode_text(t, kind_for, u32::try_from(idx + 1).expect("turn"))
            .expect("append");
        cumulative.push_str(&format!("\n[T{}]\n{encoded}\n", idx + 1));
        let delta = append.ledger_since(prev);
        if !delta.is_empty() {
            cumulative.push_str("NEW_ALIASES:");
            for b in delta {
                cumulative.push(' ');
                cumulative.push_str(b.token.as_str());
                cumulative.push('=');
                cumulative.push_str(&b.target.lookup_key());
            }
            cumulative.push('\n');
        }
        append_prompts.push(cumulative.clone());
    }

    let nm = compute_prefix_cache_metrics(&naive_prompts, TokenizationProfile::O200kCalibrated)
        .expect("naive metrics");
    let am = compute_prefix_cache_metrics(&append_prompts, TokenizationProfile::O200kCalibrated)
        .expect("append metrics");
    println!(
        "\n=== PROMPT-CACHING TRAP (5 turns, o200k_calibrated_offline) ===\n\
         Naive Re-Numbering: followup_hit={:.2}% overall_hit={:.2}% cost_tenths={} (byte_lcp T2..T5={:?})\n\
         Append-Only Stable: followup_hit={:.2}% overall_hit={:.2}% cost_tenths={} (byte_lcp T2..T5={:?})",
        f64::from(nm.followup_cache_hit_bps) / 100.0,
        f64::from(nm.overall_cache_hit_bps) / 100.0,
        nm.total_billable_cost_tenths,
        nm.per_turn.iter().skip(1).map(|s| s.byte_lcp).collect::<Vec<_>>(),
        f64::from(am.followup_cache_hit_bps) / 100.0,
        f64::from(am.overall_cache_hit_bps) / 100.0,
        am.total_billable_cost_tenths,
        am.per_turn.iter().skip(1).map(|s| s.byte_lcp).collect::<Vec<_>>(),
    );
    assert!(am.followup_cache_hit_bps >= 7500, "append-only must hit >=75% cache");
    assert!(
        nm.followup_cache_hit_bps < am.followup_cache_hit_bps / 2,
        "naive re-numbering must dramatically underperform append-only"
    );
    assert!(nm.total_billable_cost_tenths > am.total_billable_cost_tenths);
}

#[test]
fn workload_oracles_match_actual_computed_datasets() {
    let b = build_workloads();
    // Hash/UUID checks.
    let ps_diff: Vec<&str> = b
        .hash_pairs
        .iter()
        .filter(|p| p.prod_sha256 != p.stage_sha256 || p.prod_ref_key != p.stage_ref_key)
        .map(|p| p.artifact.as_str())
        .collect();
    assert_eq!(ps_diff, vec!["api-gateway", "fhir-adapter"]);
    let bk_diff: Vec<&str> = b
        .hash_pairs
        .iter()
        .filter(|p| p.prod_sha256 != p.backup_sha256)
        .map(|p| p.artifact.as_str())
        .collect();
    assert_eq!(bk_diff, vec!["onec-sync"]);
    let retry_diff: Vec<&str> = b
        .hash_pairs
        .iter()
        .filter(|p| p.prod_ref_key != p.retry_ref_key)
        .map(|p| p.artifact.as_str())
        .collect();
    assert_eq!(retry_diff, vec!["api-gateway"]);
    let clean: Vec<&str> = b
        .hash_pairs
        .iter()
        .filter(|p| {
            p.prod_sha256 == p.stage_sha256
                && p.prod_sha256 == p.backup_sha256
                && p.prod_sha256 == p.hotfix_sha256
                && p.prod_ref_key == p.stage_ref_key
                && p.prod_ref_key == p.retry_ref_key
        })
        .map(|p| p.artifact.as_str())
        .collect();
    assert_eq!(clean, vec!["billing-worker", "audit-agent"]);

    // 1C OData exact kopeck sums.
    let init_nonzero = b.invoices_initial.iter().filter(|r| r.sum_bank_kop != r.sum_invoice_kop).count();
    let init_delta: i64 = b.invoices_initial.iter().map(|r| r.sum_bank_kop - r.sum_invoice_kop).sum();
    let fup_delta: i64 = b.invoices_followup.iter().map(|r| r.sum_bank_kop - r.sum_invoice_kop).sum();
    assert_eq!(init_nonzero, 7);
    assert_eq!(init_delta, -635_006);
    assert_eq!(fup_delta, -50_000);
    assert_eq!(init_delta + fup_delta, -685_006);
    assert_eq!(b.invoices_initial.get(23).map(|r| r.number.as_str()), Some("СЧ-0024"));

    // MIS lab oracle checks.
    let hh_t0 = b
        .lab_samples
        .iter()
        .filter(|s| s.day_offset == 0 && s.marker.starts_with("СРБ") && s.flag == "HH")
        .count();
    assert_eq!(hh_t0, 3);
    let cr_t14: Vec<i64> = b
        .lab_samples
        .iter()
        .filter(|s| s.day_offset == 14 && s.marker == "Креатинин")
        .map(|s| s.value_tenths)
        .collect();
    assert_eq!(cr_t14, vec![1290, 1550, 1300, 1305]);
    let crp_t21: Vec<i64> = b
        .lab_samples
        .iter()
        .filter(|s| s.day_offset == 21 && s.marker.starts_with("СРБ"))
        .map(|s| s.value_tenths)
        .collect();
    assert_eq!(crp_t21, vec![32, 37, 10, 47]);
    assert_eq!(oracle_questions(WorkloadId::MisClinical).len(), 5);
}

#[test]
fn five_arm_benchmark_table_and_invariants() {
    let bundle = build_workloads();
    let reports = evaluate_all(&bundle).expect("evaluate all");
    assert_eq!(reports.len(), 15);
    println!(
        "\n=== 5-ARM MULTI-TURN BENCHMARK (o200k_calibrated_offline, 90% cache discount) ==="
    );
    println!(
        "{:<13} {:<3} {:>9} {:>9} {:>9} {:>9} {:>8} {:>9} {:>9} {:>8} {:>8}",
        "Workload", "Arm", "UniqBytes", "CumBytes", "UncachTok", "CachedTok",
        "Hit2..5%", "BlkCach", "CostIdx%", "RawShat", "HdlHex"
    );
    for r in &reports {
        let m = &r.metrics;
        println!(
            "{:<13} {:<3} {:>9} {:>9} {:>9} {:>9} {:>7.2}% {:>9} {:>8.2}% {:>8} {:>8}",
            r.workload.slug(),
            r.arm.code(),
            m.unique_wire_bytes,
            m.o200k.total_wire_bytes,
            m.o200k.total_uncached_tokens,
            m.o200k.total_cached_tokens,
            f64::from(m.o200k.followup_cache_hit_bps) / 100.0,
            m.o200k.total_block_aligned_cached_tokens,
            f64::from(m.cost_index_vs_raw_bps) / 100.0,
            m.entropy_cumulative.shattered_tokens,
            m.entropy_cumulative.handle_hex_tokens,
        );
        match r.arm {
            ArmId::A => assert!(m.entropy_cumulative.shattered_tokens > 0),
            ArmId::B => {
                assert_eq!(m.entropy_cumulative.shattered_tokens, 0);
                assert!(m.entropy_cumulative.handle_hex_tokens > 0);
            }
            ArmId::C1 | ArmId::C2 | ArmId::D => {
                assert_eq!(m.entropy_cumulative.shattered_tokens, 0);
                assert_eq!(m.entropy_cumulative.handle_hex_tokens, 0);
                assert!(r.system_prompt.contains(SYSTEM_PROMPT_PRIMER));
                let lcps: Vec<usize> = m.o200k.per_turn.iter().skip(1).map(|t| t.byte_lcp).collect();
                assert!(lcps.windows(2).all(|w| w[0] <= w[1]), "byte_lcp must be monotonic");
            }
        }
    }
    println!("\n=== CL100K CROSS-CHECK (total_tokens / cost_tenths / hit2..5%) ===");
    for r in &reports {
        println!(
            "{:<13} {:<3} tok={} uncached={} cached={} hit2..5={:.2}% cost_tenths={}",
            r.workload.slug(),
            r.arm.code(),
            r.metrics.cl100k.total_tokens,
            r.metrics.cl100k.total_uncached_tokens,
            r.metrics.cl100k.total_cached_tokens,
            f64::from(r.metrics.cl100k.followup_cache_hit_bps) / 100.0,
            r.metrics.cl100k.total_billable_cost_tenths,
        );
    }
}

proptest! {
    #[test]
    fn encode_decode_round_trips_arbitrary_text_and_handles(
        parts in proptest::collection::vec(
            prop_oneof![
                "([a-zA-Zа-яА-Я @0-9]{0,12})",
                Just(ref_canon_str(RefKind::Env, "a1b2c3d4")),
                Just(RefHandle::build(RefKind::Sha256, "d7b9209a1725", b"d7b9209a1725087d5e3840c4b16f92a3c8d4e1f05a7b2c3d4e5f6a7b8c9d0e12").expect("sha passport").as_str().to_string()),
                Just(ref_canon_str(RefKind::Uuid, "550e8400e29b")),
                Just("@O1".to_string()),
                Just("@@H2".to_string()),
                Just("@O99".to_string()),
                Just("@Z7".to_string()),
            ],
            0..12
        )
    ) {
        let input = parts.concat();
        let expected = compact_handles(input.clone(), |_| {});
        let mut aliaser = AppendOnlyAliaser::new();
        let encoded = aliaser
            .encode_text(&input, |h| match h.kind() {
                RefKind::Sha256 | RefKind::Hash | RefKind::Uuid => AliasKind::Hash,
                _ => AliasKind::Company,
            }, 1)
            .expect("encode ok");
        let decoded = aliaser.decode_text(&encoded);
        prop_assert_eq!(decoded, expected);
    }

    #[test]
    fn tokenizer_concat_is_lossless(text in "[a-zA-Zа-яА-Я0-9@_{}:,\\-\\.\n\t ]{0,160}") {
        for profile in [TokenizationProfile::O200kCalibrated, TokenizationProfile::Cl100kCalibrated] {
            let tokens = tokenize_calibrated(&text, profile);
            prop_assert_eq!(tokens.concat(), text.clone());
        }
    }
}

mod linear_tokenizer_fastpath_tests {
    use broxy_vault::{HANDLE_PREFIX, HANDLE_SUFFIX};
    use broxy_wire_opt::domain::tokenizer::{
        CACHE_BLOCK_SIZE_TOKENS, MIN_CACHE_BLOCK_PREFIX_TOKENS,
    };
    use broxy_wire_opt::{
        PrefixCacheMetrics, TokenizationProfile, TurnCacheStat, WireOptError,
        common_byte_prefix_len, common_token_prefix_len, compute_prefix_cache_metrics,
        estimate_tokens, tokenize_calibrated,
    };

    const PROFILES: [TokenizationProfile; 2] = [
        TokenizationProfile::O200kCalibrated,
        TokenizationProfile::Cl100kCalibrated,
    ];

    fn ref_cyrillic_chunk(profile: TokenizationProfile) -> usize {
        match profile {
            TokenizationProfile::O200kCalibrated => 3,
            TokenizationProfile::Cl100kCalibrated => 2,
        }
    }

    fn ref_ascii_word_chunk(profile: TokenizationProfile) -> usize {
        match profile {
            TokenizationProfile::O200kCalibrated => 8,
            TokenizationProfile::Cl100kCalibrated => 5,
        }
    }

    fn ref_is_cyrillic(ch: char) -> bool {
        ('\u{0400}'..='\u{04FF}').contains(&ch)
    }

    fn ref_count_while(s: &str, pred: impl Fn(char) -> bool) -> usize {
        s.chars().take_while(|c| pred(*c)).map(char::len_utf8).sum()
    }

    fn ref_take_chars_byte_len(s: &str, pred: impl Fn(char) -> bool, max_chars: usize) -> usize {
        s.chars()
            .take(max_chars)
            .take_while(|c| pred(*c))
            .map(char::len_utf8)
            .sum()
    }

    fn ref_is_hex_shatter_run(run: &str) -> bool {
        if run.len() < 8 || !run.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let has_digit = run.bytes().any(|b| b.is_ascii_digit());
        let has_hex_letter = run.bytes().any(|b| matches!(b, b'a'..=b'f' | b'A'..=b'F'));
        (has_digit && has_hex_letter) || run.len() >= 24
    }

    fn ref_next_token_byte_len(rest: &str, profile: TokenizationProfile) -> usize {
        let Some(ch) = rest.chars().next() else {
            return 0;
        };
        if ch == '\n' || ch == '\r' || ch == '\t' {
            return ch.len_utf8();
        }
        if ch == '{' && rest.starts_with("{{") {
            return 2;
        }
        if ch == '}' && rest.starts_with("}}") {
            return 2;
        }
        if ch.is_ascii_alphanumeric() {
            let run_len = ref_count_while(rest, |c| c.is_ascii_alphanumeric());
            let run = rest.get(..run_len).unwrap_or("");
            if ref_is_hex_shatter_run(run) {
                return run_len.min(2);
            }
            if ch.is_ascii_digit() {
                return ref_count_while(rest, |c| c.is_ascii_digit()).min(3);
            }
            return ref_count_while(rest, |c| c.is_ascii_alphabetic())
                .min(ref_ascii_word_chunk(profile));
        }
        if ref_is_cyrillic(ch) {
            return ref_take_chars_byte_len(rest, ref_is_cyrillic, ref_cyrillic_chunk(profile));
        }
        ch.len_utf8()
    }

    fn ref_tokenize_calibrated(text: &str, profile: TokenizationProfile) -> Vec<String> {
        let mut tokens = Vec::new();
        let mut idx = 0;
        while idx < text.len() {
            let Some(rest) = text.get(idx..) else {
                break;
            };
            let Some(ch) = rest.chars().next() else {
                break;
            };
            if ch == ' ' {
                let space_run = ref_count_while(rest, |c| c == ' ');
                if space_run == 1 && rest.len() > 1 {
                    let next_idx = idx + 1;
                    if let Some(after) = text.get(next_idx..) {
                        let next_len = ref_next_token_byte_len(after, profile);
                        if let Some(tok) = text.get(idx..next_idx + next_len) {
                            tokens.push(tok.to_string());
                            idx = next_idx + next_len;
                            continue;
                        }
                    }
                }
                if let Some(tok) = text.get(idx..idx + space_run) {
                    tokens.push(tok.to_string());
                }
                idx += space_run;
                continue;
            }
            let step = ref_next_token_byte_len(rest, profile);
            if let Some(tok) = text.get(idx..idx + step) {
                tokens.push(tok.to_string());
            }
            idx += step;
        }
        tokens
    }

    fn ref_ratio_bps(numerator: usize, denominator: usize) -> u32 {
        if denominator == 0 {
            return 0;
        }
        let num = u128::try_from(numerator).unwrap_or(0);
        let den = u128::try_from(denominator).unwrap_or(1);
        let scaled = num.saturating_mul(10_000) / den;
        u32::try_from(scaled).unwrap_or(10_000)
    }

    fn ref_compute_prefix_cache_metrics(
        turn_prompts: &[String],
        profile: TokenizationProfile,
    ) -> Result<PrefixCacheMetrics, WireOptError> {
        if turn_prompts.is_empty() {
            return Err(WireOptError::EmptyTranscript);
        }
        let mut per_turn = Vec::with_capacity(turn_prompts.len());
        let mut prev_text: Option<&str> = None;
        let mut prev_tokens: Vec<String> = Vec::new();
        let mut total_wire_bytes = 0usize;
        let mut total_tokens = 0usize;
        let mut total_cached_tokens = 0usize;
        let mut total_uncached_tokens = 0usize;
        let mut total_block_aligned_cached_tokens = 0usize;
        let mut total_billable_cost_tenths = 0usize;
        let mut followup_total = 0usize;
        let mut followup_cached = 0usize;

        for (idx, prompt) in turn_prompts.iter().enumerate() {
            let tokens = ref_tokenize_calibrated(prompt, profile);
            let (byte_lcp, cached_tokens) = match prev_text {
                Some(prev) => (
                    common_byte_prefix_len(prev, prompt),
                    common_token_prefix_len(&prev_tokens, &tokens),
                ),
                None => (0, 0),
            };
            let block_aligned = if cached_tokens >= MIN_CACHE_BLOCK_PREFIX_TOKENS {
                (cached_tokens / CACHE_BLOCK_SIZE_TOKENS) * CACHE_BLOCK_SIZE_TOKENS
            } else {
                0
            };
            let turn_total = tokens.len();
            let uncached = turn_total.saturating_sub(cached_tokens);
            let cost_tenths = uncached.saturating_mul(10).saturating_add(cached_tokens);
            if idx > 0 {
                followup_total = followup_total.saturating_add(turn_total);
                followup_cached = followup_cached.saturating_add(cached_tokens);
            }
            total_wire_bytes = total_wire_bytes.saturating_add(prompt.len());
            total_tokens = total_tokens.saturating_add(turn_total);
            total_cached_tokens = total_cached_tokens.saturating_add(cached_tokens);
            total_uncached_tokens = total_uncached_tokens.saturating_add(uncached);
            total_block_aligned_cached_tokens =
                total_block_aligned_cached_tokens.saturating_add(block_aligned);
            total_billable_cost_tenths = total_billable_cost_tenths.saturating_add(cost_tenths);
            let turn_num =
                u32::try_from(idx + 1).map_err(|_| WireOptError::CounterExhausted('T'))?;
            per_turn.push(TurnCacheStat {
                turn: turn_num,
                wire_bytes: prompt.len(),
                total_tokens: turn_total,
                byte_lcp,
                cached_tokens,
                uncached_tokens: uncached,
                block_aligned_cached_tokens: block_aligned,
                billable_cost_tenths: cost_tenths,
            });
            prev_text = Some(prompt.as_str());
            prev_tokens = tokens;
        }

        Ok(PrefixCacheMetrics {
            profile,
            total_wire_bytes,
            total_tokens,
            total_cached_tokens,
            total_uncached_tokens,
            total_block_aligned_cached_tokens,
            total_billable_cost_tenths,
            followup_cache_hit_bps: ref_ratio_bps(followup_cached, followup_total),
            overall_cache_hit_bps: ref_ratio_bps(total_cached_tokens, total_tokens),
            per_turn,
        })
    }

    fn repeat_to_len(pattern: &str, len: usize) -> String {
        pattern.chars().cycle().take(len).collect()
    }

    fn push_hex_family_cases(out: &mut Vec<String>) {
        let lengths = [
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 22, 23, 24, 25, 26, 27, 32, 64,
        ];
        for len in lengths {
            out.push(repeat_to_len("deadbeef01234567", len));
            out.push(repeat_to_len("DEADBEEF01234567", len));
            out.push(repeat_to_len("0123456789", len));
            out.push(repeat_to_len("abcdefABCDEF", len));
            if len >= 2 {
                out.push(format!("a{}", "0".repeat(len - 1)));
                out.push(format!("{}f", "0".repeat(len - 1)));
                out.push(format!("0{}", "a".repeat(len - 1)));
                out.push(format!("{}9", "a".repeat(len - 1)));
            }
        }
    }

    fn push_non_hex_and_space_cases(out: &mut Vec<String>) {
        for len in [7, 8, 9, 10, 23, 24, 25, 32, 64] {
            let hex = repeat_to_len("deadbeef01234567", len);
            let digits = repeat_to_len("0123456789", len);
            let letters = repeat_to_len("abcdef", len);
            out.push(format!("z{hex}"));
            out.push(format!("zzzz{hex}"));
            out.push(format!("{hex}z"));
            out.push(format!("z{hex}z"));
            out.push(format!(" {hex}"));
            out.push(format!("  {hex}"));
            out.push(format!(" z{hex}"));
            out.push(format!(" {digits}"));
            out.push(format!(" {letters}"));
            for split in [len / 2, len.saturating_sub(8), len.saturating_sub(7)] {
                if let (Some(head), Some(tail)) = (hex.get(..split), hex.get(split..)) {
                    out.push(format!("{head}g{tail}"));
                    out.push(format!(" {head}Z{tail}"));
                }
            }
        }
    }

    fn push_unicode_and_control_cases(out: &mut Vec<String>) {
        let fixed = [
            "",
            " ",
            "  ",
            "   ",
            "\n",
            "\r",
            "\t",
            " \n",
            " \r",
            " \t",
            "  \n",
            " \r\n\t ",
            "{{",
            "}}",
            "{{{",
            "}}}",
            "{",
            "}",
            " {",
            " {{",
            " }}",
            " }",
            "  {{",
            "  }}",
            "a",
            "1",
            " a",
            " 1",
            "  a",
            "  1",
            "a ",
            "1 ",
            "deadbeef01",
            " deadbeef01",
            "  deadbeef01",
            "🚀",
            " 🚀",
            "  🚀",
            "日本語",
            " 日本語",
            "cafédeadbeef01",
            "\u{03FF}\u{0400}\u{04FF}\u{0500}",
            " \u{0400}\u{0401}\u{0402}\u{04FF}",
            "приветdeadbeef01мир",
            " deadbeef01привет",
        ];
        for sample in fixed {
            out.push(sample.to_string());
        }
        let hex32 = repeat_to_len("0123456789abcdef", 32);
        out.push(format!("{HANDLE_PREFIX}sha_deadbeef01{HANDLE_SUFFIX}"));
        out.push(format!(" {HANDLE_PREFIX}sha_deadbeef01{HANDLE_SUFFIX} "));
        out.push(format!(
            "{HANDLE_PREFIX}sha_{hex32}{HANDLE_SUFFIX}  сверка\r\n\t@O123"
        ));
        let cyr = "абвгдежзийклмнопрстуфхцчшщ";
        for count in 1..=10 {
            let word: String = cyr.chars().take(count).collect();
            out.push(word.clone());
            out.push(format!(" {word}"));
            out.push(format!("  {word}"));
        }
    }

    fn push_pseudo_random_cases(out: &mut Vec<String>) {
        let alphabet: [char; 32] = [
            ' ', ' ', '0', '1', '9', 'a', 'b', 'f', 'A', 'F', 'g', 'z', 'Z', '{', '}', '\n', '\r',
            '\t', 'а', 'б', 'в', 'г', 'д', 'е', 'ж', 'з', '@', '_', ':', '-', '🚀', '日',
        ];
        let mut state: u64 = 0x5EED_CAFE_1234_5678;
        for case_idx in 0..80usize {
            let len = (case_idx * 7 + 5) % 96 + 1;
            let mut s = String::new();
            for _ in 0..len {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let idx = usize::try_from((state >> 32) % 32).unwrap_or(0);
                if let Some(&ch) = alphabet.get(idx) {
                    s.push(ch);
                }
            }
            out.push(s);
        }
    }

    fn build_oracle_corpus() -> Vec<String> {
        let mut out = Vec::new();
        push_hex_family_cases(&mut out);
        push_non_hex_and_space_cases(&mut out);
        push_unicode_and_control_cases(&mut out);
        push_pseudo_random_cases(&mut out);
        out
    }

    #[test]
    fn oracle_equivalence_across_300_plus_diverse_inputs() {
        let corpus = build_oracle_corpus();
        assert!(
            corpus.len() >= 300,
            "oracle corpus must have >=300 inputs, got {}",
            corpus.len()
        );
        for profile in PROFILES {
            for sample in &corpus {
                let expected = ref_tokenize_calibrated(sample, profile);
                let actual = tokenize_calibrated(sample, profile);
                assert_eq!(
                    actual, expected,
                    "token mismatch for profile={profile:?} input={sample:?}"
                );
                assert_eq!(
                    estimate_tokens(sample, profile),
                    expected.len(),
                    "estimate_tokens mismatch for profile={profile:?} input={sample:?}"
                );
                assert_eq!(
                    actual.concat(),
                    *sample,
                    "concat mismatch for profile={profile:?} input={sample:?}"
                );
            }
        }
    }

    #[test]
    fn prefix_cache_metrics_matches_reference_oracle() {
        let sha = repeat_to_len("deadbeef01234567", 64);
        let hex24 = repeat_to_len("deadbeef01234567", 24);
        let zeros24 = "0".repeat(24);
        let big_block =
            format!("{HANDLE_PREFIX}sha_{sha}{HANDLE_SUFFIX} сверка реестра 1234567890 ").repeat(32);
        let transcripts: [Vec<String>; 6] = [
            vec![],
            vec!["".to_string()],
            vec![format!(" deadbeef01 {sha} привет\n\t\r{{{{}}}}")],
            vec![
                format!("T1 {big_block}"),
                format!("T1 {big_block}\nT2  zzzz{hex24} {zeros24}"),
                format!("T1 {big_block}\nT2  zzzz{hex24} {zeros24}\nT3 🚀 日本語"),
            ],
            vec![
                "prefix deadbeef01234567 alpha".to_string(),
                "prefix deadbeef01234567 beta".to_string(),
                "diverged  completely   разный".to_string(),
            ],
            vec![
                "a1b2c3d4e5f60718 ".repeat(10),
                "a1b2c3d4e5f60718".to_string(),
                "a1b2c3d4e5f60718 short".to_string(),
                "".to_string(),
            ],
        ];
        for profile in PROFILES {
            for turns in &transcripts {
                let expected = ref_compute_prefix_cache_metrics(turns, profile);
                let actual = compute_prefix_cache_metrics(turns, profile);
                assert_eq!(actual, expected, "metrics mismatch for profile={profile:?}");
            }
        }
        let left = tokenize_calibrated(" deadbeef01 alpha", TokenizationProfile::O200kCalibrated);
        let right = tokenize_calibrated(" deadbeef01 beta", TokenizationProfile::O200kCalibrated);
        assert_eq!(common_token_prefix_len(&left, &right), 4);
    }

    #[test]
    fn linear_stress_test_65536_bytes_hex_and_alnum() {
        let hex_64k = "a1b2c3d4".repeat(8192);
        let spaced_hex_64k = format!(" {hex_64k}");
        let digits_64k = format!("{}012345", "0123456789".repeat(6553));
        let alpha_64k = "abcdefgh".repeat(8192);
        let mixed_alnum_64k = "xyz01234".repeat(8192);

        assert_eq!(hex_64k.len(), 65_536);
        assert_eq!(digits_64k.len(), 65_536);
        assert_eq!(alpha_64k.len(), 65_536);
        assert_eq!(mixed_alnum_64k.len(), 65_536);

        for profile in PROFILES {
            let expected_alpha = match profile {
                TokenizationProfile::O200kCalibrated => 8192,
                TokenizationProfile::Cl100kCalibrated => 13_108,
            };
            let cases: [(&str, &str, usize); 5] = [
                ("hex_64k", &hex_64k, 32_771),
                ("spaced_hex_64k", &spaced_hex_64k, 32_771),
                ("digits_64k", &digits_64k, 32_765),
                ("alpha_64k", &alpha_64k, expected_alpha),
                ("mixed_alnum_64k", &mixed_alnum_64k, 24_576),
            ];
            for (name, input, expected_len) in cases {
                let est = estimate_tokens(input, profile);
                let toks = tokenize_calibrated(input, profile);
                assert_eq!(est, expected_len, "{name} estimate ({profile:?})");
                assert_eq!(toks.len(), expected_len, "{name} len ({profile:?})");
                assert_eq!(toks.concat(), input, "{name} concat ({profile:?})");
            }
            let turns = [hex_64k.clone(), format!("{hex_64k} tail")];
            let metrics = compute_prefix_cache_metrics(&turns, profile).expect("64k cache metrics");
            assert_eq!(metrics.per_turn.len(), 2);
            assert_eq!(metrics.per_turn.first().map(|t| t.total_tokens), Some(32_771));
            assert_eq!(metrics.per_turn.get(1).map(|t| t.cached_tokens), Some(32_771));
            assert_eq!(metrics.per_turn.get(1).map(|t| t.total_tokens), Some(32_772));
        }
    }
}

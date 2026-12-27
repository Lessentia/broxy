//! Differential parity and linear-time regression tests for `estimate_entropy_load`
//! and `render_labs_coproc` against the baseline `40d33fcb1d21` semantics.

use broxy_vault::{HANDLE_PREFIX, HANDLE_SUFFIX, MAX_HANDLE_BYTES, RefHandle, RefKind};
use broxy_wire_opt::domain::arms_render::{TurnPayload, synth_handle};
use broxy_wire_opt::domain::arms_render_labs::render_labs_coproc;
use broxy_wire_opt::{
    AliasKind, AppendOnlyAliaser, CanonicalRef, EntropyLoad, LabSample, TokenizationProfile,
    WireOptError, build_workloads, estimate_entropy_load, estimate_tokens,
};
use proptest::prelude::*;

/// Exact `40d33fcb1d21` reference implementation of `estimate_entropy_load` (unoptimized oracle).
fn oracle_estimate_entropy_load(text: &str, profile: TokenizationProfile) -> EntropyLoad {
    let mut load = EntropyLoad::default();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(rest) = text.get(i..)
            && rest.starts_with("{{ref:")
            && let Some(close) = rest.find("}}")
            && let Some(handle_str) = rest.get(..close + 2)
            && RefHandle::parse(handle_str).is_ok()
        {
            if let Some(body) = handle_str
                .strip_prefix("{{ref:")
                .and_then(|s| s.strip_suffix("}}"))
                && let Some((_, id_and_meta)) = body.split_once('_')
            {
                let hex_id = id_and_meta.split('|').next().unwrap_or("");
                load.handle_hex_tokens = load
                    .handle_hex_tokens
                    .saturating_add(estimate_tokens(hex_id, profile));
            }
            i += close + 2;
            continue;
        }
        if let Some(uuid_str) = oracle_match_uuid_at(text, i) {
            load.uuids_exposed = load.uuids_exposed.saturating_add(1);
            load.shattered_tokens = load
                .shattered_tokens
                .saturating_add(estimate_tokens(uuid_str, profile));
            i += 36;
            continue;
        }
        if let Some(b) = bytes.get(i)
            && b.is_ascii_hexdigit()
            && !oracle_is_prev_alnum(bytes, i)
        {
            let mut run_end = i;
            while let Some(rb) = bytes.get(run_end) {
                if !rb.is_ascii_hexdigit() {
                    break;
                }
                run_end += 1;
            }
            if !oracle_is_next_alnum(bytes, run_end)
                && let Some(run) = text.get(i..run_end)
            {
                oracle_classify_run(run, profile, &mut load);
            }
            i = run_end;
            continue;
        }
        i += text
            .get(i..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
    }
    load
}

fn oracle_classify_run(run: &str, profile: TokenizationProfile, load: &mut EntropyLoad) {
    let all_digits = run.bytes().all(|b| b.is_ascii_digit());
    let len = run.len();
    if all_digits && len == 20 {
        load.bank_accounts_exposed = load.bank_accounts_exposed.saturating_add(1);
        load.shattered_tokens = load
            .shattered_tokens
            .saturating_add(estimate_tokens(run, profile));
    } else if all_digits && matches!(len, 10 | 12 | 16) {
        load.tax_or_oms_ids_exposed = load.tax_or_oms_ids_exposed.saturating_add(1);
        load.shattered_tokens = load
            .shattered_tokens
            .saturating_add(estimate_tokens(run, profile));
    } else if len >= 32 {
        load.hex_digests_exposed = load.hex_digests_exposed.saturating_add(1);
        load.shattered_tokens = load
            .shattered_tokens
            .saturating_add(estimate_tokens(run, profile));
    }
}

fn oracle_match_uuid_at(text: &str, start: usize) -> Option<&str> {
    let bytes = text.as_bytes();
    if oracle_is_prev_alnum(bytes, start) || oracle_is_next_alnum(bytes, start.saturating_add(36)) {
        return None;
    }
    let slice = text.get(start..start.checked_add(36)?)?;
    let dashes = [8usize, 13, 18, 23];
    for (idx, b) in slice.as_bytes().iter().enumerate() {
        let expect_dash = dashes.contains(&idx);
        if expect_dash && *b != b'-' {
            return None;
        }
        if !expect_dash && !b.is_ascii_hexdigit() {
            return None;
        }
    }
    Some(slice)
}

fn oracle_is_prev_alnum(bytes: &[u8], idx: usize) -> bool {
    idx > 0 && bytes.get(idx - 1).is_some_and(u8::is_ascii_alphanumeric)
}

fn oracle_is_next_alnum(bytes: &[u8], idx: usize) -> bool {
    bytes.get(idx).is_some_and(u8::is_ascii_alphanumeric)
}

/// Exact `40d33fcb1d21` reference implementation of `render_labs_coproc` (quadratic oracle).
fn oracle_render_labs_coproc(
    aliaser: &mut AppendOnlyAliaser,
    samples: &[LabSample],
    batch: u8,
    turn: u32,
) -> Result<TurnPayload, WireOptError> {
    let prev_len = aliaser.ledger().len();
    let mut out = format!("COPROC mis_batch{batch} (T+Nd vs first observed baseline):\n");
    for s in samples.iter().filter(|x| x.batch == batch) {
        let raw = synth_handle(RefKind::Env, &s.patient_tag);
        let parsed = RefHandle::parse(&raw)?;
        let canon = CanonicalRef::from_handle(&parsed)?;
        let (tok, _) = aliaser.assign(AliasKind::Patient, &canon, turn)?;
        let pt = tok.as_str();
        let val = oracle_format_tenths(s.value_tenths);
        let baseline = samples
            .iter()
            .find(|b| b.patient_tag == s.patient_tag && b.marker == s.marker)
            .map_or(s.value_tenths, |b| b.value_tenths);
        let delta = s.value_tenths - baseline;
        let pct = if baseline > 0 {
            (delta * 100) / baseline
        } else {
            0
        };
        out.push_str(&format!(
            "{pt}\tT+{}d\t{}\t{val}\t{}({pct:+}%)\t{}\n",
            s.day_offset,
            s.marker,
            oracle_format_tenths(delta),
            s.flag
        ));
    }
    let delta_bindings = aliaser.ledger_since(prev_len);
    let legend_delta = if delta_bindings.is_empty() {
        String::new()
    } else {
        let mut legend = String::from("NEW_ALIASES:");
        for binding in delta_bindings {
            legend.push(' ');
            legend.push_str(binding.token.as_str());
            legend.push('=');
            legend.push_str(&binding.target.lookup_key());
        }
        legend
    };
    Ok(TurnPayload {
        data_block: out,
        legend_delta,
    })
}

fn oracle_format_tenths(v: i64) -> String {
    let sign = if v < 0 { "-" } else { "" };
    let abs = v.abs();
    format!("{sign}{}.{}", abs / 10, abs % 10)
}

fn make_sample(
    batch: u8,
    patient_tag: &str,
    day_offset: u16,
    marker: &str,
    value_tenths: i64,
    flag: &str,
) -> LabSample {
    LabSample {
        batch,
        patient_tag: patient_tag.to_string(),
        patient_uuid: "c1000000-0000-4000-8000-000000000101".to_string(),
        oms_number: "7745123456789012".to_string(),
        encounter_uuid: "d2000000-0000-4000-8000-000000000100".to_string(),
        semd_iso: "2026-10-03T08:15:00+03:00".to_string(),
        day_offset,
        marker: marker.to_string(),
        unit: "мг/л".to_string(),
        value_tenths,
        ref_low_tenths: 0,
        ref_high_tenths: 50,
        flag: flag.to_string(),
        note: "Плановый контроль".to_string(),
    }
}

fn ref_token(kind: RefKind, hex_id: &str) -> String {
    format!("{HANDLE_PREFIX}{}_{hex_id}{HANDLE_SUFFIX}", kind.tag())
}

fn ref_token_with_meta(kind: RefKind, hex_id: &str, meta: &str) -> String {
    format!(
        "{HANDLE_PREFIX}{}_{hex_id}|{meta}{HANDLE_SUFFIX}",
        kind.tag()
    )
}

#[test]
fn entropy_load_matches_baseline_oracle_on_edge_cases() {
    let env_a101 = ref_token(RefKind::Env, "a101");
    let sha_a1b2 = ref_token(RefKind::Sha256, "a1b2c3d4");
    let sha_dead = ref_token(RefKind::Sha256, "deadbeef");
    let uuid_550e = ref_token(RefKind::Uuid, "550e8400e29b");
    let sec_dead = ref_token(RefKind::Secret, "deadbeef");
    let valid_sha = ref_token_with_meta(RefKind::Sha256, "d7b9209a1725", "len=64|d7b9..0e12");

    let meta_budget =
        MAX_HANDLE_BYTES - ref_token_with_meta(RefKind::Sha256, "d7b9209a1725", "").len();
    let exact_max_meta = "a".repeat(meta_budget);
    let exact_96_handle = ref_token_with_meta(RefKind::Sha256, "d7b9209a1725", &exact_max_meta);
    assert_eq!(exact_96_handle.len(), MAX_HANDLE_BYTES);
    assert!(RefHandle::parse(&exact_96_handle).is_ok());
    let over_96_handle = ref_token_with_meta(
        RefKind::Sha256,
        "d7b9209a1725",
        &format!("{exact_max_meta}a"),
    );
    assert_eq!(over_96_handle.len(), MAX_HANDLE_BYTES + 1);
    assert!(RefHandle::parse(&over_96_handle).is_err());

    let long_gap_250 = format!("{HANDLE_PREFIX}{} {HANDLE_SUFFIX}", "x".repeat(250));
    let long_gap_then_valid = format!("{HANDLE_PREFIX}{}{env_a101}", "x".repeat(250));
    let long_gap_with_sha = format!(
        "{HANDLE_PREFIX}{} {} {HANDLE_SUFFIX}",
        "a1b2c3d4".repeat(8),
        "z".repeat(220)
    );
    let many_nested_then_long_gap = format!(
        "{}{}{HANDLE_SUFFIX}",
        HANDLE_PREFIX.repeat(25),
        "y".repeat(240)
    );

    let cases: Vec<String> = vec![
        String::new(),
        env_a101.clone(),
        format!("{valid_sha}{uuid_550e}{sec_dead}"),
        exact_96_handle,
        over_96_handle,
        format!("{HANDLE_PREFIX}{HANDLE_PREFIX}abc{HANDLE_SUFFIX}"),
        format!("{HANDLE_PREFIX}{env_a101}"),
        format!("{HANDLE_PREFIX}{HANDLE_PREFIX}{sha_dead}{HANDLE_SUFFIX}"),
        format!("{HANDLE_PREFIX}bad{HANDLE_SUFFIX}{env_a101}"),
        format!("{HANDLE_PREFIX}bad{HANDLE_SUFFIX}}}{env_a101}"),
        format!("{env_a101}}}{sha_a1b2}"),
        format!("{HANDLE_SUFFIX} {HANDLE_PREFIX}env_a101 {HANDLE_PREFIX}abc"),
        HANDLE_PREFIX.repeat(120),
        long_gap_250,
        long_gap_then_valid,
        long_gap_with_sha,
        many_nested_then_long_gap,
        format!(
            "СЭМД 🔒 {HANDLE_PREFIX}привет{env_a101} р/с 40702810938000012345 ИНН 7701234567 \
             ОМС 7745123456789012 UUID 550e8400-e29b-41d4-a716-446655440000 SHA {} {HANDLE_PREFIX}незакрыт",
            "0123456789abcdef".repeat(4)
        ),
    ];

    for profile in [
        TokenizationProfile::O200kCalibrated,
        TokenizationProfile::Cl100kCalibrated,
    ] {
        for case in &cases {
            assert_eq!(
                estimate_entropy_load(case, profile),
                oracle_estimate_entropy_load(case, profile),
                "entropy load parity mismatch for profile {profile:?} on input len {}",
                case.len()
            );
        }
    }
}

#[test]
fn entropy_load_handles_thousands_of_unclosed_refs_linearly() {
    let sha = "0123456789abcdef".repeat(4);
    let uuid = "550e8400-e29b-41d4-a716-446655440000";
    let env_a101 = ref_token(RefKind::Env, "a101");

    // 20,000 unclosed `{{ref:` with no closing `}}` after the initial valid handle.
    let unclosed = format!(
        "{env_a101} {}{} {sha} {uuid}",
        HANDLE_PREFIX.repeat(20_000),
        "текст "
    );
    let got_unclosed = estimate_entropy_load(&unclosed, TokenizationProfile::O200kCalibrated);
    assert_eq!(got_unclosed.hex_digests_exposed, 1);
    assert_eq!(got_unclosed.uuids_exposed, 1);
    assert_eq!(
        got_unclosed.handle_hex_tokens,
        estimate_tokens("a101", TokenizationProfile::O200kCalibrated)
    );
    assert_eq!(
        got_unclosed.shattered_tokens,
        estimate_tokens(&sha, TokenizationProfile::O200kCalibrated)
            + estimate_tokens(uuid, TokenizationProfile::O200kCalibrated)
    );

    // 20,000 unclosed `{{ref:` followed by a single distant `}}` forming one innermost valid handle.
    let trailing_close = format!("{}env_b202{HANDLE_SUFFIX}", HANDLE_PREFIX.repeat(20_000));
    let got_trailing = estimate_entropy_load(&trailing_close, TokenizationProfile::O200kCalibrated);
    assert_eq!(got_trailing.hex_digests_exposed, 0);
    assert_eq!(got_trailing.uuids_exposed, 0);
    assert_eq!(
        got_trailing.handle_hex_tokens,
        estimate_tokens("b202", TokenizationProfile::O200kCalibrated)
    );
}

#[test]
fn render_labs_coproc_matches_baseline_oracle_across_workloads_and_duplicates()
-> Result<(), WireOptError> {
    let bundle = build_workloads();
    let mut actual_aliaser = AppendOnlyAliaser::new();
    let mut oracle_aliaser = AppendOnlyAliaser::new();
    for (batch, turn) in [(1u8, 1u32), (2, 3), (3, 5)] {
        let actual = render_labs_coproc(&mut actual_aliaser, &bundle.lab_samples, batch, turn)?;
        let expected =
            oracle_render_labs_coproc(&mut oracle_aliaser, &bundle.lab_samples, batch, turn)?;
        assert_eq!(actual.data_block, expected.data_block);
        assert_eq!(actual.legend_delta, expected.legend_delta);
    }

    // Multiple patients, out-of-order batches, duplicate markers in same and later batches,
    // plus zero and negative baselines.
    let custom = vec![
        make_sample(2, "pt_a", 5, "СРБ", 200, "H"),
        make_sample(1, "pt_a", 0, "СРБ", 100, "N"),
        make_sample(1, "pt_a", 2, "СРБ", 300, "HH"),
        make_sample(1, "pt_b", 0, "Глюкоза", 0, "N"),
        make_sample(1, "pt_b", 3, "Глюкоза", 55, "N"),
        make_sample(1, "pt_c", 0, "Калий", -15, "L"),
        make_sample(2, "pt_c", 7, "Калий", 40, "N"),
        make_sample(2, "pt_b", 10, "СРБ", 80, "H"),
    ];
    let mut custom_actual_aliaser = AppendOnlyAliaser::new();
    let mut custom_oracle_aliaser = AppendOnlyAliaser::new();
    for (batch, turn) in [(1u8, 1u32), (2, 2), (3, 3)] {
        let actual = render_labs_coproc(&mut custom_actual_aliaser, &custom, batch, turn)?;
        let expected = oracle_render_labs_coproc(&mut custom_oracle_aliaser, &custom, batch, turn)?;
        assert_eq!(actual.data_block, expected.data_block);
        assert_eq!(actual.legend_delta, expected.legend_delta);
    }

    // Confirm explicitly that `pt_a` / `СРБ` used first sample (`200`, batch 2) as baseline in batch 1.
    let mut check_aliaser = AppendOnlyAliaser::new();
    let batch1 = render_labs_coproc(&mut check_aliaser, &custom, 1, 1)?;
    assert!(
        batch1
            .data_block
            .contains("T+0d\tСРБ\t10.0\t-10.0(-50%)\tN\n")
    );
    assert!(
        batch1
            .data_block
            .contains("T+2d\tСРБ\t30.0\t10.0(+50%)\tHH\n")
    );

    // Empty slice edge case.
    let mut empty_actual = AppendOnlyAliaser::new();
    let mut empty_oracle = AppendOnlyAliaser::new();
    let actual_empty = render_labs_coproc(&mut empty_actual, &[], 1, 1)?;
    let expected_empty = oracle_render_labs_coproc(&mut empty_oracle, &[], 1, 1)?;
    assert_eq!(actual_empty.data_block, expected_empty.data_block);
    assert_eq!(actual_empty.legend_delta, expected_empty.legend_delta);
    Ok(())
}

#[test]
fn render_labs_coproc_scales_to_over_2000_samples_with_first_baseline_parity()
-> Result<(), WireOptError> {
    let markers = ["СРБ (CRP)", "Креатинин"];
    let mut samples = Vec::with_capacity(2_400);
    for p in 0..600usize {
        let ptag = format!("env_p{p:04}");
        for (m_idx, marker) in markers.iter().enumerate() {
            let base = 100
                + i64::try_from(p % 50).unwrap_or(0) * 10
                + i64::try_from(m_idx).unwrap_or(0) * 20;
            samples.push(make_sample(1, &ptag, 0, marker, base, "H"));
            samples.push(make_sample(1, &ptag, 7, marker, base + base / 2, "HH"));
        }
    }
    assert_eq!(samples.len(), 2_400);

    let mut actual_aliaser = AppendOnlyAliaser::new();
    let actual = render_labs_coproc(&mut actual_aliaser, &samples, 1, 1)?;
    let mut oracle_aliaser = AppendOnlyAliaser::new();
    let expected = oracle_render_labs_coproc(&mut oracle_aliaser, &samples, 1, 1)?;

    assert_eq!(actual.data_block, expected.data_block);
    assert_eq!(actual.legend_delta, expected.legend_delta);
    assert_eq!(actual.data_block.lines().count(), 2_401);
    Ok(())
}

proptest! {
    #[test]
    fn entropy_load_proptest_matches_baseline_oracle(
        parts in proptest::collection::vec(
            prop_oneof![
                Just(HANDLE_PREFIX.to_string()),
                Just(HANDLE_SUFFIX.to_string()),
                Just(format!("{HANDLE_SUFFIX}}}")),
                Just(ref_token(RefKind::Env, "a101")),
                Just(ref_token_with_meta(RefKind::Sha256, "d7b9209a1725", "len=64|d7b9..0e12")),
                Just("550e8400-e29b-41d4-a716-446655440000".to_string()),
                Just("40702810938000012345".to_string()),
                Just("7701234567".to_string()),
                Just("0123456789abcdef0123456789abcdef".to_string()),
                Just("СЭМД ".to_string()),
                Just("x".repeat(120)),
                "[a-zA-Z0-9_{}:| -]{0,16}",
            ],
            0..24
        )
    ) {
        let input = parts.concat();
        for profile in [
            TokenizationProfile::O200kCalibrated,
            TokenizationProfile::Cl100kCalibrated,
        ] {
            prop_assert_eq!(
                estimate_entropy_load(&input, profile),
                oracle_estimate_entropy_load(&input, profile)
            );
        }
    }

    #[test]
    fn render_labs_coproc_proptest_matches_baseline_oracle(
        rows in proptest::collection::vec(
            (1u8..=3u8, 0usize..6usize, 0usize..4usize, 0u16..30u16, -200i64..2000i64),
            0..40
        )
    ) {
        let patients = ["env_c1", "env_c2", "env_c3", "env_c4", "env_c5", "env_c6"];
        let markers = ["СРБ", "Креатинин", "Глюкоза", "Лейкоциты"];
        let samples: Vec<LabSample> = rows
            .into_iter()
            .map(|(batch, p_idx, m_idx, day, val)| {
                let patient = patients.get(p_idx).copied().unwrap_or("env_c1");
                let marker = markers.get(m_idx).copied().unwrap_or("СРБ");
                make_sample(batch, patient, day, marker, val, "N")
            })
            .collect();
        let mut actual_aliaser = AppendOnlyAliaser::new();
        let mut oracle_aliaser = AppendOnlyAliaser::new();
        for (batch, turn) in [(1u8, 1u32), (2, 2), (3, 3)] {
            let actual = render_labs_coproc(&mut actual_aliaser, &samples, batch, turn);
            let expected = oracle_render_labs_coproc(&mut oracle_aliaser, &samples, batch, turn);
            prop_assert_eq!(actual.is_ok(), expected.is_ok());
            if let (Ok(a), Ok(e)) = (actual, expected) {
                prop_assert_eq!(a.data_block, e.data_block);
                prop_assert_eq!(a.legend_delta, e.legend_delta);
            }
        }
    }
}

use super::{Command, Result, TempDir, json, report, run};

#[test]
fn amount_mismatch_pagination_recovers_all_160_pairs_across_8192_noisy_rows() -> Result {
    use std::collections::BTreeSet;

    const ROWS: usize = 8192;
    const MISMATCHES: usize = 160;
    const START: usize = ROWS - MISMATCHES;
    const ROTATION: usize = 37;

    let mut before = Vec::with_capacity(ROWS * 56);
    for idx in 0..ROWS {
        let line = format!(
            "{{\"private_i\":\"private_doc_{idx:04}\",\"private_t\":1,\"private_v\":10000}}\n"
        );
        before.extend_from_slice(line.as_bytes());
    }

    let mut after = Vec::with_capacity(ROWS * 56);
    let mut expected_pairs = BTreeSet::new();
    for after_idx in 0..ROWS {
        let before_idx = (after_idx + ROTATION) % ROWS;
        let amount = if before_idx >= START {
            let k = before_idx - START;
            let step = i64::try_from(k / 2 + 1)?;
            let delta = if k.is_multiple_of(2) { step } else { -step };
            expected_pairs.insert((before_idx + 1, after_idx + 1));
            10000 + delta
        } else {
            10000
        };
        let line = format!(
            "{{\"private_i\":\"private_doc_{before_idx:04}\",\"private_t\":2,\"private_v\":{amount}}}\n"
        );
        after.extend_from_slice(line.as_bytes());
    }
    assert_eq!(expected_pairs.len(), MISMATCHES);

    let base_args = &["--key", "private_i", "--amount", "private_v"];
    let baseline_out = run(base_args, &before, &after)?;
    let baseline = report(&baseline_out, 1)?;
    assert_eq!(baseline["schema"], "broxy.reconcile.v1");
    assert_eq!(baseline["verdict"], "different");
    assert_eq!(baseline["before_rows"], ROWS);
    assert_eq!(baseline["after_rows"], ROWS);
    assert_eq!(baseline["matched"], 0);
    assert_eq!(baseline["changed"], ROWS);
    assert_eq!(
        baseline["amounts"],
        json!({"mismatches": MISMATCHES, "net_delta_minor": "0"})
    );
    assert_eq!(baseline["omitted"], ROWS - 16);
    assert!(baseline.get("sample_window").is_none());
    let baseline_samples = baseline["samples"].as_array().ok_or("missing samples")?;
    assert_eq!(baseline_samples.len(), 16);
    for (slot, sample) in baseline_samples.iter().enumerate() {
        assert_eq!(sample["before"], json!([slot + 1]));
        let pos = sample["before"][0].as_u64().ok_or("missing before pos")?;
        assert!(usize::try_from(pos)? <= START);
    }

    // Explicit default flags remain byte-for-byte identical to the baseline v1 format.
    let explicit_default = run(
        &[
            "--key",
            "private_i",
            "--amount",
            "private_v",
            "--only",
            "all",
            "--offset",
            "0",
        ],
        &before,
        &after,
    )?;
    assert_eq!(explicit_default.stdout, baseline_out.stdout);

    // Paginate --only amount-mismatch across all 10 pages (0, 16, ..., 144).
    let mut collected = BTreeSet::new();
    let mut prev_before = 0usize;
    for offset in (0..MISMATCHES).step_by(16) {
        let offset_str = offset.to_string();
        let page_out = run(
            &[
                "--key",
                "private_i",
                "--amount",
                "private_v",
                "--only",
                "amount-mismatch",
                "--offset",
                &offset_str,
            ],
            &before,
            &after,
        )?;
        let page = report(&page_out, 1)?;
        assert_eq!(page["verdict"], "different");
        assert_eq!(page["before_rows"], ROWS);
        assert_eq!(page["after_rows"], ROWS);
        assert_eq!(page["matched"], 0);
        assert_eq!(page["changed"], ROWS);
        assert_eq!(page["before_only"], 0);
        assert_eq!(page["after_only"], 0);
        assert_eq!(page["before_duplicates"], 0);
        assert_eq!(page["after_duplicates"], 0);
        assert_eq!(page["ambiguous_keys"], 0);
        assert_eq!(
            page["amounts"],
            json!({"mismatches": MISMATCHES, "net_delta_minor": "0"})
        );
        assert_eq!(
            page["sample_window"],
            json!({"filter": "amount_mismatch", "offset": offset, "matching": MISMATCHES})
        );
        assert_eq!(page["omitted"], MISMATCHES - (offset + 16));
        let samples = page["samples"].as_array().ok_or("missing page samples")?;
        assert_eq!(samples.len(), 16);
        for sample in samples {
            assert_eq!(sample["kind"], "changed");
            let b = usize::try_from(sample["before"][0].as_u64().ok_or("missing before")?)?;
            let a = usize::try_from(sample["after"][0].as_u64().ok_or("missing after")?)?;
            assert!(b > prev_before);
            prev_before = b;
            assert!(collected.insert((b, a)));
        }
    }
    assert_eq!(collected, expected_pairs);

    // Terminal empty pages at offset == matching and offset > matching.
    for terminal_offset in [MISMATCHES, MISMATCHES + 500, usize::MAX] {
        let offset_str = terminal_offset.to_string();
        let end = report(
            &run(
                &[
                    "--key",
                    "private_i",
                    "--amount",
                    "private_v",
                    "--only",
                    "amount-mismatch",
                    "--offset",
                    &offset_str,
                ],
                &before,
                &after,
            )?,
            1,
        )?;
        assert_eq!(end["changed"], ROWS);
        assert_eq!(
            end["amounts"],
            json!({"mismatches": MISMATCHES, "net_delta_minor": "0"})
        );
        assert_eq!(
            end["sample_window"],
            json!({"filter": "amount_mismatch", "offset": terminal_offset, "matching": MISMATCHES})
        );
        assert_eq!(end["samples"], json!([]));
        assert_eq!(end["omitted"], 0);
    }
    Ok(())
}

#[test]
fn amount_mismatch_pagination_does_not_reveal_key_sort_order() -> Result {
    let build = |keys: &[&str]| -> (Vec<u8>, Vec<u8>) {
        let mut before = Vec::new();
        let mut after = Vec::new();
        for (i, key) in keys.iter().enumerate() {
            before.extend_from_slice(
                format!(
                    "{{\"private_invoice\":\"{key}\",\"private_t\":1,\"private_cents\":100}}\n"
                )
                .as_bytes(),
            );
            let after_i = (i + 5) % keys.len();
            let after_key = keys[after_i];
            let cents = if after_i.is_multiple_of(3) { 100 } else { 101 };
            after.extend_from_slice(
                format!(
                    "{{\"private_invoice\":\"{after_key}\",\"private_t\":2,\"private_cents\":{cents}}}\n"
                )
                .as_bytes(),
            );
        }
        (before, after)
    };

    let asc_keys: Vec<String> = (0..36).map(|i| format!("private_a_{i:02}")).collect();
    let desc_keys: Vec<String> = (0..36).rev().map(|i| format!("private_z_{i:02}")).collect();
    let asc_refs: Vec<&str> = asc_keys.iter().map(String::as_str).collect();
    let desc_refs: Vec<&str> = desc_keys.iter().map(String::as_str).collect();

    let (before_a, after_a) = build(&asc_refs);
    let (before_b, after_b) = build(&desc_refs);

    for (offset, expected_len) in [("0", 16usize), ("8", 16), ("16", 8), ("24", 0)] {
        let args = &[
            "--key",
            "private_invoice",
            "--amount",
            "private_cents",
            "--only",
            "amount-mismatch",
            "--offset",
            offset,
        ];
        let out_a = run(args, &before_a, &after_a)?;
        let out_b = run(args, &before_b, &after_b)?;
        let json_a = report(&out_a, 1)?;
        assert_eq!(json_a["sample_window"]["matching"], 24);
        let samples = json_a["samples"].as_array().ok_or("missing samples")?;
        assert_eq!(samples.len(), expected_len);
        assert_eq!(out_a.stdout, out_b.stdout);
    }

    // Help text advertises both new opt-in options.
    let dir = TempDir::new()?;
    let help_out = Command::new(env!("CARGO_BIN_EXE_broxy"))
        .env_clear()
        .env("HOME", dir.path())
        .env("BROXY_FEEDBACK", "0")
        .args(["reconcile", "--help"])
        .output()?;
    assert_eq!(help_out.status.code(), Some(0));
    let help = String::from_utf8(help_out.stdout)?;
    assert!(help.contains("--only KIND"), "missing --only KIND:\n{help}");
    assert!(help.contains("--offset N"), "missing --offset N:\n{help}");
    Ok(())
}

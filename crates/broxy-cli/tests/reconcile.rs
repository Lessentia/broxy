//! Black-box contract. No vault, user configuration or live data.
use serde_json::{Value, json};
use std::{
    fs,
    process::{Command, Output},
};
use tempfile::TempDir;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const TABLE: &[&str] = &["--key", "private_invoice", "--amount", "private_cents"];

fn run(args: &[&str], before: &[u8], after: &[u8]) -> Result<Output> {
    let dir = TempDir::new()?;
    fs::write(dir.path().join("private_before"), before)?;
    fs::write(dir.path().join("private_after"), after)?;
    let out = Command::new(env!("CARGO_BIN_EXE_broxy"))
        .env_clear()
        .env("HOME", dir.path())
        .env("BROXY_FEEDBACK", "0")
        .env("BROXY_AGENT", "1")
        .current_dir(dir.path())
        .arg("reconcile")
        .args(args)
        .args(["private_before", "private_after"])
        .output()?;
    for channel in [&out.stdout, &out.stderr] {
        assert!(!String::from_utf8_lossy(channel).contains("private_"));
    }
    Ok(out)
}

fn report(output: &Output, code: i32) -> Result<Value> {
    assert_eq!(output.status.code(), Some(code));
    assert!(output.stderr.is_empty());
    assert!(output.stdout.len() <= 2048);
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[test]
fn keyed_rows_compare_all_fields_and_pair_only_unique_keys() -> Result {
    let before = br#"[
        {"private_invoice":"private_u","private_cents":9007199254740993,"x":null},
        {"private_invoice":"private_v","private_cents":78},
        {"private_invoice":"private_w","private_cents":11},
        {"private_invoice":"private_x","private_cents":44}
    ]"#;
    let after = br#"{"private_cents":78,"private_invoice":"private_v"}
{"private_invoice":"private_u","private_cents":9007199254740992,"x":null}
{"private_invoice":"private_y","private_cents":77}
{"private_invoice":"private_w","private_cents":11,"x":null}
"#;
    let output = run(TABLE, before, after)?;
    assert_eq!(
        report(&output, 1)?,
        json!({
            "schema":"broxy.reconcile.v1", "verdict":"different",
            "before_rows":4, "after_rows":4, "matched":1, "changed":2,
            "before_only":1, "after_only":1, "before_duplicates":0,
            "after_duplicates":0, "ambiguous_keys":0,
            "amounts":{"mismatches":1,"net_delta_minor":"-1"},
            "samples":[
                {"kind":"changed","before":[1],"after":[2]},
                {"kind":"changed","before":[3],"after":[4]},
                {"kind":"before_only","before":[4],"after":[]},
                {"kind":"after_only","before":[],"after":[3]}
            ], "omitted":0
        })
    );
    Ok(())
}

#[test]
fn equal_reorders_and_identical_duplicates_are_distinct_outcomes() -> Result {
    let equal = run(&[], br#"["private_A",7,"7"]"#, b"7\n\"7\"\n\"private_A\"\n")?;
    let json = report(&equal, 0)?;
    assert_eq!(json["matched"], 3);
    assert_eq!(json["verdict"], "equal");
    assert!(json.get("amounts").is_none());
    let ids = br#"[1,2,1,1]"#;
    let out = run(&[], ids, ids)?;
    let json = report(&out, 1)?;
    assert_eq!(json["verdict"], "ambiguous");
    assert_eq!(json["matched"], 1);
    assert_eq!(json["before_duplicates"], 2);
    assert_eq!(json["after_duplicates"], 2);
    assert_eq!(json["ambiguous_keys"], 1);
    assert_eq!(
        json["samples"],
        json!([{"kind":"ambiguous","before":[1,3],"after":[1,3]}])
    );

    // Pin the v1 field order and trailing newline for both spellings of the defaults.
    const V1: &str = concat!(
        r#"{"schema":"broxy.reconcile.v1","verdict":"ambiguous","before_rows":4,"after_rows":4,"#,
        r#""matched":1,"changed":0,"before_only":0,"after_only":0,"#,
        r#""before_duplicates":2,"after_duplicates":2,"ambiguous_keys":1,"#,
        r#""samples":[{"kind":"ambiguous","before":[1,3],"after":[1,3]}],"omitted":0}"#,
        "\n",
    );
    assert_eq!(out.stdout.as_slice(), V1.as_bytes());
    let explicit = run(&["--only", "all", "--offset", "0"], ids, ids)?;
    report(&explicit, 1)?;
    assert_eq!(explicit.stdout.as_slice(), V1.as_bytes());
    Ok(())
}

#[test]
fn ids_are_literal_and_reports_do_not_reveal_key_sort_order() -> Result {
    let a = run(&[], br#"["Z","case","id ",7]"#, br#"["A","Case","id","7"]"#)?;
    let b = run(&[], br#"["A","Case","id","7"]"#, br#"["Z","case","id ",7]"#)?;
    let result = report(&a, 1)?;
    assert_eq!(result["matched"], 0);
    assert_eq!(result["before_only"], 4);
    assert_eq!(result["after_only"], 4);
    assert_eq!(a.stdout, b.stdout);
    let literal = br#"["$(private_command)","{{ref:private_id}}","\u0061"]"#;
    let decoded = br#"["a","{{ref:private_id}}","$(private_command)"]"#;
    assert_eq!(report(&run(&[], literal, decoded)?, 0)?["matched"], 3);
    Ok(())
}

#[test]
fn reject_invalid_rows_even_when_both_inputs_are_identical() -> Result {
    for invalid in [
        "",
        "[]",
        "null",
        "{}",
        "false",
        r#"["  "]"#,
        "[1.0]",
        "[1e0]",
        "[9223372036854775808]",
        "[-9223372036854775809]",
        "[1]\n[2]",
        "1\n\n2",
    ] {
        let out = run(&[], invalid.as_bytes(), invalid.as_bytes())?;
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
    }
    Ok(())
}

#[test]
fn reject_ambiguous_schema_duplicate_fields_and_lossy_non_key_values() -> Result {
    let good = br#"[{"private_invoice":"private_ok","private_cents":0}]"#;
    for row in [
        r#"{"private_invoice":"u","private_cents":0,"private_\u0069nvoice":"v"}"#,
        r#"{"private_invoice":"u","private_cents":0,"x":1,"\u0078":2}"#,
        r#"{"private_invoice":"u","private_cents":0,"x":{"v":1,"v":2}}"#,
        r#"{"private_invoice":"u","private_cents":0,"x":[1]}"#,
        r#"{"private_invoice":"u","private_cents":0,"x":9223372036854775808}"#,
        r#"{"private_invoice":"u","private_cents":0,"x":9007199254740993.0}"#,
        r#"{"private_invoice":true,"private_cents":0}"#,
        r#"{"private_invoice":null,"private_cents":0}"#,
        r#"{"private_cents":0}"#,
        r#"{"private_invoice":"u"}"#,
        r#"{"private_invoice":"u","private_cents":"1"}"#,
        r#"{"private_invoice":"u","private_cents":-0}"#,
        r#"{"private_invoice":"u","private_cents":1.2}"#,
        r#"{"private_invoice":"u","private_cents":0} broken"#,
    ] {
        let invalid = format!("{row}\n{{\"private_invoice\":\"v\",\"private_cents\":1}}");
        for (left, right) in [
            (invalid.as_bytes(), good.as_slice()),
            (good.as_slice(), invalid.as_bytes()),
        ] {
            let out = run(TABLE, left, right)?;
            assert_eq!(out.status.code(), Some(2));
            assert!(out.stdout.is_empty());
        }
    }
    for flags in [
        &["--key", "private_invoice", "--amount", "private_invoice"][..],
        &["--amount", "private_cents"],
        &["--key", " "],
        &["--key", "private_invoice", "--key", "private_invoice"],
        &["--raw"],
        &["--query", "private_code"],
    ] {
        let out = run(flags, good, good)?;
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn repeated_ids_are_never_paired_and_money_is_checked() -> Result {
    let min = br#"[{"private_invoice":1,"private_cents":-9223372036854775808}]"#;
    let max = br#"[{"private_invoice":1,"private_cents":9223372036854775807}]"#;
    let zero = br#"[{"private_invoice":1,"private_cents":0}]"#;
    let amounts = &report(&run(TABLE, zero, min)?, 1)?["amounts"];
    assert_eq!(amounts["net_delta_minor"], "-9223372036854775808");
    for pair in [
        (min.as_slice(), max.as_slice()),
        (min.as_slice(), zero.as_slice()),
    ] {
        let out = run(TABLE, pair.0, pair.1)?;
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"broxy: amount overflow\n");
    }
    let twice =
        br#"[{"private_invoice":1,"private_cents":1},{"private_invoice":1,"private_cents":2},
                    {"private_invoice":2,"private_cents":7}]"#;
    let once =
        br#"[{"private_invoice":2,"private_cents":4},{"private_invoice":1,"private_cents":1}]"#;
    let json = report(&run(TABLE, twice, once)?, 1)?;
    assert_eq!(json["ambiguous_keys"], 1);
    assert_eq!(json["matched"], 0);
    assert_eq!(json["changed"], 1);
    assert_eq!(
        json["amounts"],
        json!({"mismatches":1,"net_delta_minor":"-3"})
    );
    Ok(())
}

#[test]
fn exact_boundaries_and_bounded_samples_preserve_full_counts() -> Result {
    let list = serde_json::to_vec(&(0..8192).collect::<Vec<_>>())?;
    let other = serde_json::to_vec(&(8192..16384).collect::<Vec<_>>())?;
    let out = run(&[], &list, &other)?;
    let json = report(&out, 1)?;
    assert_eq!(json["before_only"], 8192);
    assert_eq!(json["after_only"], 8192);
    assert_eq!(json["omitted"], 16384 - 16);
    assert_eq!(json["samples"][15]["before"], json!([16]));
    assert_eq!(out.stdout, run(&[], &list, &other)?.stdout);
    let too_many = serde_json::to_vec(&(0..8193).collect::<Vec<_>>())?;
    let mut exact = list;
    exact.resize(4 * 1024 * 1024, b' ');
    assert_eq!(report(&run(&[], &exact, &exact)?, 0)?["matched"], 8192);
    exact.push(b' ');
    for bad in [exact, too_many, b"1\n2\n\xff".to_vec()] {
        let out = run(&[], &bad, &other)?;
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn synthetic_manifest_volume() -> Result {
    let manifest = |changed| {
        let mut bytes = Vec::new();
        for i in 0..4096 {
            let digest = if changed && i == 2026 { 65535 } else { i };
            let line = format!("{{\"id\":{i},\"digest\":\"{digest:064x}\"}}\n");
            bytes.extend_from_slice(line.as_bytes());
        }
        bytes
    };
    let (before, after) = (manifest(false), manifest(true));
    let out = run(&["--key", "id"], &before, &after)?;
    let json = report(&out, 1)?;
    assert_eq!(json["matched"], 4095);
    assert_eq!(json["changed"], 1);
    assert_eq!(
        json["samples"],
        json!([{"kind":"changed","before":[2027],"after":[2027]}])
    );
    let input_bytes = before.len() + after.len();
    assert!(out.stdout.len() * 1000 < input_bytes);
    println!(
        "input_bytes={input_bytes} stdout_bytes={}",
        out.stdout.len()
    );
    Ok(())
}

#[test]
fn field_limits_and_missing_files_are_closed_errors() -> Result {
    let record = |columns| {
        let fields: Vec<_> = (0..columns).map(|n| format!("\"f{n}\":{n}")).collect();
        format!("{{{}}}", fields.join(","))
    };
    let full = record(32);
    let over = record(33);
    let args = &["--key", "f0"];
    assert_eq!(
        report(&run(args, full.as_bytes(), full.as_bytes())?, 0)?["matched"],
        1
    );
    let out = run(args, full.as_bytes(), over.as_bytes())?;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let dir = TempDir::new()?;
    let missing = Command::new(env!("CARGO_BIN_EXE_broxy"))
        .env_clear()
        .current_dir(dir.path())
        .args(["reconcile", "private_missing", "private_file"])
        .output()?;
    assert_eq!(missing.status.code(), Some(2));
    assert_eq!(missing.stderr, b"broxy: reconcile input unavailable\n");
    assert!(missing.stdout.is_empty());
    Ok(())
}

#[test]
fn sums_distinguish_missing_pairs_cancellation_and_aggregate_overflow() -> Result {
    let records = |a: i64, b: i64| {
        json!([{"private_invoice":1,"private_cents":a},{"private_invoice":2,"private_cents":b}])
            .to_string()
    };
    let zero = records(0, 0);
    let other = br#"{"private_invoice":3,"private_cents":5}"#;
    let absent = report(&run(TABLE, zero.as_bytes(), other)?, 1)?;
    assert_eq!(
        absent["amounts"],
        json!({"mismatches":0,"net_delta_minor":null})
    );
    let balanced = records(42, -42);
    let cancels = report(&run(TABLE, zero.as_bytes(), balanced.as_bytes())?, 1)?;
    assert_eq!(
        cancels["amounts"],
        json!({"mismatches":2,"net_delta_minor":"0"})
    );
    assert_eq!(cancels["changed"], 2);
    let overflow = records(i64::MAX, 1);
    let out = run(TABLE, zero.as_bytes(), overflow.as_bytes())?;
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(out.stderr, b"broxy: amount overflow\n");
    assert!(out.stdout.is_empty());
    Ok(())
}

#[test]
fn twenty_changed_dates_do_not_hide_one_significant_change_across_permutations() -> Result {
    let mut before_rows = Vec::new();
    let mut after_rows = Vec::new();
    for i in 1..=20 {
        before_rows.push(json!({
            "private_id": format!("private_row_{i}"),
            "private_updated_at": "2026-01-01",
            "private_status": "private_ok",
            "private_owner": "private_team_a",
        }));
    }
    // Rotate order so row 20 from `before` lands at position 3 in `after`, and shuffle key order via JSONL.
    for id in [18_usize, 19, 20].into_iter().chain(1..=17) {
        let status = if id == 20 {
            "private_alert"
        } else {
            "private_ok"
        };
        after_rows.push(format!(
            "{{\"private_owner\":\"private_team_a\",\"private_status\":\"{status}\",\"private_updated_at\":\"2026-01-02\",\"private_id\":\"private_row_{id}\"}}"
        ));
    }
    let before = serde_json::to_vec(&before_rows)?;
    let after = format!("{}\n", after_rows.join("\n"));

    // Baseline without --field: 20 changed dates saturate the 16 samples and omit row 20.
    let full = report(
        &run(&["--key", "private_id"], &before, after.as_bytes())?,
        1,
    )?;
    assert_eq!(full["verdict"], "different");
    assert_eq!(full["changed"], 20);
    assert_eq!(full["omitted"], 4);
    assert!(full.get("scope").is_none());
    assert!(full.get("field_changes").is_none());

    // Selecting date + status + owner exposes exact counts [20, 1, 0] in request order.
    let all_three = report(
        &run(
            &[
                "--key",
                "private_id",
                "--field",
                "private_updated_at",
                "--field",
                "private_status",
                "--field",
                "private_owner",
            ],
            &before,
            after.as_bytes(),
        )?,
        1,
    )?;
    assert_eq!(all_three["verdict"], "different");
    assert_eq!(all_three["scope"], "selected_fields");
    assert_eq!(all_three["matched"], 0);
    assert_eq!(all_three["changed"], 20);
    assert_eq!(all_three["field_changes"], json!([20, 1, 0]));

    // Reversing --field order reverses field_changes identically.
    let reversed = report(
        &run(
            &[
                "--key",
                "private_id",
                "--field",
                "private_owner",
                "--field",
                "private_status",
                "--field",
                "private_updated_at",
            ],
            &before,
            after.as_bytes(),
        )?,
        1,
    )?;
    assert_eq!(reversed["field_changes"], json!([0, 1, 20]));

    // Selecting only significant fields isolates row 20 -> position 3 in one call.
    let focused = report(
        &run(
            &[
                "--key",
                "private_id",
                "--field",
                "private_status",
                "--field",
                "private_owner",
            ],
            &before,
            after.as_bytes(),
        )?,
        1,
    )?;
    assert_eq!(focused["verdict"], "different");
    assert_eq!(focused["scope"], "selected_fields");
    assert_eq!(focused["matched"], 19);
    assert_eq!(focused["changed"], 1);
    assert_eq!(focused["field_changes"], json!([1, 0]));
    assert_eq!(
        focused["samples"],
        json!([{"kind": "changed", "before": [20], "after": [3]}])
    );
    assert_eq!(focused["omitted"], 0);

    // Selecting only an unchanged field explicitly marks the limited comparison scope.
    let scoped_equal = report(
        &run(
            &["--key", "private_id", "--field", "private_owner"],
            &before,
            after.as_bytes(),
        )?,
        0,
    )?;
    assert_eq!(scoped_equal["verdict"], "equal");
    assert_eq!(scoped_equal["scope"], "selected_fields");
    assert_eq!(scoped_equal["matched"], 20);
    assert_eq!(scoped_equal["changed"], 0);
    assert_eq!(scoped_equal["field_changes"], json!([0]));
    assert_eq!(scoped_equal["samples"], json!([]));
    Ok(())
}

#[test]
fn selected_fields_preserve_amount_semantics_and_prevent_false_equality() -> Result {
    let before = br#"[
        {"private_invoice":"private_a","private_cents":500,"private_status":"open","private_date":"2026-01-01"},
        {"private_invoice":"private_b","private_cents":100,"private_status":"open","private_date":"2026-01-01"}
    ]"#;
    let after = br#"[
        {"private_invoice":"private_b","private_cents":100,"private_status":"open","private_date":"2026-01-02"},
        {"private_invoice":"private_a","private_cents":497,"private_status":"open","private_date":"2026-01-02"}
    ]"#;

    // Amount differs while selected --field matches: MUST be different, never equal.
    let split = report(
        &run(
            &[
                "--key",
                "private_invoice",
                "--amount",
                "private_cents",
                "--field",
                "private_status",
            ],
            before,
            after,
        )?,
        1,
    )?;
    assert_eq!(split["verdict"], "different");
    assert_eq!(split["scope"], "selected_fields_and_amount");
    assert_eq!(split["matched"], 1);
    assert_eq!(split["changed"], 1);
    assert_eq!(split["field_changes"], json!([0]));
    assert_eq!(
        split["amounts"],
        json!({"mismatches": 1, "net_delta_minor": "-3"})
    );
    assert_eq!(
        split["samples"],
        json!([{"kind": "changed", "before": [1], "after": [2]}])
    );

    // Listing the amount field inside --field reports both field_changes and net_delta_minor.
    let overlap = report(
        &run(
            &[
                "--key",
                "private_invoice",
                "--amount",
                "private_cents",
                "--field",
                "private_cents",
                "--field",
                "private_status",
            ],
            before,
            after,
        )?,
        1,
    )?;
    assert_eq!(overlap["verdict"], "different");
    assert_eq!(overlap["scope"], "selected_fields");
    assert_eq!(overlap["matched"], 1);
    assert_eq!(overlap["changed"], 1);
    assert_eq!(overlap["field_changes"], json!([1, 0]));
    assert_eq!(
        overlap["amounts"],
        json!({"mismatches": 1, "net_delta_minor": "-3"})
    );

    // When both amount and selected --field match (only date changed), scope is explicit.
    let same_money = br#"[
        {"private_invoice":"private_b","private_cents":100,"private_status":"open","private_date":"2026-01-02"},
        {"private_invoice":"private_a","private_cents":500,"private_status":"open","private_date":"2026-01-02"}
    ]"#;
    let scoped_ok = report(
        &run(
            &[
                "--key",
                "private_invoice",
                "--amount",
                "private_cents",
                "--field",
                "private_status",
            ],
            before,
            same_money,
        )?,
        0,
    )?;
    assert_eq!(scoped_ok["verdict"], "equal");
    assert_eq!(scoped_ok["scope"], "selected_fields_and_amount");
    assert_eq!(scoped_ok["field_changes"], json!([0]));
    assert_eq!(
        scoped_ok["amounts"],
        json!({"mismatches": 0, "net_delta_minor": "0"})
    );

    // Amount overflow still fails closed with --field active.
    let overflow_before = br#"[{"private_invoice":1,"private_cents":0,"private_status":"open"},{"private_invoice":2,"private_cents":0,"private_status":"open"}]"#;
    let overflow_after = br#"[{"private_invoice":1,"private_cents":9223372036854775807,"private_status":"open"},{"private_invoice":2,"private_cents":1,"private_status":"open"}]"#;
    let overflow = run(
        &[
            "--key",
            "private_invoice",
            "--amount",
            "private_cents",
            "--field",
            "private_status",
        ],
        overflow_before,
        overflow_after,
    )?;
    assert_eq!(overflow.status.code(), Some(2));
    assert_eq!(overflow.stderr, b"broxy: amount overflow\n");
    assert!(overflow.stdout.is_empty());
    Ok(())
}

#[test]
fn selected_fields_handle_duplicates_unmatched_types_missing_fields_and_limits() -> Result {
    // Duplicate keys remain ambiguous even when identical, and differing duplicates are excluded from field_changes.
    let dup = br#"[
        {"private_id":1,"private_val":"private_a","private_date":"d1"},
        {"private_id":1,"private_val":"private_b","private_date":"d1"},
        {"private_id":2,"private_val":"private_same","private_date":"d1"}
    ]"#;
    let dup_same = report(
        &run(&["--key", "private_id", "--field", "private_val"], dup, dup)?,
        1,
    )?;
    assert_eq!(dup_same["verdict"], "ambiguous");
    assert_eq!(dup_same["scope"], "selected_fields");
    assert_eq!(dup_same["matched"], 1);
    assert_eq!(dup_same["ambiguous_keys"], 1);
    assert_eq!(dup_same["field_changes"], json!([0]));

    let dup_after = br#"[
        {"private_id":1,"private_val":"private_x","private_date":"d2"},
        {"private_id":1,"private_val":"private_y","private_date":"d2"},
        {"private_id":2,"private_val":"private_same","private_date":"d2"}
    ]"#;
    let amb = report(
        &run(
            &["--key", "private_id", "--field", "private_val"],
            dup,
            dup_after,
        )?,
        1,
    )?;
    assert_eq!(amb["verdict"], "ambiguous");
    assert_eq!(amb["scope"], "selected_fields");
    assert_eq!(amb["matched"], 1);
    assert_eq!(amb["ambiguous_keys"], 1);
    assert_eq!(amb["field_changes"], json!([0]));

    // Unmatched keys prevent equal even with zero paired field_changes.
    let left_only = br#"[{"private_id":1,"private_val":"a"}]"#;
    let right_only = br#"[{"private_id":2,"private_val":"a"}]"#;
    let disjoint = report(
        &run(
            &["--key", "private_id", "--field", "private_val"],
            left_only,
            right_only,
        )?,
        1,
    )?;
    assert_eq!(disjoint["verdict"], "different");
    assert_eq!(disjoint["scope"], "selected_fields");
    assert_eq!(disjoint["before_only"], 1);
    assert_eq!(disjoint["after_only"], 1);
    assert_eq!(disjoint["field_changes"], json!([0]));

    // Exact scalar types and 64-bit integer precision on selected fields.
    let types_before = br#"[
        {"private_id":1,"private_val":"7"},
        {"private_id":2,"private_val":null},
        {"private_id":3,"private_val":true},
        {"private_id":4,"private_val":"a"},
        {"private_id":5,"private_val":9007199254740993}
    ]"#;
    let types_after = br#"[
        {"private_id":1,"private_val":7},
        {"private_id":2,"private_val":""},
        {"private_id":3,"private_val":"true"},
        {"private_id":4,"private_val":"a "},
        {"private_id":5,"private_val":9007199254740992}
    ]"#;
    let typed = report(
        &run(
            &["--key", "private_id", "--field", "private_val"],
            types_before,
            types_after,
        )?,
        1,
    )?;
    assert_eq!(typed["changed"], 5);
    assert_eq!(typed["field_changes"], json!([5]));

    // Missing selected field (including on unmatched/duplicate rows or typo) and bad unselected fields fail closed.
    let good = br#"[{"private_id":1,"private_val":"ok"}]"#;
    for bad in [
        br#"[{"private_id":1}]"#.as_slice(),
        br#"[{"private_id":1,"private_val":"ok"},{"private_id":2}]"#,
        br#"[{"private_id":1,"private_val":"ok"},{"private_id":1}]"#,
        br#"[{"private_id":1,"private_val":"ok","other":1.5}]"#,
        br#"[{"private_id":1,"private_val":"ok","other":-0}]"#,
        br#"[{"private_id":1,"private_val":"ok","other":[1]}]"#,
        br#"[{"private_id":1,"private_val":"ok","x":1,"\u0078":2}]"#,
        b"[]",
        b"",
    ] {
        for (a, b) in [(bad, good.as_slice()), (good.as_slice(), bad)] {
            let out = run(&["--key", "private_id", "--field", "private_val"], a, b)?;
            assert_eq!(out.status.code(), Some(2));
            assert!(out.stdout.is_empty());
            assert!(!out.stderr.is_empty());
        }
    }
    let typo = run(
        &["--key", "private_id", "--field", "private_missing"],
        good,
        good,
    )?;
    assert_eq!(typo.status.code(), Some(2));
    assert!(typo.stdout.is_empty());

    // A repeated selector must fail before extraction can report a missing cell.
    let repeated = run(
        &[
            "--key",
            "private_id",
            "--field",
            "private_val",
            "--field",
            "private_val",
        ],
        good,
        good,
    )?;
    assert_eq!(repeated.status.code(), Some(2));
    assert!(repeated.stdout.is_empty());
    assert_eq!(
        repeated.stderr,
        b"broxy: reconcile requires distinct nonblank field names\n"
    );

    // Invalid CLI flags fail closed without leaking names.
    for flags in [
        &["--field", "private_val"][..],
        &["--key", "private_id", "--field", "private_id"],
        &["--key", "private_id", "--field", "   "],
        &["--key", "private_id", "--field", ""],
        &["--key", "private_id", "--field"],
        &["--field", "--key", "private_id"],
    ] {
        let out = run(flags, good, good)?;
        assert_eq!(out.status.code(), Some(2), "{flags:?}");
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
    }

    // Exact 31 non-key --field boundary succeeds (including with 20 changed rows and --amount) within 2048 bytes;
    // 32nd field (or 31 + distinct --amount) fails closed.
    let rows_32 = |offset: i64| {
        let items: Vec<_> = (1..=20)
            .map(|row_id| {
                let cols: Vec<_> = (0..32)
                    .map(|n| {
                        let val = if n == 0 { row_id } else { n + offset };
                        format!("\"private_f{n}\":{val}")
                    })
                    .collect();
                format!("{{{}}}", cols.join(","))
            })
            .collect();
        format!("[{}]", items.join(","))
    };
    let mut max_flags = vec![
        "--key".to_owned(),
        "private_f0".to_owned(),
        "--amount".to_owned(),
        "private_f1".to_owned(),
    ];
    for n in 1..32 {
        max_flags.push("--field".to_owned());
        max_flags.push(format!("private_f{n}"));
    }
    let max_refs: Vec<&str> = max_flags.iter().map(String::as_str).collect();
    let max_out = report(
        &run(&max_refs, rows_32(0).as_bytes(), rows_32(10).as_bytes())?,
        1,
    )?;
    assert_eq!(max_out["scope"], "selected_fields");
    assert_eq!(max_out["changed"], 20);
    assert_eq!(max_out["omitted"], 4);
    assert_eq!(max_out["field_changes"], json!(vec![20; 31]));
    assert_eq!(
        max_out["amounts"],
        json!({"mismatches": 20, "net_delta_minor": "200"})
    );

    // Adding a 32nd --field or a separate --amount beyond 31 non-key fields fails with exit 2.
    let mut base_31 = vec!["--key".to_owned(), "private_f0".to_owned()];
    for n in 1..32 {
        base_31.push("--field".to_owned());
        base_31.push(format!("private_f{n}"));
    }
    let mut over_flags = base_31.clone();
    over_flags.push("--field".to_owned());
    over_flags.push("private_f32".to_owned());
    let over_refs: Vec<&str> = over_flags.iter().map(String::as_str).collect();

    let mut over_amt = base_31;
    over_amt.push("--amount".to_owned());
    over_amt.push("private_amt".to_owned());
    let over_amt_refs: Vec<&str> = over_amt.iter().map(String::as_str).collect();
    for flags in [over_refs, over_amt_refs] {
        let out = run(&flags, rows_32(0).as_bytes(), rows_32(0).as_bytes())?;
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(
            out.stderr,
            b"broxy: reconcile selects at most 31 non-key fields\n"
        );
    }

    // Selected field names are literal (no shell or ref expansion) and Unicode escapes match decoded names.
    let literal_before =
        br#"[{"private_id":1,"$(private_cmd)":"a","{{ref:private_id}}":"x","\u0061":"old"}]"#;
    let literal_after =
        br#"[{"private_id":1,"$(private_cmd)":"a","{{ref:private_id}}":"y","a":"old"}]"#;
    let literal = report(
        &run(
            &[
                "--key",
                "private_id",
                "--field",
                "$(private_cmd)",
                "--field",
                "{{ref:private_id}}",
                "--field",
                "a",
            ],
            literal_before,
            literal_after,
        )?,
        1,
    )?;
    assert_eq!(literal["field_changes"], json!([0, 1, 0]));
    Ok(())
}

#[test]
fn reconcile_help_documents_field_option_and_scope() -> Result {
    let dir = TempDir::new()?;
    let out = Command::new(env!("CARGO_BIN_EXE_broxy"))
        .env_clear()
        .env("HOME", dir.path())
        .env("BROXY_FEEDBACK", "0")
        .args(["reconcile", "--help"])
        .output()?;
    assert_eq!(out.status.code(), Some(0));
    let help = String::from_utf8(out.stdout)?;
    for token in [
        "--key FIELD",
        "--amount FIELD",
        "--field FIELD",
        "scope",
        "Exit 0",
    ] {
        assert!(help.contains(token), "missing {token:?} in:\n{help}");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn non_utf8_field_option_is_rejected_without_leaking_paths() -> Result {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};
    let dir = TempDir::new()?;
    fs::write(dir.path().join("private_before"), b"[{\"id\":1}]")?;
    fs::write(dir.path().join("private_after"), b"[{\"id\":1}]")?;
    let bad_field = OsString::from_vec(vec![b'p', b'r', b'i', b'v', 0xff]);
    let out = Command::new(env!("CARGO_BIN_EXE_broxy"))
        .env_clear()
        .env("HOME", dir.path())
        .env("BROXY_FEEDBACK", "0")
        .env("BROXY_AGENT", "1")
        .current_dir(dir.path())
        .args(["reconcile", "--key", "id", "--field"])
        .arg(&bad_field)
        .args(["private_before", "private_after"])
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"broxy: expected UTF-8 text\n");
    Ok(())
}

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
fn only_filters_select_each_kind_without_altering_counts_or_verdict() -> Result {
    let before = br#"[
        {"private_invoice":"private_eq","private_cents":100,"private_note":"same"},
        {"private_invoice":"private_note_1","private_cents":200,"private_note":"old1"},
        {"private_invoice":"private_amt_1","private_cents":300,"private_note":"same"},
        {"private_invoice":"private_left_1","private_cents":400,"private_note":"x"},
        {"private_invoice":"private_dup_1","private_cents":500,"private_note":"d1"},
        {"private_invoice":"private_dup_1","private_cents":501,"private_note":"d2"},
        {"private_invoice":"private_note_2","private_cents":600,"private_note":"old2"},
        {"private_invoice":"private_amt_2","private_cents":700,"private_note":"same"},
        {"private_invoice":"private_left_2","private_cents":800,"private_note":"x"}
    ]"#;
    let after = br#"[
        {"private_invoice":"private_right_1","private_cents":900,"private_note":"r1"},
        {"private_invoice":"private_eq","private_cents":100,"private_note":"same"},
        {"private_invoice":"private_note_1","private_cents":200,"private_note":"new1"},
        {"private_invoice":"private_amt_1","private_cents":310,"private_note":"same"},
        {"private_invoice":"private_dup_1","private_cents":500,"private_note":"d1"},
        {"private_invoice":"private_note_2","private_cents":600,"private_note":"new2"},
        {"private_invoice":"private_amt_2","private_cents":695,"private_note":"same"},
        {"private_invoice":"private_right_2","private_cents":950,"private_note":"r2"},
        {"private_invoice":"private_dup_2","private_cents":10,"private_note":"a"},
        {"private_invoice":"private_dup_2","private_cents":11,"private_note":"b"}
    ]"#;

    let check_common = |json: &Value| {
        assert_eq!(json["verdict"], "ambiguous");
        assert_eq!(json["before_rows"], 9);
        assert_eq!(json["after_rows"], 10);
        assert_eq!(json["matched"], 1);
        assert_eq!(json["changed"], 4);
        assert_eq!(json["before_only"], 2);
        assert_eq!(json["after_only"], 2);
        assert_eq!(json["before_duplicates"], 1);
        assert_eq!(json["after_duplicates"], 1);
        assert_eq!(json["ambiguous_keys"], 2);
        assert_eq!(
            json["amounts"],
            json!({"mismatches": 2, "net_delta_minor": "5"})
        );
    };

    let base = report(&run(TABLE, before, after)?, 1)?;
    check_common(&base);
    assert!(base.get("sample_window").is_none());

    let cases: &[(&str, &str, usize, Value)] = &[
        (
            "amount-mismatch",
            "amount_mismatch",
            2,
            json!([
                {"kind": "changed", "before": [3], "after": [4]},
                {"kind": "changed", "before": [8], "after": [7]}
            ]),
        ),
        (
            "changed",
            "changed",
            4,
            json!([
                {"kind": "changed", "before": [2], "after": [3]},
                {"kind": "changed", "before": [3], "after": [4]},
                {"kind": "changed", "before": [7], "after": [6]},
                {"kind": "changed", "before": [8], "after": [7]}
            ]),
        ),
        (
            "before-only",
            "before_only",
            2,
            json!([
                {"kind": "before_only", "before": [4], "after": []},
                {"kind": "before_only", "before": [9], "after": []}
            ]),
        ),
        (
            "after-only",
            "after_only",
            2,
            json!([
                {"kind": "after_only", "before": [], "after": [1]},
                {"kind": "after_only", "before": [], "after": [8]}
            ]),
        ),
        (
            "ambiguous",
            "ambiguous",
            2,
            json!([
                {"kind": "ambiguous", "before": [5, 6], "after": [5]},
                {"kind": "ambiguous", "before": [], "after": [9, 10]}
            ]),
        ),
    ];

    for (cli_kind, json_kind, matching, expected_samples) in cases {
        let out = report(
            &run(
                &[
                    "--key",
                    "private_invoice",
                    "--amount",
                    "private_cents",
                    "--only",
                    cli_kind,
                ],
                before,
                after,
            )?,
            1,
        )?;
        check_common(&out);
        assert_eq!(
            out["sample_window"],
            json!({"filter": json_kind, "offset": 0, "matching": matching})
        );
        assert_eq!(out["samples"], *expected_samples);
        assert_eq!(out["omitted"], 0);
    }

    // --offset with default filter exposes sample_window with filter "all".
    let paged_all = report(
        &run(
            &[
                "--key",
                "private_invoice",
                "--amount",
                "private_cents",
                "--offset",
                "8",
            ],
            before,
            after,
        )?,
        1,
    )?;
    check_common(&paged_all);
    assert_eq!(
        paged_all["sample_window"],
        json!({"filter": "all", "offset": 8, "matching": 10})
    );
    assert_eq!(
        paged_all["samples"],
        json!([
            {"kind": "after_only", "before": [], "after": [8]},
            {"kind": "ambiguous", "before": [], "after": [9, 10]}
        ])
    );
    assert_eq!(paged_all["omitted"], 0);

    // Filter with zero matches preserves non-equal verdict and counts.
    let diff_only_changed = report(
        &run(
            &["--key", "private_invoice", "--only", "before-only"],
            br#"[{"private_invoice":"private_a","private_note":"old"}]"#,
            br#"[{"private_invoice":"private_a","private_note":"new"}]"#,
        )?,
        1,
    )?;
    assert_eq!(diff_only_changed["verdict"], "different");
    assert_eq!(diff_only_changed["changed"], 1);
    assert_eq!(
        diff_only_changed["sample_window"],
        json!({"filter": "before_only", "offset": 0, "matching": 0})
    );
    assert_eq!(diff_only_changed["samples"], json!([]));
    assert_eq!(diff_only_changed["omitted"], 0);

    // Equal inputs with an active filter keep exit 0 and verdict "equal".
    let equal_filtered = report(
        &run(
            &["--only", "before-only"],
            br#"["private_1","private_2"]"#,
            br#"["private_2","private_1"]"#,
        )?,
        0,
    )?;
    assert_eq!(equal_filtered["verdict"], "equal");
    assert_eq!(
        equal_filtered["sample_window"],
        json!({"filter": "before_only", "offset": 0, "matching": 0})
    );
    assert_eq!(equal_filtered["samples"], json!([]));
    assert_eq!(equal_filtered["omitted"], 0);

    // --only amount-mismatch composes cleanly with --field and --scope.
    let scoped = report(
        &run(
            &[
                "--key",
                "private_invoice",
                "--amount",
                "private_cents",
                "--field",
                "private_note",
                "--only",
                "amount-mismatch",
            ],
            before,
            after,
        )?,
        1,
    )?;
    assert_eq!(scoped["scope"], "selected_fields_and_amount");
    assert_eq!(scoped["field_changes"], json!([2]));
    assert_eq!(
        scoped["sample_window"],
        json!({"filter": "amount_mismatch", "offset": 0, "matching": 2})
    );
    assert_eq!(
        scoped["samples"],
        json!([
            {"kind": "changed", "before": [3], "after": [4]},
            {"kind": "changed", "before": [8], "after": [7]}
        ])
    );
    Ok(())
}

#[test]
fn only_and_offset_reject_invalid_flags_and_preserve_overflow_checks() -> Result {
    let good = br#"[{"private_invoice":"private_a","private_cents":10}]"#;
    for flags in [
        &["--only", "amount-mismatch"][..],
        &["--key", "private_invoice", "--only", "amount-mismatch"],
        &[
            "--key",
            "private_invoice",
            "--amount",
            "private_cents",
            "--only",
            "unknown",
        ],
        &[
            "--key",
            "private_invoice",
            "--amount",
            "private_cents",
            "--only",
            "private_secret",
        ],
        &[
            "--key",
            "private_invoice",
            "--amount",
            "private_cents",
            "--only",
            "amount_mismatch",
        ],
        &[
            "--key",
            "private_invoice",
            "--amount",
            "private_cents",
            "--only",
            "changed",
            "--only",
            "before-only",
        ],
        &[
            "--key",
            "private_invoice",
            "--amount",
            "private_cents",
            "--offset",
            "0",
            "--offset",
            "16",
        ],
        &[
            "--key",
            "private_invoice",
            "--amount",
            "private_cents",
            "--offset",
            "-1",
        ],
        &[
            "--key",
            "private_invoice",
            "--amount",
            "private_cents",
            "--offset",
            "+1",
        ],
        &[
            "--key",
            "private_invoice",
            "--amount",
            "private_cents",
            "--offset",
            "abc",
        ],
        &[
            "--key",
            "private_invoice",
            "--amount",
            "private_cents",
            "--offset",
            "private_abc",
        ],
        &[
            "--key",
            "private_invoice",
            "--amount",
            "private_cents",
            "--offset",
            "99999999999999999999999",
        ],
        &[
            "--key",
            "private_invoice",
            "--amount",
            "private_cents",
            "--only",
            "",
        ],
        &[
            "--key",
            "private_invoice",
            "--amount",
            "private_cents",
            "--offset",
            "",
        ],
        &[
            "--key",
            "private_invoice",
            "--amount",
            "private_cents",
            "--only",
        ],
        &[
            "--key",
            "private_invoice",
            "--amount",
            "private_cents",
            "--offset",
        ],
        &[
            "--key",
            "private_invoice",
            "--only",
            "--amount",
            "private_cents",
        ],
        &[
            "--key",
            "private_invoice",
            "--offset",
            "--amount",
            "private_cents",
        ],
    ] {
        let out = run(flags, good, good)?;
        assert_eq!(out.status.code(), Some(2), "{flags:?}");
        assert!(out.stdout.is_empty(), "{flags:?}");
        assert!(!out.stderr.is_empty(), "{flags:?}");
    }

    // Overflow detection must remain fail-closed even when --only excludes changed rows.
    let zero = br#"[{"private_invoice":1,"private_cents":0}]"#;
    let max = br#"[{"private_invoice":1,"private_cents":9223372036854775807}]"#;
    let min = br#"[{"private_invoice":1,"private_cents":-9223372036854775808}]"#;
    let overflow = run(
        &[
            "--key",
            "private_invoice",
            "--amount",
            "private_cents",
            "--only",
            "before-only",
        ],
        min,
        max,
    )?;
    assert_eq!(overflow.status.code(), Some(2));
    assert!(overflow.stdout.is_empty());
    assert_eq!(overflow.stderr, b"broxy: amount overflow\n");
    assert_eq!(
        report(
            &run(
                &[
                    "--key",
                    "private_invoice",
                    "--amount",
                    "private_cents",
                    "--only",
                    "amount-mismatch",
                ],
                zero,
                min,
            )?,
            1
        )?["sample_window"]["matching"],
        1
    );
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

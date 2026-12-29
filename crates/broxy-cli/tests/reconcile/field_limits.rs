#[cfg(unix)]
use super::fs;
use super::{Command, Result, TempDir, json, report, run};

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

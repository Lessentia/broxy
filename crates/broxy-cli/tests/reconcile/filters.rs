use super::{Result, TABLE, Value, json, report, run};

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

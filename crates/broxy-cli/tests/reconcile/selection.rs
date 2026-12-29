use super::{Result, json, report, run};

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

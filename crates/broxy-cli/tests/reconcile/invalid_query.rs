use super::{Result, report, run};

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

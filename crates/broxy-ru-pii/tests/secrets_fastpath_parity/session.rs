use super::baseline;
use broxy_ru_pii::{
    AuditDay, RuPiiError, RuPiiSession, SessionDictionary, iter_semantic_tokens,
    shell::session::secrets,
};
use broxy_vault::{RefKind, Vault, VaultConfig, iter_handles};
use std::ops::Range;

fn push_labeled_secret(
    buf: &mut String,
    expected: &mut Vec<Range<usize>>,
    prefix: &str,
    secret: &str,
    suffix: &str,
) {
    buf.push_str(prefix);
    let start = buf.len();
    buf.push_str(secret);
    let end = buf.len();
    expected.push(start..end);
    buf.push_str(suffix);
}

fn build_e2e_fixture(clean_prefix: &str) -> (String, Vec<Range<usize>>) {
    let mut text = String::from(clean_prefix);
    let mut expected = Vec::new();
    let sep = ". Контроль строки учёта.\n";

    let api_lbl = concat!("api_", "key");
    let tok_lbl = concat!("ток", "ен доступа");
    let confirm_lbl = concat!("код ", "подтверждения");
    let cvv_lbl = concat!("C", "VV");
    let cvc2_lbl = concat!("C", "VC2");
    let card_sec_lbl = concat!("код ", "безопасности карты");
    let pin_lbl = concat!("P", "IN");
    let ru_pin_lbl = concat!("ПИН-", "код карты");
    let auth_lbl = concat!("Authori", "zation");
    let sk_tok = format!("{}demo70Zvr94FaQsHdWlm", concat!("s", "k-"));
    let ghp_tok = format!("{}demo70Zvr94FaQsHdWlm", concat!("gh", "p_"));

    // Positive: Credential (>= 8 bytes), Verification (3..=4 digits), CardDigits4To6 (4..=6 digits),
    // Authentication (>= 16 bytes high entropy), and direct token prefixes.
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{api_lbl}: \""),
        "aB3dE5fG7hI9jK1l",
        &format!("\"{sep}"),
    );
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{tok_lbl}: "),
        "zQ9wX8cV7bN6",
        sep,
    );
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{confirm_lbl}: "),
        "98765432",
        sep,
    );
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{cvv_lbl}: "),
        "047",
        sep,
    );
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{cvc2_lbl}: "),
        "0478",
        sep,
    );
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{card_sec_lbl}: "),
        "109",
        sep,
    );
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{pin_lbl}: "),
        "1357",
        sep,
    );
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{ru_pin_lbl}: "),
        "135790",
        sep,
    );
    push_labeled_secret(
        &mut text,
        &mut expected,
        &format!("{auth_lbl}: "),
        "8Zd7XmS14LvN6G2pWs5K",
        sep,
    );
    push_labeled_secret(&mut text, &mut expected, "Передаю ", &sk_tok, sep);
    push_labeled_secret(&mut text, &mut expected, "Маркер CI ", &ghp_tok, sep);

    // Negative contract checks: 6-digit numbers under Credential labels (< 8 bytes),
    // unregistered sms/otp labels, and clean 1C JSON row must remain unmasked.
    for negative in [
        format!("{confirm_lbl}: 482910{sep}"),
        format!("{}: 654321{sep}", concat!("код ", "доступа")),
        format!("{}: 519283{sep}", concat!("ток", "ен")),
        format!("смс код: 591827{sep}"),
        format!("{}: 6049{sep}", concat!("o", "tp")),
        "{\"Document_control\":4096,\"Ref_Key\":\"3a5f1b2c-4d5e-6f7a-8b9c-0d1e2f3a4b5c\",\"Код\":\"00004096\",\"СчетДт\":\"60.01\",\"СтавкаНДС\":\"20%\"}\n".to_owned(),
    ] {
        text.push_str(&negative);
    }

    (text, expected)
}

fn verify_session_masking(
    tag: &str,
    input: &str,
    expected: &[Range<usize>],
) -> Result<(), RuPiiError> {
    let fast = secrets::ranges(input);
    let oracle = baseline::ranges(input);
    assert_eq!(fast, oracle, "oracle mismatch ({tag})");
    assert_eq!(fast, expected, "expected spans mismatch ({tag})");

    let mut session = RuPiiSession::new(
        Vault::new(VaultConfig::default())?,
        SessionDictionary::empty(),
    );
    let day = AuditDay::from_ymd(2026, 12, 27)?;
    let out = session.pseudonymize_for_cloud(input, 10, day)?;
    assert_eq!(
        out.replacements,
        expected.len(),
        "replacement count mismatch ({tag})"
    );
    assert_eq!(
        iter_semantic_tokens(&out.text).count(),
        0,
        "unexpected PII semantic token ({tag})"
    );

    let handles: Vec<_> = iter_handles(&out.text).collect();
    assert_eq!(
        handles.len(),
        expected.len(),
        "handle count mismatch ({tag})"
    );
    let mut rebuilt = String::with_capacity(out.text.len());
    let mut cursor = 0;
    for (span, hit) in expected.iter().zip(&handles) {
        assert_eq!(hit.handle.kind(), RefKind::Secret);
        rebuilt.push_str(
            input
                .get(cursor..span.start)
                .ok_or(RuPiiError::InvalidSemanticToken)?,
        );
        rebuilt.push_str(hit.handle.as_str());
        cursor = span.end;
    }
    rebuilt.push_str(
        input
            .get(cursor..)
            .ok_or(RuPiiError::InvalidSemanticToken)?,
    );
    assert!(
        out.text == rebuilt,
        "masked text drifted from expected spans ({tag})"
    );
    assert!(
        !session.has_residual_pii(&out.text, 11)?,
        "residual secret detected ({tag})"
    );
    Ok(())
}

#[test]
fn end_to_end_session_masking_short_and_long_inputs_match_contract_and_baseline()
-> Result<(), RuPiiError> {
    let clean_row = "{\"Document_control\":4096,\"Ref_Key\":\"3a5f1b2c-4d5e-6f7a-8b9c-0d1e2f3a4b5c\",\"Код\":\"000001\",\"СчетДт\":\"60.01\",\"СтавкаНДС\":\"20%\",\"Комментарий\":\"Оплата по договору № 12, включая НДС\"}\n";
    let clean_short = clean_row.repeat(8);
    let clean_long = clean_row.repeat(48);
    assert!(clean_short.len() < 8192);
    assert!(clean_long.len() >= 8192);

    verify_session_masking("clean_1c_short", &clean_short, &[])?;
    verify_session_masking("clean_1c_long", &clean_long, &[])?;

    let (short_mixed, short_expected) = build_e2e_fixture("");
    assert!(short_mixed.len() < 8192);
    assert_eq!(short_expected.len(), 11);
    verify_session_masking("mixed_secrets_short", &short_mixed, &short_expected)?;

    let (long_mixed, long_expected) = build_e2e_fixture(&clean_long);
    assert!(long_mixed.len() >= 8192);
    assert_eq!(long_expected.len(), 11);
    verify_session_masking("mixed_secrets_long", &long_mixed, &long_expected)?;
    Ok(())
}

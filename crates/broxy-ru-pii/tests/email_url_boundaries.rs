//! Candidate boundaries are byte offsets, including after non-ASCII separators.

use broxy_ru_pii::{
    AuditDay, DetectedRuSpan, DetectionBasis, RuEntityKind, RuPiiSession, SessionDictionary,
    scan_ru_pii,
};
use broxy_vault::{SessionSalt, Vault, VaultConfig};

#[test]
fn semicolon_list_and_query_are_masked_in_order() -> Result<(), Box<dyn std::error::Error>> {
    let at = '@';
    let names = [
        format!("one{at}example.test"),
        format!("two{at}example.test"),
        format!("more{at}example.test"),
    ];
    let text = format!(
        "Список {};{} https://example.test/?to={}",
        names[0], names[1], names[2]
    );
    let mut expected = Vec::new();
    for name in &names {
        let start = text.find(name).ok_or("missing address in fixture")?;
        expected.push(DetectedRuSpan {
            start,
            end: start + name.len(),
            kind: RuEntityKind::NetworkAddress,
            basis: DetectionBasis::ContextVerified,
            canonical_key: None,
        });
    }
    assert_eq!(scan_ru_pii(&text), expected);
    let vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([7; 32]));
    let mut session = RuPiiSession::new(vault, SessionDictionary::empty());
    let output = session.pseudonymize_for_cloud(&text, 1, AuditDay::from_ymd(2026, 12, 28)?)?;
    assert_eq!(output.replacements, names.len());
    for name in names {
        assert!(!output.text.contains(&name));
    }
    Ok(())
}

#[test]
fn authority_persists_across_candidates_until_a_real_break() {
    let at = '@';
    let hidden = format!("skip{at}example.test");
    let visible = format!("show{at}example.test");
    let prefix = format!("😀 x://host;{hidden};{hidden}");
    for boundary in [
        ",", "\u{2003}", "\u{a0}", "\"", "'", "(", "<", "[", "/to=", "?", "#",
    ] {
        let text = format!("{prefix}{boundary}{visible};x://host;{hidden}");
        let start = prefix.len() + boundary.len();
        assert_eq!(
            scan_ru_pii(&text),
            [DetectedRuSpan {
                start,
                end: start + visible.len(),
                kind: RuEntityKind::NetworkAddress,
                basis: DetectionBasis::ContextVerified,
                canonical_key: None,
            }],
            "wrong transition for {boundary:?}"
        );
    }
}

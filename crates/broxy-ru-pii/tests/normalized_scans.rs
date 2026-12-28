//! Keep the public character map and check each independent normalized scan.

use broxy_ru_pii::{
    AuditDay, RuPiiSession, SessionDictionaryBuilder, normalize_for_match, strip_invisibles,
};
use broxy_vault::{Vault, VaultConfig};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn public_identity_views_keep_each_character_range() {
    let text = "ёж 🙂";
    for view in [strip_invisibles(text), normalize_for_match(text)] {
        assert_eq!(view.spans.len(), text.chars().count());
        for (span, (start, ch)) in view.spans.iter().zip(text.char_indices()) {
            let end = start + ch.len_utf8();
            assert_eq!((span.orig_start, span.orig_end), (start, end));
            assert_eq!((span.norm_start, span.norm_end), (start, end));
            assert_eq!(view.map_span(start, end), Some((start, end)));
        }
    }
}

#[test]
fn empty_dictionary_still_checks_invisible_digits() -> TestResult {
    let vault = Vault::new(VaultConfig::default())?;
    let mut session = RuPiiSession::new(vault, SessionDictionaryBuilder::new().build()?);
    let day = AuditDay::from_ymd(2026, 12, 28)?;
    for separator in [
        '\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{feff}', '\u{ad}',
    ] {
        let input = format!("Старт 7707{separator}083893 конец");
        assert!(session.has_residual_pii(&input, 17)?);
        let out = session.pseudonymize_for_cloud(&input, 17, day)?;
        assert_eq!(out.replacements, 1);
        assert!(out.text.starts_with("Старт "));
        assert!(out.text.ends_with(" конец"));
        assert!(!out.text.contains(separator));
        assert!(!out.text.contains("7707"));
        assert!(!out.text.contains("083893"));
        assert!(!session.has_residual_pii(&out.text, 17)?);
    }
    Ok(())
}

#[test]
fn dictionary_folds_each_kind_of_obfuscation_independently() -> TestResult {
    let vault = Vault::new(VaultConfig::default())?;
    let mut builder = SessionDictionaryBuilder::new();
    builder.add_organization("ООО «Вектор-Сервис»")?;
    let mut session = RuPiiSession::new(vault, builder.build()?);
    let day = AuditDay::from_ymd(2026, 12, 28)?;
    let clean = "Старт ООО Вектор-Сервис конец";
    let expected = session.pseudonymize_for_cloud(clean, 17, day)?;
    assert_eq!(expected.replacements, 1);
    for name in [
        "Bектop-Cервис",
        "Век\u{200b}тор-Сервис",
        "Bек\u{ad}тop-Cервис",
    ] {
        let input = format!("Старт ООО {name} конец");
        assert!(session.has_residual_pii(&input, 17)?);
        let out = session.pseudonymize_for_cloud(&input, 17, day)?;
        assert_eq!(out, expected);
        assert!(!session.has_residual_pii(&out.text, 17)?);
    }
    Ok(())
}

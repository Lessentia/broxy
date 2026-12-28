//! Context and byte offsets for spoken numbers after non-numeric words.

use broxy_ru_pii::{DetectedRuSpan, DetectionBasis, RuEntityKind, scan_ru_pii};

#[test]
fn anchor_must_fall_inside_the_context_window() {
    let label = "паспорт ";
    let padding = "x".repeat(96 - label.len() - 1);
    let prefix = format!("{label}{padding} ");
    let value = "СТО ДВЕСТИ";
    let text = format!("{prefix}{value}. Done");
    assert_eq!(prefix.len(), 96);
    assert!(scan_ru_pii(&format!("{prefix}  {value}")).is_empty());
    assert_eq!(
        scan_ru_pii(&text),
        [DetectedRuSpan {
            start: prefix.len(),
            end: prefix.len() + value.len(),
            kind: RuEntityKind::PassportRf,
            basis: DetectionBasis::ContextVerified,
            canonical_key: None,
        }]
    );
}

#[test]
fn spoken_run_stays_in_its_clause_and_keeps_the_original_byte_range() {
    let prefix = "Паспорт. Один два три четыре пять шесть. Телефон для связи: ";
    let value = "ОДИН, два-три четыре пять шестёрка";
    let text = format!("{prefix}{value}. Конец");
    assert_eq!(
        scan_ru_pii(&text),
        [DetectedRuSpan {
            start: prefix.len(),
            end: prefix.len() + value.len(),
            kind: RuEntityKind::PhoneRf,
            basis: DetectionBasis::ContextVerified,
            canonical_key: None,
        }]
    );
    assert!(scan_ru_pii("Batch entry: one two three").is_empty());
    assert!(scan_ru_pii("Телефон: один два три четыре пять").is_empty());
}

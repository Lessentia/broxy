//! Original UTF-8 offsets and context boundaries shared by the document detectors.

use broxy_ru_pii::RuEntityKind::{OmsPolicy, PassportRf, Snils};
use broxy_ru_pii::{RuEntityKind, scan_ru_pii};
use std::time::Instant;

fn assert_only(prefix: &str, value: &str, kind: RuEntityKind) {
    let text = format!("{prefix}{value}");
    let hits = scan_ru_pii(&text);
    assert!(
        matches!(hits.as_slice(), [hit] if hit.kind == kind
            && hit.start == prefix.len() && hit.end == text.len()
            && text.get(hit.start..hit.end) == Some(value)),
        "{text:?} {hits:?}"
    );
}

fn assert_clean(inputs: &[&str]) {
    let false_hits: Vec<_> = inputs
        .iter()
        .filter(|text| !scan_ru_pii(text).is_empty())
        .collect();
    assert!(false_hits.is_empty(), "{false_hits:?}");
}

#[test]
fn last_passport_governs_an_isolated_series_or_number() {
    for (prefix, value) in [
        (
            "паспорт изделия проверил Иванов, паспорт РФ номер ",
            "123456",
        ),
        ("паспорт изделия, паспорт РФ серия ", "4510"),
        ("паспорт оборудования, паспорт клиента № ", "123456"),
        ("паспорт изделия, ПАСП. РФ серия ", "4510"),
        ("İ 📋 паспорт изделия, İ паспорт РФ номер ", "123456"),
        ("технический паспорт, паспорт гражданина РФ № ", "123456"),
    ] {
        assert_only(prefix, value, PassportRf);
    }
}

#[test]
fn personal_context_cannot_override_a_later_product_label() {
    assert_clean(&[
        "паспорт РФ не приложен, паспорт изделия номер 123456",
        "паспорт РФ, технический паспорт серия 4510",
        "İ паспорт РФ, İ паспорт оборудования № 123456",
        "паспорт РФ, заводской пасп. номер 123456",
    ]);
}

#[test]
fn product_modifiers_apply_to_the_governing_noun() {
    assert_clean(&[
        "Технический паспорт, серия 4510 12345S",
        "Технический паспорт, номер 123456",
        "Тех. паспорт, серия 4510",
        "тех паспорт, номер 123456",
        "Кадастровый паспорт, номер 123456",
        "Заводской паспорт, серия 4510",
        "Паспорта изделия, номер 123456",
        "К паспорту  оборудования, серия 4510",
        "С паспортом\tкачества, номер 123456",
        "В паспорте объекта, серия 4510",
        "из кадастрового паспорта 4510 12345",
        "по кадастровому паспорту 4510 12345S",
        "заводского паспорта 4510 12345S",
        "тех паспорт 4510 12345S",
        "С заводским паспортом 4510 12О456",
        "Пасп. изделия 4510 12О456",
    ]);
    assert_only(
        "Иванов работал на заводе, паспорт РФ № ",
        "123456",
        PassportRf,
    );
}

#[test]
fn only_queries_treat_as_and_kak_as_aliases() {
    assert_only("указан как паспорт ", "4510 12345S", PassportRf);
    assert_only("записано как СНИЛС ", "112-23S-445 90", Snils);
    assert_only("записано как ОМС ", "7712 3456 78в0 1234", OmsPolicy);
    assert_only("recorded as passport ", "4510 12345S", PassportRf);
    assert_only("указан как паспорт ", "4510 12О456", PassportRf);
    assert_only("SELECT 1; указан как паспорт ", "4510 12345S", PassportRf);
    assert_clean(&[
        "ВЫБРАТЬ Код КАК Паспорт 4510 12345S",
        "ВЫБРАТЬ Код КАК Паспорт 4510 12О456",
        "SELECT x AS passport 4510 12О456",
        "ВЫБРАТЬ Код КАК СНИЛС 112-23S-445 90",
        "SELECT x AS passport 4510 12345S",
        "SELECT x AS oms 7712 3456 78в0 1234",
    ]);
}

#[test]
fn structured_codes_are_not_passport_series_or_number_prefixes() {
    assert_clean(&[
        "Паспорт: 77:01:0001001",
        "Паспорт: 26.20.11000",
        "Паспорт: 12/34/567890",
        "Паспорт: 10, 20, 123456",
        "Паспорт: 4510 123456:12",
        "Паспорт: 4510 12345S:12",
        "Паспорт: 4510 12345О:12",
    ]);
    for value in ["45 10/12S456", "45-10.12345S", "4510:123456", "4510, 12345"] {
        assert_only("Паспорт: ", value, PassportRf);
    }
}

#[test]
fn dense_rejected_fields_scale_linearly() {
    // The digit prevents the no-digit fast path from skipping the OCR scan.
    let scan = |count| {
        let input = format!(
            "{}{}0",
            "паспорт есть данные ".repeat(count),
            "омс аааа аааа аааа аааа ".repeat(count)
        );
        let start = Instant::now();
        assert!(scan_ru_pii(&input).is_empty());
        start.elapsed().as_millis()
    };
    scan(1);
    let small = scan(500);
    let large = scan(2_000);
    assert!(
        large < 10 * small + 500,
        "500 pairs: {small} ms, 2000 pairs: {large} ms"
    );
}

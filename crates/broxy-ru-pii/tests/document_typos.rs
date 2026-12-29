//! Synthetic paired controls. A partial redaction counts as a miss.

use broxy_ru_pii::RuEntityKind::{OmsPolicy, PassportRf, Snils};
use broxy_ru_pii::{DetectionBasis, RuEntityKind, scan_ru_pii};

fn exact(label: &str, value: &str, kind: RuEntityKind) -> bool {
    let text = format!("{label}{value}!");
    let hits = scan_ru_pii(&text);
    matches!(hits.as_slice(), [hit] if hit.kind == kind
        && hit.basis == DetectionBasis::ContextVerified
        && hit.start == label.len()
        && hit.end == label.len() + value.len()
        && text.get(hit.start..hit.end) == Some(value))
}

#[test]
fn digit_substitutions_in_every_passport_position() {
    let mut total = 0;
    let mut hits = 0;
    for glyph in "ОоOoЗзIlБВвбЧSsBgqDT|".chars() {
        for (i, ch) in "4510 123456".char_indices() {
            if ch == ' ' {
                continue;
            }
            let mut value = String::from("4510 123456");
            value.replace_range(i..i + 1, &glyph.to_string());
            total += 1;
            hits += usize::from(exact("📄 Пасп. РФ: ", &value, PassportRf));
        }
    }
    eprintln!("passport substitutions {hits}/{total}");
    assert_eq!(hits, total);
}

#[test]
fn anchored_passport_shapes_and_labels() {
    let inputs = [
        ("паспорт ", "4510 №12345"),
        ("паспорт ", "4510 12345"),
        ("паспорт ", "4510 1234567"),
        ("паспорт ", "451 123456"),
        ("ПАСПОРТ РФ: ", "45 10 № 12345"),
        ("Паспорт: ", "4510 12345б"),
        ("Паспорт ", "4510 12345S"),
        ("Паспорт ", "451O 123456"),
        ("Паспорт ", "45 10 N123456"),
        ("паспорт: серия ", "4510, номер 123456"),
        ("Пасп. сер. ", "45 10 н. 123456"),
        ("паспорт ", "4510 123а56"),
        ("паспорт ", "45x0 123456"),
        ("паспорт ", "4510/123456"),
        ("паспорт ", "4510.123456"),
        ("паспорт ", "4510/12О456"),
        ("паспорт ", "4510.12345S"),
        ("паспорт ", "45 10 №12Б45S"),
        ("паспорт ", "4510 № 12345|"),
        ("паспорт ", "45 10 N1234Ч6"),
        ("Паспорт ", "4510, №: 12q456"),
        ("Паспорт ", "45101234В6"),
        ("паcпорт ", "4510 123456"),
        ("пacпopт РФ ", "4510 12О456"),
        ("паспортт ", "4510 12345"),
        ("папорт ", "4510 12О456"),
        ("пасп. ", "4510 №12345"),
        ("ПАСПОРТА гражданина РФ: ", "45 10 123а56"),
        ("📃 İ — паспорт:\r\n  ", "4510 № 12в456"),
        ("в копии паспорта РФ, серия ", "4510, номер 123а56"),
        ("паспортные данные: ", "45\u{a0}10\u{202f}№ 12S456"),
        ("passport: ", "4510 12345S"),
    ];
    let missed: Vec<_> = inputs
        .iter()
        .filter(|(label, value)| !exact(label, value, PassportRf))
        .collect();
    eprintln!(
        "passport shapes {}/{}",
        inputs.len() - missed.len(),
        inputs.len()
    );
    assert!(missed.is_empty(), "{missed:?}");
}

#[test]
fn exact_width_insurance_numbers() {
    let inputs = [
        ("СНИЛС: ", "112-23S-445 9О", Snils),
        ("СНИЛС № ", "11223344В95", Snils),
        ("SNILS ", "112 2Ч3 445 95", Snils),
        ("СНИЛС: ", "112-233-4а5 95", Snils),
        ("СНИЛС: ", "112-233-44О 95", Snils),
        ("полис ОМС ", "7712 3456 78в0 1234", OmsPolicy),
        ("ОМС: ", "7712345678S01234", OmsPolicy),
        ("ЕНП ", "7712-34q6-7890-123|", OmsPolicy),
        ("ОМС: ", "7712 3456 78а0 1234", OmsPolicy),
        ("ОМС: ", "7712 3456 78О0 1234", OmsPolicy),
    ];
    let missed: Vec<_> = inputs
        .iter()
        .filter(|(label, value, kind)| !exact(label, value, *kind))
        .collect();
    eprintln!("insurance {}/{}", inputs.len() - missed.len(), inputs.len());
    assert!(missed.is_empty(), "{missed:?}");
}

#[test]
fn paired_series_and_number_keep_separate_spans() {
    for (label, series, middle) in [("серия", "4510", ", номер"), ("сер.", "45 10", " н.")]
    {
        let text = format!("{label} {series}{middle} 123456.");
        let hits = scan_ru_pii(&text);
        let parts: Vec<_> = hits
            .iter()
            .filter(|h| h.kind == PassportRf)
            .filter_map(|h| text.get(h.start..h.end))
            .collect();
        assert_eq!(parts, [series, "123456"], "{text}");
    }
}

#[test]
fn clean_business_and_technical_pairs() {
    let labels = [
        "КодНоменклатуры = ",
        "Справочник.ПаспортИзделия.Код = ",
        "ВЫБРАТЬ Т.Код КАК Паспорт ИЗ Т ГДЕ Т.Код = ",
        "SELECT code AS passport FROM stock WHERE code = ",
        "SELECT code FROM orders WHERE order_id = ",
        "SELECT name AS passport, ",
        "Заказ № ",
        "Номер заказа ",
        "Счёт-фактура № ",
        "Платёжное поручение № ",
        "Банковская выписка, операция ",
        "Договор поставки № ",
        "Контракт на ремонт, приложение ",
        "Пункт договора ",
        "В соответствии со ст. ",
        "Федеральный закон, регистрационный номер ",
        "Код ОКПД2 ",
        "ГОСТ ",
        "Товар, артикул ",
        "Серийный номер прибора ",
        "Серия товара ",
        "Техпаспорт ",
        "Паспорт оборудования ",
        "Технический паспорт ",
        "Паспорт изделия ",
        "Паспорт качества ",
        "Образец крови, пробирка ",
        "Регламент лаборатории, код услуги ",
        "Код МКБ-10 ",
        "Версия конфигурации ",
    ];
    let values = [
        "4510 12345",
        "4510 1234567",
        "451 123456",
        "4510 12345S",
        "45 10 N12345б",
        "4510 123а56",
        "4510/12S456",
        "4510.12S456",
        "4510 №12345",
        "45101234В6",
        "112-23S-445 90",
        "7712 3456 78в0 1234",
    ];
    let mut false_hits = Vec::new();
    for label in labels {
        for value in values {
            let text = format!("{label}{value};");
            if !scan_ru_pii(&text).is_empty() {
                false_hits.push(text);
            }
        }
    }
    eprintln!(
        "clean pairs FP {}/{}",
        false_hits.len(),
        labels.len() * values.len()
    );
    assert!(false_hits.is_empty(), "{false_hits:?}");
}

#[test]
fn clean_near_misses_and_boundaries() {
    let inputs = [
        "ВЫБРАТЬ Код КАК Паспорт 4510 12345S",
        "Таблица.Паспорт 4510 12345S",
        "SELECT x AS passport 4510 12345S",
        "SELECT p.passport 4510 12345S",
        "SELECT x AS snils 112-23S-445 90",
        "SELECT x AS oms 7712 3456 78в0 1234",
        "SELECT passport = '4510 12345S'",
        "Код_паcпорт 4510 12345S",
        "распапорт 4510 12345S",
        "папортный 4510 12345S",
        "паспарту 4510 12345S",
        "паспорт_файла 4510 12345S",
        "паспорт X4510 12345S",
        "паспорт 4510 12345S_2",
        "паспорт 4510 12345Sб",
        "паспорт 4510 12345S.22",
        "паспорт 4510 12345S-22",
        "паспорт 4510 12345S/22",
        "паспорт 4510 12345|7",
        "паспорт 4510 12345|_",
        "паспорт 4510 12345||",
        "паспорт 4510 12345X",
        "паспорт 4510 12ах56",
        "паспорт 45S0 12Q456",
        "паспорт 45S0 12B45T",
        "паспорт 4510 1234",
        "паспорт 4510 12345678",
        "паспорт 451 12345",
        "паспорт 451012345",
        "паспорт 45101234567",
        "паспорт 2026-12-29",
        "паспорт 2026.12.29",
        "Паспорт не приложен, договор 4510 12345S",
        "Паспорт:\nЗаказ 4510 12345S",
        "Паспорт: нет\n4510 12345S",
        "паспорт изделия, серия 4510 12345S",
        "серия 4510 12345",
        "номер 4510 12345S",
        "Полисорб 7712 3456 78в0 1234",
        "Полис страхования груза 7712 3456 78в0 1234",
        "ОМС, код услуги 7712 3456 78в0 1234",
        "ОМС 7712 34в6 78S0 12B4",
        "СНИЛС 112-23S-445 9",
        "СНИЛС 112-23S-445 901",
        "СНИЛС 11S-23S-44B 90",
    ];
    let fp: Vec<_> = inputs
        .iter()
        .filter(|text| !scan_ru_pii(text).is_empty())
        .collect();
    eprintln!("clean boundaries FP {}/{}", fp.len(), inputs.len());
    assert!(fp.is_empty(), "{fp:?}");
}

#[test]
fn a_local_label_only_authorizes_its_own_value() {
    for text in [
        "Технический паспорт 4510 12345S, паспорт РФ: 4510 123а56.",
        "паспорт РФ: 4510 123а56, артикул 4510 12345S.",
        "паспорт РФ: 4510 123а56, паспорт изделия 4510 12345S.",
        "тех. паспорт 4510 12345S, паспорт РФ: 4510 123а56.",
        "паспорт: нет. Паспорт РФ: 4510 123а56.",
    ] {
        let hits = scan_ru_pii(text);
        assert!(
            matches!(hits.as_slice(), [h] if h.kind == PassportRf
                && text.get(h.start..h.end) == Some("4510 123а56")),
            "{text} {hits:?}"
        );
    }
}

#[test]
fn a_phone_or_a_product_series_is_not_a_passport() {
    for text in [
        "Паспорт 8916 1234567",
        "Паспорт 7916 1234567",
        "Паспорт: +7 (916) 123-45-67",
        "Оборудование, сер. 45 10 н. 123456",
        "Партия товара, серия 4510 н. 123456",
        "Паспорт 00 10 № 12345",
        "Паспорт 0010 № 1234567",
    ] {
        assert!(
            !scan_ru_pii(text).iter().any(|h| h.kind == PassportRf),
            "{text}"
        );
    }
}

#[test]
fn named_fields_keep_their_own_document_kinds() {
    let mixed =
        "Форма 📋: паспорт номер 4510 123а56, СНИЛС: 112-23S-445 90, ОМС: 7712 3456 78в0 1234.";
    let spans = scan_ru_pii(mixed);
    let found: Vec<_> = spans
        .iter()
        .filter_map(|span| Some((span.kind, mixed.get(span.start..span.end)?)))
        .collect();
    assert_eq!(
        found,
        [
            (PassportRf, "4510 123а56"),
            (Snils, "112-23S-445 90"),
            (OmsPolicy, "7712 3456 78в0 1234"),
        ]
    );
}

#[test]
fn technical_exclusion_does_not_hide_a_named_personal_series() {
    assert!(exact(
        "Предъявить такой документ, как паспорт, серия ",
        "4510",
        PassportRf
    ));
    assert!(exact("Клиент.Паспорт: номер ", "123456", PassportRf));
    assert!(scan_ru_pii("Паспорт изделия, номер 123456").is_empty());
}

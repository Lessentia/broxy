//! Compare dictionary matches, decoding and 1C date mappings with the earlier implementation.

#[path = "dict_and_encoding_parity/oracle.rs"]
mod oracle;

use broxy_ru_pii::{
    DecodedInput, SessionDictionary, SourceEncoding, decode_bytes, normalize_1c_dates,
};
use oracle::{oracle_decode_bytes, oracle_normalize_1c_dates, shared_fixture};
use proptest::prelude::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn date_search_keeps_the_first_possible_year_after_a_separator() {
    for prefix in [
        "", "a", "bЯ", "a🙂", "xyzё", "——", "界界", "01-", "4026-00-",
    ] {
        for count in 1..=32 {
            let lead = format!("{prefix}{}", "-".repeat(count));
            let input = format!("{lead}3900-01-01-4100-12-31");
            let (text, maps) = normalize_1c_dates(&input);
            assert_eq!(text, format!("{lead}1900-01-01-2100-12-31"));
            assert_eq!(maps.len(), 2);
            assert_eq!(maps.first().map(|m| m.byte_start), Some(lead.len()));
            assert_eq!(maps.last().map(|m| m.byte_end), Some(input.len()));
            assert_eq!((text, maps), oracle_normalize_1c_dates(&input));
        }
    }
}

#[test]
fn dictionary_matches_baseline_across_clean_inflected_unicode_and_boundaries() -> TestResult {
    let (dict, oracle) = shared_fixture()?;
    assert!(
        SessionDictionary::empty()
            .find_matches("Фёдоров Пётр")
            .is_empty()
    );

    let large_clean =
        "ВидДокумента: ПоступлениеТоваровУслуг, СчетДт: 60.01, НДС: 20%, Дата: 2026-01-15.\n"
            .repeat(512);
    let cases = [
        "",
        "чистый текст без совпадений и заглавных букв 1234567890",
        large_clean.as_str(),
        "Начислить премию ФЁДОРОВУ ПЕТРУ СЕМЁНОВИЧУ и фёдоровым п.с. по ООО \"Северный Вектор\".",
        "передано федорову п.с. и ивановой анне сергеевне от ооо северный вектор",
        "İstanbul Kilo ſample STRAẞ Ⱥ — без совпадений",
        "İstanbul Kelvin ſmith STRAẞE Ⱥ — без русских совпадений",
        "İstanbul: Фёдорову П.С. и İİ ООО «Северный Вектор» после İ",
        "Температура Kelvin и договор с ИП Смирновым Дмитрием (KKK)!",
        "Адрес STRAẞE и подпись ſmith рядом с Ковалёвым Артёмом и Ⱥ Фёдоров",
        "Граничный случай İ и буква i отдельно, плюс İi рядом",
        "🔥Фёдорову П.С.🏢 и 👨‍👩‍👧‍👦ООО «Северный Вектор»🔥",
        "Уда\u{0301}рение перед Фёдоровым П.С. и Фё\u{0301}доров внутри слова",
        "Фёдоровский, Иванов_1, 1Фёдоров, преФёдоров, (Фёдорову), «Северный Вектор».",
    ];

    for text in cases {
        let actual = dict.find_matches(text);
        let expected = oracle.find_matches(text);
        assert_eq!(actual, expected, "dictionary parity mismatch on: {text:?}");
        for span in &actual {
            assert!(text.is_char_boundary(span.start));
            assert!(text.is_char_boundary(span.end));
        }
    }

    // Explicit sanity check: mapped-Unicode text with zero matches yields empty Vec,
    // and length-changing Unicode shifts with matches map back to exact original slices.
    assert!(
        dict.find_matches("İstanbul Kilo ſample STRAẞ Ⱥ — без совпадений")
            .is_empty()
    );
    let shifted = "İKẞ Фёдорову П.С. и Kelvin";
    let spans = dict.find_matches(shifted);
    let slices: Vec<&str> = spans
        .iter()
        .filter_map(|s| shifted.get(s.start..s.end))
        .collect();
    assert_eq!(slices, vec!["Фёдорову П.С.", "Kelvin"]);
    Ok(())
}

#[test]
fn normalize_1c_dates_and_decode_bytes_match_baseline_on_all_edge_cases() -> TestResult {
    let text_cases = [
        "",
        "4026-01-1",
        "Чистый документ без дат и дефисов",
        "Ложные дефисы: foo-bar, 123-45, ---, 001-001-999, 550e8400-e29b-41d4-a716-446655440000",
        "Обычные даты: 2026-01-15, 1999-12-31, 2099-05-05",
        "4026-01-15",
        "3999-12-31",
        "4026-01-15 в начале и в конце 3900-01-01",
        "Границы годов: 3899-12-31 3900-01-01 4000-06-15 4100-12-31 4101-01-01",
        "Границы месяца/дня: 4026-00-15 4026-13-15 4026-01-00 4026-01-32 4026-12-31",
        "-4026-01-15- и 4026-01-15-4027-02-20 и 4026-01-15,4027-02-20",
        "4026-01-15Привет4027-02-20 и 123🔥4026-01-15🔥4027-02-20 и 🔥-1234567890 4026-01-15",
        "Смежные цифры не даты: 14026-01-15 4026-01-150 4026-01-154027-02-20",
        "Вложенные префиксы: 2026-4026-01-15 и 4026-01-4027-02-15",
        "\u{FEFF}4026-01-15 BOM + дата",
        "\u{FEFF}BOM без дат вообще",
    ];

    for text in text_cases {
        assert_eq!(
            normalize_1c_dates(text),
            oracle_normalize_1c_dates(text),
            "normalize_1c_dates mismatch on: {text:?}"
        );
        assert_eq!(
            decode_bytes(text.as_bytes()),
            oracle_decode_bytes(text.as_bytes()),
            "decode_bytes UTF-8 mismatch on: {text:?}"
        );
    }

    // Windows-1251 clean (no +2000 dates) and dirty (with +2000 dates + 1CClientBankExchange).
    let cp1251_clean: &[u8] = &[
        0xCF, 0xEB, 0xE0, 0xF2, 0xE5, 0xEB, 0xFC, 0xF9, 0xE8, 0xEA, b' ', b'2', b'0', b'2', b'6',
        b'-', b'0', b'1', b'-', b'1', b'5',
    ];
    let mut cp1251_dirty = b"1CClientBankExchange\n".to_vec();
    cp1251_dirty.extend_from_slice(&[0xC4, 0xE0, 0xF2, 0xE0, b'=']);
    cp1251_dirty.extend_from_slice(b"4026-01-15\n");
    cp1251_dirty.extend_from_slice(&[0xCA, 0xEE, 0xED, 0xE5, 0xF6, b'=']);
    cp1251_dirty.extend_from_slice(b"3999-12-31");

    let utf8_bom_clean = b"\xEF\xBB\xBF1CClientBankExchange\nfoo-bar 2026-01-15";
    let utf8_bom_dirty = b"\xEF\xBB\xBF4026-01-15-4100-12-31";
    let pdf_magic = b"%PDF-1.7\n4026-01-15";

    for raw in [
        cp1251_clean,
        cp1251_dirty.as_slice(),
        utf8_bom_clean.as_slice(),
        utf8_bom_dirty.as_slice(),
        pdf_magic.as_slice(),
    ] {
        assert_eq!(decode_bytes(raw), oracle_decode_bytes(raw));
    }

    let DecodedInput::Text(decoded_cp) = decode_bytes(&cp1251_dirty) else {
        return Err("expected cp1251 text".into());
    };
    assert_eq!(decoded_cp.source_encoding, SourceEncoding::Windows1251);
    assert!(decoded_cp.is_client_bank);
    assert_eq!(decoded_cp.dates_1c.len(), 2);
    Ok(())
}

proptest! {
    #[test]
    fn prop_dictionary_find_matches_parity_with_baseline(
        chunks in prop::collection::vec(
            prop::sample::select(vec![
                "Фёдоров Пётр Семёнович",
                "ФЁДОРОВУ П.С.",
                "федоровым",
                "Ивановой А.С.",
                "ООО «Северный Вектор»",
                "ИП Смирнову",
                "İ",
                "Kelvin",
                "STRAẞE",
                "ſmith",
                "Ⱥ",
                "🔥",
                "\u{0301}",
                "i",
                " ",
                "-",
                "_",
                "слово",
                "СЛОВО",
                "ёлка",
                "ЁЛКА",
            ]),
            0..16,
        )
    ) {
        let (dict, oracle) = shared_fixture().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let text = chunks.concat();
        prop_assert_eq!(dict.find_matches(&text), oracle.find_matches(&text));
    }

    #[test]
    fn prop_arbitrary_unicode_and_raw_bytes_match_baseline(
        text in ".*",
        raw in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        let (dict, oracle) = shared_fixture().map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(dict.find_matches(&text), oracle.find_matches(&text));
        prop_assert_eq!(normalize_1c_dates(&text), oracle_normalize_1c_dates(&text));
        prop_assert_eq!(decode_bytes(&raw), oracle_decode_bytes(&raw));
    }

    #[test]
    fn prop_normalize_1c_dates_and_decode_bytes_parity_with_baseline(
        chunks in prop::collection::vec(
            prop::sample::select(vec![
                "3899-12-31",
                "3900-01-01",
                "3999-12-31",
                "4000-01-01",
                "4026-01-15",
                "4100-12-31",
                "4101-01-01",
                "2026-01-15",
                "4026-00-15",
                "4026-13-15",
                "4026-01-00",
                "4026-01-32",
                "-",
                "0",
                "4",
                " ",
                "foo-bar",
                "123-45",
                "Привет",
                "🔥",
                "\u{FEFF}",
            ]),
            0..16,
        )
    ) {
        let text = chunks.concat();
        prop_assert_eq!(normalize_1c_dates(&text), oracle_normalize_1c_dates(&text));
        prop_assert_eq!(decode_bytes(text.as_bytes()), oracle_decode_bytes(text.as_bytes()));
    }
}

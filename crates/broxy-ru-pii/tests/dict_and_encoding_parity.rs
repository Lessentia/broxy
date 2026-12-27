//! Oracle parity tests verifying 100% byte-for-byte equivalence against the `40d33fc` baseline
//! for `SessionDictionary::find_matches`, `normalize_1c_dates`, and `decode_bytes`.

use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use broxy_ru_pii::domain::detectors::context::{
    fold_lower_ru, is_left_boundary, is_right_boundary,
};
use broxy_ru_pii::domain::dictionary::morphology::{expand_org_variants, expand_person_variants};
use broxy_ru_pii::{
    Date1cMapping, DecodedInput, DecodedText, DetectedRuSpan, DetectionBasis, DictionaryEntity,
    RuEntityKind, SessionDictionary, SessionDictionaryBuilder, SourceEncoding, decode_bytes,
    decode_cp1251, detect_binary, normalize_1c_dates,
};
use proptest::prelude::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct OraclePatternMeta {
    kind: RuEntityKind,
    canonical_key: String,
}

/// Exact `40d33fc` baseline dictionary matcher using unconditional `fold_with_byte_map`.
struct OracleDictionary {
    automaton: Option<AhoCorasick>,
    metas: Vec<OraclePatternMeta>,
}

impl OracleDictionary {
    fn build(
        persons: &[(RuEntityKind, &str)],
        orgs: &[&str],
        entities: &[DictionaryEntity],
    ) -> Result<(SessionDictionary, Self), Box<dyn std::error::Error>> {
        let mut builder = SessionDictionaryBuilder::new();
        let mut patterns = Vec::new();
        let mut metas = Vec::new();

        for &(kind, full_name) in persons {
            builder.add_person(kind, full_name)?;
            let key = format!("{}:{}", kind.semantic_tag(), full_name.trim());
            for variant in expand_person_variants(full_name) {
                patterns.push(variant);
                metas.push(OraclePatternMeta {
                    kind,
                    canonical_key: key.clone(),
                });
            }
        }
        for &org in orgs {
            builder.add_organization(org)?;
            let (kind, variants) = expand_org_variants(org);
            let key = format!("{}:{}", kind.semantic_tag(), org.trim());
            for variant in variants {
                patterns.push(variant);
                metas.push(OraclePatternMeta {
                    kind,
                    canonical_key: key.clone(),
                });
            }
        }
        for entity in entities {
            builder.add_entity(entity)?;
            let variants = if matches!(
                entity.kind,
                RuEntityKind::OrgOoo
                    | RuEntityKind::OrgAo
                    | RuEntityKind::OrgIp
                    | RuEntityKind::OrgOther
            ) {
                expand_org_variants(&entity.canonical).1
            } else {
                expand_person_variants(&entity.canonical)
            };
            let key = format!("{}:{}", entity.kind.semantic_tag(), entity.canonical.trim());
            for variant in variants {
                patterns.push(variant);
                metas.push(OraclePatternMeta {
                    kind: entity.kind,
                    canonical_key: key.clone(),
                });
            }
            for alias in &entity.extra_aliases {
                let folded = fold_lower_ru(alias.trim());
                if !folded.is_empty() {
                    patterns.push(folded);
                    metas.push(OraclePatternMeta {
                        kind: entity.kind,
                        canonical_key: key.clone(),
                    });
                }
            }
        }

        let automaton = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&patterns)?,
            )
        };
        Ok((builder.build()?, Self { automaton, metas }))
    }

    fn find_matches(&self, text: &str) -> Vec<DetectedRuSpan> {
        let Some(ac) = &self.automaton else {
            return Vec::new();
        };
        let (folded, byte_map) = oracle_fold_with_byte_map(text);
        let mut out = Vec::new();
        for mat in ac.find_iter(&folded) {
            let (Some(&orig_start), Some(&orig_end)) =
                (byte_map.get(mat.start()), byte_map.get(mat.end()))
            else {
                continue;
            };
            if !is_left_boundary(text, orig_start) || !is_right_boundary(text, orig_end) {
                continue;
            }
            if let Some(meta) = self.metas.get(mat.pattern().as_usize()) {
                out.push(DetectedRuSpan {
                    start: orig_start,
                    end: orig_end,
                    kind: meta.kind,
                    basis: DetectionBasis::SessionDictionary,
                    canonical_key: Some(meta.canonical_key.clone()),
                });
            }
        }
        out
    }
}

fn oracle_fold_with_byte_map(text: &str) -> (String, Vec<usize>) {
    let mut folded = String::with_capacity(text.len());
    let mut map = Vec::with_capacity(text.len() + 1);
    for (orig_idx, ch) in text.char_indices() {
        for lower in ch.to_lowercase() {
            let mapped_ch = if lower == 'ё' { 'е' } else { lower };
            let start_len = folded.len();
            folded.push(mapped_ch);
            for _ in start_len..folded.len() {
                map.push(orig_idx);
            }
        }
    }
    map.push(text.len());
    (folded, map)
}

/// Exact `40d33fc` baseline byte-by-byte 1C +2000-year date normalizer.
fn oracle_normalize_1c_dates(input: &str) -> (String, Vec<Date1cMapping>) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut mappings = Vec::new();
    let mut cursor = 0usize;
    let mut i = 0usize;

    while i + 10 <= bytes.len() {
        if let Some(rewritten) = oracle_parse_plus2000_date(bytes, i) {
            if let Some(prefix) = input.get(cursor..i) {
                out.push_str(prefix);
            }
            let original = input.get(i..i + 10).unwrap_or_default().to_owned();
            mappings.push(Date1cMapping {
                original,
                normalized: rewritten.clone(),
                byte_start: i,
                byte_end: i + 10,
            });
            out.push_str(&rewritten);
            cursor = i + 10;
            i += 10;
        } else {
            i += 1;
        }
    }
    if let Some(tail) = input.get(cursor..) {
        out.push_str(tail);
    }
    (out, mappings)
}

fn oracle_parse_plus2000_date(bytes: &[u8], start: usize) -> Option<String> {
    if start > 0 && bytes.get(start - 1).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    if bytes.get(start + 10).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let slice = bytes.get(start..start + 10)?;
    if slice.get(4) != Some(&b'-') || slice.get(7) != Some(&b'-') {
        return None;
    }
    let year = oracle_parse_digits(slice.get(0..4)?)?;
    let month = oracle_parse_digits(slice.get(5..7)?)?;
    let day = oracle_parse_digits(slice.get(8..10)?)?;
    if !(3900..=4100).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let fixed_year = year - 2000;
    Some(format!("{fixed_year:04}-{month:02}-{day:02}"))
}

fn oracle_parse_digits(slice: &[u8]) -> Option<u32> {
    let mut val = 0u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + u32::from(b - b'0');
    }
    Some(val)
}

fn oracle_decode_bytes(bytes: &[u8]) -> DecodedInput {
    if let Some(kind) = detect_binary(bytes) {
        return DecodedInput::BinaryBlocked(kind);
    }
    let (raw_text, source_encoding) = match std::str::from_utf8(bytes) {
        Ok(valid) => (valid.to_owned(), SourceEncoding::Utf8),
        Err(_) => (decode_cp1251(bytes), SourceEncoding::Windows1251),
    };
    let is_client_bank =
        raw_text.starts_with("1CClientBankExchange") || raw_text.contains("\n1CClientBankExchange");
    let (text, dates_1c) = oracle_normalize_1c_dates(&raw_text);
    DecodedInput::Text(DecodedText {
        text,
        source_encoding,
        is_client_bank,
        dates_1c,
    })
}

fn build_fixture() -> Result<(SessionDictionary, OracleDictionary), Box<dyn std::error::Error>> {
    let entities = [DictionaryEntity {
        kind: RuEntityKind::PersonName,
        canonical: "Ковалёв Артём".to_owned(),
        extra_aliases: vec![
            "kelvin".to_owned(),
            "straße".to_owned(),
            "ſmith".to_owned(),
            "i".to_owned(),
        ],
    }];
    OracleDictionary::build(
        &[
            (RuEntityKind::EmployeeName, "Фёдоров Пётр Семёнович"),
            (RuEntityKind::PatientName, "Иванова Анна Сергеевна"),
        ],
        &["ООО «Северный Вектор»", "ИП Смирнов Дмитрий"],
        &entities,
    )
}

fn shared_fixture()
-> Result<&'static (SessionDictionary, OracleDictionary), Box<dyn std::error::Error>> {
    static FIXTURE: OnceLock<Result<(SessionDictionary, OracleDictionary), String>> =
        OnceLock::new();
    match FIXTURE.get_or_init(|| build_fixture().map_err(|e| e.to_string())) {
        Ok(pair) => Ok(pair),
        Err(msg) => Err(msg.clone().into()),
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

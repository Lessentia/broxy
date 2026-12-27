//! Exhaustive parity & zero-alloc identity-view tests for `broxy_ru_pii::domain::homoglyph`.
//!
//! Verifies 100% behavioral equivalence of `strip_invisibles`, `normalize_for_match`, and
//! `NormalizedText::map_span` against the baseline `40d33fc` reference implementation across
//! all UTF-8 byte boundary pairs, Unicode edge cases, and randomized property inputs.

use broxy_ru_pii::{
    CharSpan, NormalizedText, fold_confusable_to_cyrillic, is_invisible, normalize_for_match,
    normalize_space, strip_invisibles,
};
use proptest::prelude::*;
use proptest::test_runner::TestCaseResult;

/// Baseline `40d33fc` `map_span` oracle operating solely on materialized `CharSpan`s.
fn ref_map_span(spans: &[CharSpan], norm_start: usize, norm_end: usize) -> Option<(usize, usize)> {
    if norm_start >= norm_end || spans.is_empty() {
        return None;
    }
    let first_idx = spans.partition_point(|s| s.norm_end <= norm_start);
    let last_idx = spans.partition_point(|s| s.norm_start < norm_end);
    if first_idx >= spans.len() || last_idx == 0 || last_idx <= first_idx {
        return None;
    }
    let first = spans.get(first_idx)?;
    let last = spans.get(last_idx - 1)?;
    Some((first.orig_start, last.orig_end))
}

/// Baseline `40d33fc` `strip_invisibles` oracle with full per-character `CharSpan` vector.
fn ref_strip_invisibles(orig: &str) -> NormalizedText {
    let mut text = String::with_capacity(orig.len());
    let mut spans = Vec::with_capacity(orig.chars().count());
    let mut stripped_invisibles = 0usize;

    for (orig_start, ch) in orig.char_indices() {
        let orig_end = orig_start + ch.len_utf8();
        if is_invisible(ch) {
            stripped_invisibles += 1;
            continue;
        }
        let mapped = normalize_space(ch);
        let norm_start = text.len();
        text.push(mapped);
        let norm_end = text.len();
        spans.push(CharSpan {
            norm_start,
            norm_end,
            orig_start,
            orig_end,
        });
    }

    NormalizedText {
        text,
        spans,
        obfuscated_chars: 0,
        stripped_invisibles,
    }
}

/// Baseline `40d33fc` `normalize_for_match` oracle with full per-character `CharSpan` vector.
fn ref_normalize_for_match(orig: &str) -> NormalizedText {
    let mut text = String::with_capacity(orig.len());
    let mut spans = Vec::with_capacity(orig.chars().count());
    let mut obfuscated_chars = 0usize;
    let mut stripped_invisibles = 0usize;

    for (orig_start, ch) in orig.char_indices() {
        let orig_end = orig_start + ch.len_utf8();
        if is_invisible(ch) {
            stripped_invisibles += 1;
            continue;
        }
        let space_norm = normalize_space(ch);
        let (folded, was_confusable) = fold_confusable_to_cyrillic(space_norm);
        if was_confusable {
            obfuscated_chars += 1;
        }
        let norm_start = text.len();
        for lower in folded.to_lowercase() {
            let final_ch = if lower == 'ё' { 'е' } else { lower };
            text.push(final_ch);
        }
        let norm_end = text.len();
        spans.push(CharSpan {
            norm_start,
            norm_end,
            orig_start,
            orig_end,
        });
    }

    NormalizedText {
        text,
        spans,
        obfuscated_chars,
        stripped_invisibles,
    }
}

fn check_view_parity(
    orig: &str,
    actual: &NormalizedText,
    expected: &NormalizedText,
) -> TestCaseResult {
    prop_assert_eq!(&actual.text, &expected.text);
    prop_assert_eq!(actual.obfuscated_chars, expected.obfuscated_chars);
    prop_assert_eq!(actual.stripped_invisibles, expected.stripped_invisibles);

    let norm = &actual.text;
    let upper = norm.len() + 2;
    for s in 0..=upper {
        for e in 0..=upper {
            let got = actual.map_span(s, e);
            let want = ref_map_span(&expected.spans, s, e);
            prop_assert_eq!(
                got,
                want,
                "orig={:?} norm={:?} range={}..{}",
                orig,
                norm,
                s,
                e
            );
            if let Some((os, oe)) = got {
                prop_assert!(os < oe);
                prop_assert!(oe <= orig.len());
                prop_assert!(orig.is_char_boundary(os));
                prop_assert!(orig.is_char_boundary(oe));
            }
        }
    }

    let extreme_pairs = [
        (0, usize::MAX),
        (norm.len().saturating_sub(1), usize::MAX),
        (norm.len(), usize::MAX),
        (usize::MAX, usize::MAX),
        (usize::MAX, 0),
    ];
    for (s, e) in extreme_pairs {
        let got = actual.map_span(s, e);
        let want = ref_map_span(&expected.spans, s, e);
        prop_assert_eq!(got, want, "orig={:?} extreme={}..{}", orig, s, e);
    }
    Ok(())
}

fn check_both_views(orig: &str) -> TestCaseResult {
    check_view_parity(orig, &strip_invisibles(orig), &ref_strip_invisibles(orig))?;
    check_view_parity(
        orig,
        &normalize_for_match(orig),
        &ref_normalize_for_match(orig),
    )?;
    Ok(())
}

const MIXED_ALPHABET: &[char] = &[
    'А', 'Б', 'В', 'Е', 'Ё', 'Ж', 'И', 'Й', 'О', 'П', 'Р', 'С', 'Т', 'Х', 'Я', 'а', 'б', 'в',
    'е', 'ё', 'ж', 'и', 'й', 'о', 'п', 'р', 'с', 'т', 'х', 'я', 'A', 'B', 'C', 'E', 'H', 'K',
    'M', 'O', 'P', 'T', 'X', 'a', 'c', 'e', 'o', 'p', 'x', 'y', 'D', 'd', 'Z', 'z', '0', '7',
    '9', ' ', '-', '.', '«', '»', '—', '–', '№', '\u{00AD}', '\u{200B}', '\u{200C}', '\u{200D}',
    '\u{2060}', '\u{FEFF}', '\u{00A0}', '\u{2002}', '\u{2003}', '\u{2007}', '\u{2009}', '\u{202F}',
    'İ', 'ß', 'ẞ', 'K', 'Ⱥ', '😀', '🧪',
];

const CLEAN_IDENTITY_ALPHABET: &[char] = &[
    'А', 'Б', 'В', 'Г', 'Д', 'Е', 'Ё', 'Ж', 'З', 'И', 'Й', 'К', 'Л', 'М', 'Н', 'О', 'П', 'Р',
    'С', 'Т', 'У', 'Ф', 'Х', 'Ц', 'Ч', 'Ш', 'Щ', 'Ъ', 'Ы', 'Ь', 'Э', 'Ю', 'Я', 'а', 'б', 'в',
    'г', 'д', 'е', 'ё', 'ж', 'з', 'и', 'й', 'к', 'л', 'м', 'н', 'о', 'п', 'р', 'с', 'т', 'у',
    'ф', 'х', 'ц', 'ч', 'ш', 'щ', 'ъ', 'ы', 'ь', 'э', 'ю', 'я', '0', '1', '2', '3', '4', '5',
    '6', '7', '8', '9', ' ', '-', '_', '.', ',', ':', ';', '!', '?', '(', ')', '«', '»', '—',
    '–', '№', 'D', 'd', 'F', 'f', 'G', 'g', 'I', 'i', 'J', 'j', 'L', 'l', 'N', 'n', 'Q', 'q',
    'R', 'r', 'S', 's', 'U', 'u', 'V', 'v', 'W', 'w', 'Z', 'z', 'ß', '😀',
];

#[test]
fn tabular_edge_cases_match_reference_on_every_byte_pair() -> TestCaseResult {
    let cases = [
        "",
        "\u{200B}",
        "\u{200B}\u{200C}\u{200D}\u{2060}\u{FEFF}\u{00AD}",
        "\u{00A0}",
        "\u{2002}\u{2003}\u{2007}\u{2009}\u{202F}",
        "Ё",
        "ё",
        "ЁёЁёЕе",
        "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдеёжзийклмнопрстуфхцчшщъыьэюя",
        "7707083893 001-001-999 65 DZ-99",
        "Иванов Пётр Ёжикович, ООО «Вектор-Сервис» № 123 — 456!",
        "ООО «Вектор» — счёт № 12\u{200B}",
        "ООО «Вектор» — счёт № 12\u{00A0}руб",
        "AИванов",
        "Ивaнoв",
        "ИваноB",
        "ABCEHKMOPTXaceopxy",
        "\u{FEFF}Иванов",
        "7707\u{200B}083893",
        "ИНН\u{00A0}7707083893",
        "доку\u{00AD}мент\u{2060}",
        "А\u{2009}Б\u{202F}В\u{2002}Г\u{2003}Д\u{2007}Е",
        "İ",
        "АİБ",
        "Иван İвaн",
        "İ\u{200B}İ",
        "Straße",
        "STRAẞE",
        "АẞБ",
        "АKБ",
        "АȺБ",
        "😀",
        "Иван 😀 Петров",
        "😀\u{200B}😎a",
        "🔥🚀💯",
    ];
    for case in cases {
        check_both_views(case)?;
    }
    Ok(())
}

#[test]
fn clean_russian_and_ascii_digit_inputs_allocate_zero_spans() -> TestCaseResult {
    let clean_cases = [
        "",
        "7707083893",
        "001-001-999 65; 40702810000001234567",
        "DZ_99-01/2026!",
        "Иванов Иван Иванович",
        "Пётр Ёжиков, ООО «Вектор-Сервис» № 42 — без НДС",
        "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдеёжзийклмнопрстуфхцчшщъыьэюя",
        "😀 Тест 123",
    ];
    for input in clean_cases {
        let stripped = strip_invisibles(input);
        assert!(stripped.spans.is_empty(), "strip_invisibles allocated spans for {input:?}");
        assert_eq!(stripped.spans.capacity(), 0);
        assert_eq!(stripped.stripped_invisibles, 0);
        assert_eq!(stripped.obfuscated_chars, 0);

        let folded = normalize_for_match(input);
        assert!(folded.spans.is_empty(), "normalize_for_match allocated spans for {input:?}");
        assert_eq!(folded.spans.capacity(), 0);
        assert_eq!(folded.stripped_invisibles, 0);
        assert_eq!(folded.obfuscated_chars, 0);

        check_both_views(input)?;
    }
    Ok(())
}

#[test]
fn non_identity_inputs_materialize_spans_and_preserve_exact_mapping() {
    let with_zwsp = strip_invisibles("7707\u{200B}083893");
    assert_eq!(with_zwsp.stripped_invisibles, 1);
    assert!(!with_zwsp.spans.is_empty());
    assert_eq!(with_zwsp.map_span(0, 10), Some((0, 13)));

    let with_nbsp = strip_invisibles("А\u{00A0}Б");
    assert_eq!(with_nbsp.stripped_invisibles, 0);
    assert!(!with_nbsp.spans.is_empty());
    assert_eq!(with_nbsp.map_span(3, 5), Some((4, 6)));

    let with_confusable = normalize_for_match("Ивaн");
    assert_eq!(with_confusable.obfuscated_chars, 1);
    assert!(!with_confusable.spans.is_empty());
    assert_eq!(with_confusable.map_span(0, 8), Some((0, 7)));

    let with_dotted_i = normalize_for_match("АİБ");
    assert_eq!(with_dotted_i.obfuscated_chars, 0);
    assert_eq!(with_dotted_i.stripped_invisibles, 0);
    assert!(!with_dotted_i.spans.is_empty());
    assert_eq!(with_dotted_i.map_span(2, 3), Some((2, 4)));
    assert_eq!(with_dotted_i.map_span(5, 7), Some((4, 6)));

    let all_invisibles = strip_invisibles("\u{200B}\u{FEFF}");
    assert!(all_invisibles.text.is_empty());
    assert!(all_invisibles.spans.is_empty());
    assert_eq!(all_invisibles.stripped_invisibles, 2);
    assert_eq!(all_invisibles.map_span(0, 1), None);
}

#[test]
fn manual_normalized_text_edge_cases_respect_invariants() {
    let empty_with_obfuscation = NormalizedText {
        text: "abc".to_owned(),
        spans: Vec::new(),
        obfuscated_chars: 1,
        stripped_invisibles: 0,
    };
    assert_eq!(empty_with_obfuscation.map_span(0, 3), None);

    let empty_with_invisibles = NormalizedText {
        text: "abc".to_owned(),
        spans: Vec::new(),
        obfuscated_chars: 0,
        stripped_invisibles: 1,
    };
    assert_eq!(empty_with_invisibles.map_span(0, 3), None);

    let empty_text = NormalizedText {
        text: String::new(),
        spans: Vec::new(),
        obfuscated_chars: 0,
        stripped_invisibles: 0,
    };
    assert_eq!(empty_text.map_span(0, 1), None);

    // Compatibility with external constructors such as `broxy-gate2d/docs.rs` that populate `spans`.
    let shifted_external = NormalizedText {
        text: "12".to_owned(),
        spans: vec![
            CharSpan {
                norm_start: 0,
                norm_end: 1,
                orig_start: 0,
                orig_end: 3,
            },
            CharSpan {
                norm_start: 1,
                norm_end: 2,
                orig_start: 3,
                orig_end: 6,
            },
        ],
        obfuscated_chars: 0,
        stripped_invisibles: 0,
    };
    assert_eq!(shifted_external.map_span(0, 1), Some((0, 3)));
    assert_eq!(shifted_external.map_span(1, 2), Some((3, 6)));
    assert_eq!(shifted_external.map_span(0, 2), Some((0, 6)));
    assert_eq!(shifted_external.map_span(2, 3), None);
}

proptest! {
    #[test]
    fn prop_homoglyph_parity_mixed_alphabet(
        chars in proptest::collection::vec(proptest::sample::select(MIXED_ALPHABET), 0..=20)
    ) {
        let orig: String = chars.into_iter().collect();
        check_both_views(&orig)?;
    }

    #[test]
    fn prop_homoglyph_parity_arbitrary_unicode(
        chars in proptest::collection::vec(any::<char>(), 0..=16)
    ) {
        let orig: String = chars.into_iter().collect();
        check_both_views(&orig)?;
    }

    #[test]
    fn prop_clean_russian_and_digits_stay_zero_alloc_identity(
        chars in proptest::collection::vec(
            proptest::sample::select(CLEAN_IDENTITY_ALPHABET),
            0..=24
        )
    ) {
        let orig: String = chars.into_iter().collect();
        let stripped = strip_invisibles(&orig);
        prop_assert!(stripped.spans.is_empty());
        prop_assert_eq!(stripped.spans.capacity(), 0);
        check_view_parity(&orig, &stripped, &ref_strip_invisibles(&orig))?;

        let folded = normalize_for_match(&orig);
        prop_assert!(folded.spans.is_empty());
        prop_assert_eq!(folded.spans.capacity(), 0);
        check_view_parity(&orig, &folded, &ref_normalize_for_match(&orig))?;
    }
}

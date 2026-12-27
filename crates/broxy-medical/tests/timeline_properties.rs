//! Property-based tests for reversible clinical timeline math, age bucketing,
//! and redaction of anchor metadata in Debug output.

use broxy_medical::{
    AgeBucket, ClinicalDate, MedicalError, RelativeDay, TimelineAnchor, relink_markers,
    shift_text_dates,
};
use proptest::prelude::*;

fn valid_date_strategy() -> impl Strategy<Value = ClinicalDate> {
    (1900i32..=2199, 1u8..=12, 1u8..=28)
        .prop_filter_map("valid calendar date", |(y, m, d)| ClinicalDate::new(y, m, d).ok())
}

proptest! {
    #[test]
    fn shift_unshift_is_exact_involution(anchor_date in valid_date_strategy(), target in valid_date_strategy()) {
        let anchor = TimelineAnchor::new(anchor_date);
        let rel = anchor.shift(target).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let restored = anchor.unshift(rel).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(restored, target);
    }

    #[test]
    fn relative_day_marker_roundtrips(days in -20_000i32..=20_000) {
        let rel = RelativeDay::new(days);
        let marker = rel.format_marker();
        let parsed = RelativeDay::parse_marker(&marker)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(parsed, rel);
    }

    #[test]
    fn age_bucket_coarsens_ninety_plus_and_bounds_younger(
        birth_year in 1905i32..=2020,
        ref_year in 2000i32..=2095,
        month in 1u8..=12,
        day in 1u8..=28,
    ) {
        let Ok(dob) = ClinicalDate::new(birth_year, month, day) else {
            return Ok(());
        };
        let Ok(reference) = ClinicalDate::new(ref_year, month, day) else {
            return Ok(());
        };
        let bucket = AgeBucket::from_birth_date(dob, reference);
        let expected_years = ref_year.saturating_sub(birth_year);
        if expected_years >= 90 {
            prop_assert_eq!(bucket, AgeBucket::NinetyPlus);
        } else if expected_years >= 0 {
            prop_assert_eq!(bucket.is_elderly_coarsened(), false);
            prop_assert_eq!(bucket, AgeBucket::Years(u8::try_from(expected_years).unwrap_or(0)));
        } else {
            prop_assert_eq!(bucket, AgeBucket::Years(0));
        }
    }

    #[test]
    fn russian_text_date_shift_and_relink_roundtrip(
        anchor_date in valid_date_strategy(),
        d1 in valid_date_strategy(),
        d2 in valid_date_strategy(),
    ) {
        let anchor = TimelineAnchor::new(anchor_date);
        let raw = format!("Старт {} контроль {} финал.", d1.to_ru(), d2.to_ru());
        let (shifted, count) = shift_text_dates(&raw, anchor);
        prop_assert_eq!(count, 2);
        prop_assert!(!shifted.contains(&d1.to_ru()));
        prop_assert!(!shifted.contains(&d2.to_ru()));
        let restored = relink_markers(&shifted, anchor, true);
        prop_assert_eq!(restored, raw);
    }
}

#[test]
fn timeline_anchor_debug_is_redacted() -> Result<(), MedicalError> {
    let secret_anchor = ClinicalDate::new(2026, 2, 3)?;
    let anchor = TimelineAnchor::new(secret_anchor);
    let debug = format!("{anchor:?}");
    assert_eq!(debug, "TimelineAnchor([REDACTED])");
    assert!(!debug.contains("2026"));
    Ok(())
}

#[test]
fn leap_year_validation_enforced() {
    assert!(ClinicalDate::new(2024, 2, 29).is_ok());
    assert!(ClinicalDate::new(2026, 2, 29).is_err());
    assert!(ClinicalDate::new(1900, 2, 29).is_err());
    assert!(ClinicalDate::new(2000, 2, 29).is_ok());
}

#[test]
fn date_and_marker_boundary_matrix() -> Result<(), MedicalError> {
    use broxy_medical::domain::timeline_text::count_text_dates;

    let anchor = TimelineAnchor::new(ClinicalDate::new(2026, 2, 3)?);

    // Non-shiftable boundary dates: out of 1900..=2200, non-leap Feb 29, invalid months/days,
    // adjacent ASCII digits, and short inputs.
    let untouched_date_cases = [
        "",
        "2026-02-",
        "коротко",
        "1899-12-31",
        "31.12.1899",
        "2201-01-01",
        "01.01.2201",
        "29.02.2023",
        "2023-02-29",
        "1900-02-29",
        "29.02.1900",
        "2026-00-10",
        "2026-13-10",
        "32.01.2026",
        "31.04.2026",
        "12026-01-01",
        "2026-01-015",
        "103.02.2026",
        "03.02.20261",
        "2026-01-012026-01-02",
    ];
    for input in untouched_date_cases {
        let (shifted, count) = shift_text_dates(input, anchor);
        assert_eq!(count, 0, "expected 0 dates for `{input}`, got `{shifted}`");
        assert_eq!(shifted, input, "expected unchanged output for `{input}`");
        assert_eq!(count_text_dates(input, anchor), 0, "count mismatch for `{input}`");
    }

    // Valid calendar boundaries and leap years (ISO + RU) with round-trip verification.
    let valid_cases = [
        ("2024-02-29", false, "2024-02-29"),
        ("29.02.2024", true, "29.02.2024"),
        ("2000-02-29", false, "2000-02-29"),
        ("1900-01-01", false, "1900-01-01"),
        ("31.12.2200", true, "31.12.2200"),
        ("03.02.2026", true, "03.02.2026"),
    ];
    for (input, use_ru, expected_relinked) in valid_cases {
        let (shifted, count) = shift_text_dates(input, anchor);
        assert_eq!(count, 1, "expected 1 date for `{input}`");
        assert_eq!(count_text_dates(input, anchor), 1, "count mismatch for `{input}`");
        assert!(shifted.starts_with('T') && shifted.ends_with('d'), "unexpected marker `{shifted}`");
        assert_eq!(relink_markers(&shifted, anchor, use_ru), expected_relinked);
    }

    // Adjacent Cyrillic, emoji (4-byte UTF-8), ASCII non-digits, and consecutive hyphen-separated dates.
    let utf8_cases = [
        ("от2026-02-03г", "отT+0dг", "от03.02.2026г", "от2026-02-03г", 1),
        ("дата05.02.2026г", "датаT+2dг", "дата05.02.2026г", "дата2026-02-05г", 1),
        ("🩺2026-01-20💊", "🩺T-14d💊", "🩺20.01.2026💊", "🩺2026-01-20💊", 1),
        (
            "2026-02-03-2026-02-05",
            "T+0d-T+2d",
            "03.02.2026-05.02.2026",
            "2026-02-03-2026-02-05",
            2,
        ),
        (
            "x2026-02-03 и y05.02.2026z",
            "xT+0d и yT+2dz",
            "xT+0d и yT+2dz",
            "xT+0d и yT+2dz",
            2,
        ),
    ];
    for (raw, expected_shifted, expected_ru, expected_iso, expected_count) in utf8_cases {
        let (shifted, count) = shift_text_dates(raw, anchor);
        assert_eq!(count, expected_count, "shift count mismatch for `{raw}`");
        assert_eq!(count_text_dates(raw, anchor), expected_count, "count_text_dates mismatch for `{raw}`");
        assert_eq!(shifted, expected_shifted, "shifted text mismatch for `{raw}`");
        assert_eq!(relink_markers(&shifted, anchor, true), expected_ru);
        assert_eq!(relink_markers(&shifted, anchor, false), expected_iso);
    }

    // Marker boundary edge cases in relink_markers.
    let marker_cases = [
        ("T+0d", "03.02.2026", "2026-02-03"),
        ("T-0d", "03.02.2026", "2026-02-03"),
        ("T-14d", "20.01.2026", "2026-01-20"),
        ("T+14dx", "T+14dx", "T+14dx"),
        ("T+14d1", "T+14d1", "T+14d1"),
        ("xT+14d", "xT+14d", "xT+14d"),
        ("9T+14d", "9T+14d", "9T+14d"),
        ("TT+14d", "TT+14d", "TT+14d"),
        ("T+14dT+2d", "T+14dT+2d", "T+14dT+2d"),
        ("T+999999999999d", "T+999999999999d", "T+999999999999d"),
        ("T-999999999999d", "T-999999999999d", "T-999999999999d"),
        ("T+999999d", "T+999999d", "T+999999d"),
        ("T+d T-d T+14 T", "T+d T-d T+14 T", "T+d T-d T+14 T"),
        ("ДатаT+2dКонец", "Дата05.02.2026Конец", "Дата2026-02-05Конец"),
        ("Старт T+0d, финиш T+2d!", "Старт 03.02.2026, финиш 05.02.2026!", "Старт 2026-02-03, финиш 2026-02-05!"),
    ];
    for (input, expected_ru, expected_iso) in marker_cases {
        assert_eq!(relink_markers(input, anchor, true), expected_ru, "RU relink failed for `{input}`");
        assert_eq!(relink_markers(input, anchor, false), expected_iso, "ISO relink failed for `{input}`");
    }

    Ok(())
}

proptest! {
    #[test]
    fn count_text_dates_matches_shift_text_dates_count(
        anchor_date in valid_date_strategy(),
        d1 in valid_date_strategy(),
        d2 in valid_date_strategy(),
        noise in "[а-яА-Я0-9T+. -]{0,40}",
    ) {
        use broxy_medical::domain::timeline_text::count_text_dates;

        let anchor = TimelineAnchor::new(anchor_date);
        let text = format!("{noise} {} 1899-12-31 {} 29.02.2023 12026-01-01", d1.to_iso(), d2.to_ru());
        let (_, shifted_count) = shift_text_dates(&text, anchor);
        let zero_alloc_count = count_text_dates(&text, anchor);
        prop_assert_eq!(zero_alloc_count, shifted_count);
    }
}

/// Literal reference copy of the pre-optimization `main` (`40d33fcb1d21`) date shifter
/// used as an oracle to prove byte-for-byte behavioral equivalence.
fn reference_main_shift_text_dates(text: &str, anchor: TimelineAnchor) -> (String, usize) {
    use broxy_medical::{parse_iso_date, parse_ru_date};

    let mut out = String::with_capacity(text.len());
    let mut count = 0usize;
    let mut idx = 0usize;
    let bytes = text.as_bytes();

    while idx < text.len() {
        let left_ok = idx == 0 || bytes.get(idx - 1).is_none_or(|b| !b.is_ascii_digit());
        let matched = if left_ok
            && let Some(slice) = text.get(idx..)
            && slice.len() >= 10
            && !slice.as_bytes().get(10).is_some_and(u8::is_ascii_digit)
            && let Some(candidate) = slice.get(..10)
        {
            parse_iso_date(candidate).or_else(|_| parse_ru_date(candidate)).ok()
        } else {
            None
        };
        if let Some(date) = matched
            && let Ok(rel) = anchor.shift(date)
        {
            out.push_str(&rel.format_marker());
            count += 1;
            idx += 10;
            continue;
        }
        if let Some(ch) = text.get(idx..).and_then(|s| s.chars().next()) {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, count)
}

/// Literal reference copy of the pre-optimization `main` (`40d33fcb1d21`) marker relinker.
fn reference_main_relink_markers(
    text: &str,
    anchor: TimelineAnchor,
    use_russian_format: bool,
) -> String {
    let mut out = String::with_capacity(text.len());
    let mut idx = 0usize;
    let bytes = text.as_bytes();

    while idx < text.len() {
        let left_ok = idx == 0 || bytes.get(idx - 1).is_none_or(|b| !b.is_ascii_alphanumeric());
        let matched = if left_ok
            && let Some(slice) = text.get(idx..)
            && (slice.starts_with("T+") || slice.starts_with("T-"))
        {
            let sb = slice.as_bytes();
            let mut pos = 2usize;
            while sb.get(pos).is_some_and(u8::is_ascii_digit) {
                pos += 1;
            }
            let end = pos + 1;
            if pos > 2
                && sb.get(pos) == Some(&b'd')
                && !sb.get(end).is_some_and(u8::is_ascii_alphanumeric)
                && let Some(raw_marker) = slice.get(..end)
                && let Ok(rel) = RelativeDay::parse_marker(raw_marker)
            {
                Some((rel, end))
            } else {
                None
            }
        } else {
            None
        };
        if let Some((rel, consumed)) = matched
            && let Ok(date) = anchor.unshift(rel)
        {
            if use_russian_format {
                out.push_str(&date.to_ru());
            } else {
                out.push_str(&date.to_iso());
            }
            idx += consumed;
            continue;
        }
        if let Some(ch) = text.get(idx..).and_then(|s| s.chars().next()) {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

#[test]
fn dates_boundary_roundtrip_and_main_reference_oracle() -> Result<(), MedicalError> {
    use broxy_medical::domain::timeline_text::count_text_dates;

    let anchor_ny = TimelineAnchor::new(ClinicalDate::new(2026, 1, 1)?);
    let anchor_ye = TimelineAnchor::new(ClinicalDate::new(2025, 12, 31)?);
    let anchor_leap = TimelineAnchor::new(ClinicalDate::new(2024, 2, 29)?);
    let anchor_me = TimelineAnchor::new(ClinicalDate::new(2026, 1, 31)?);
    let anchor_y2k = TimelineAnchor::new(ClinicalDate::new(2000, 2, 29)?);
    let anchors = [anchor_ny, anchor_ye, anchor_leap, anchor_me, anchor_y2k];

    // Exact cross-year, cross-month, and leap-day delta checks.
    assert_eq!(
        shift_text_dates("31.12.2025 / 01.01.2026 / 01.02.2026 / 29.02.2024", anchor_ny),
        ("T-1d / T+0d / T+31d / T-672d".to_string(), 4)
    );
    assert_eq!(
        shift_text_dates("2024-02-28 2024-02-29 2024-03-01 2025-02-28", anchor_leap),
        ("T-1d T+0d T+1d T+365d".to_string(), 4)
    );

    // Byte-exact Russian-date roundtrip cases across punctuation, Cyrillic, start/end, and lookalikes.
    let ru_roundtrip_cases = [
        "01.01.2026",
        "29.02.2024",
        "31.12.2025 — 01.01.2026",
        "(01.01.2026)",
        "\"31.12.2025\"",
        "01.01.2026.",
        "дата:01.01.2026",
        "дата01.01.2026г",
        "Старт 28.02.2024, високосный 29.02.2024, переход 01.03.2024; год 31.12.2025/01.01.2026.",
        "Месяц: 31.01.2026->01.02.2026, век: 31.12.1999/01.01.2000, границы: 01.01.1900 и 31.12.2200",
        "Ложные 1.2.3.4, 99.99.9999, 12345-01-01, 29.02.2023, 192.168.0.1 и валидная (01.01.2026)!",
    ];

    // Byte-exact ISO-date roundtrip cases across punctuation, Cyrillic, start/end, and lookalikes.
    let iso_roundtrip_cases = [
        "2024-02-29",
        "2025-12-31",
        "\"2026-12-31\"",
        "(2025-12-31) -> (2026-01-01)",
        "дата:2026-01-01.",
        "от2024-02-29г до2026-01-01г",
        "1900-01-01 .. 2000-02-29 .. 2024-02-29 .. 2200-12-31",
        "Ложные 1.2.3.4 / 99.99.9999 / 12345-01-01 / 2023-02-29 и реальная \"2026-12-31\"",
    ];

    // False lookalikes that must never be shifted.
    let false_lookalikes = [
        "1.2.3.4",
        "10.20.30.40",
        "192.168.0.1",
        "99.99.9999",
        "12345-01-01",
        "0000-00-00",
        "00.00.0000",
        "29.02.2023",
        "29.02.1900",
        "29.02.2100",
        "30.02.2024",
        "31.04.2026",
        "2026-01-015",
        "01.01.20261",
        "101.01.2026",
    ];

    for anchor in anchors {
        for raw in ru_roundtrip_cases {
            let (shifted, count) = shift_text_dates(raw, anchor);
            let ref_shifted = reference_main_shift_text_dates(raw, anchor);
            assert_eq!((shifted.as_str(), count), (ref_shifted.0.as_str(), ref_shifted.1), "RU oracle mismatch on `{raw}`");
            assert_eq!(count_text_dates(raw, anchor), count);
            assert!(count >= 1, "expected at least one shifted date in `{raw}`");
            let relinked = relink_markers(&shifted, anchor, true);
            assert_eq!(relinked, raw, "RU roundtrip failed on `{raw}` -> `{shifted}`");
            assert_eq!(relinked, reference_main_relink_markers(&shifted, anchor, true));
        }

        for raw in iso_roundtrip_cases {
            let (shifted, count) = shift_text_dates(raw, anchor);
            let ref_shifted = reference_main_shift_text_dates(raw, anchor);
            assert_eq!((shifted.as_str(), count), (ref_shifted.0.as_str(), ref_shifted.1), "ISO oracle mismatch on `{raw}`");
            assert_eq!(count_text_dates(raw, anchor), count);
            assert!(count >= 1, "expected at least one shifted date in `{raw}`");
            let relinked = relink_markers(&shifted, anchor, false);
            assert_eq!(relinked, raw, "ISO roundtrip failed on `{raw}` -> `{shifted}`");
            assert_eq!(relinked, reference_main_relink_markers(&shifted, anchor, false));
        }

        for fake in false_lookalikes {
            let (shifted, count) = shift_text_dates(fake, anchor);
            let ref_shifted = reference_main_shift_text_dates(fake, anchor);
            assert_eq!(count, 0, "false positive on `{fake}` -> `{shifted}`");
            assert_eq!(shifted, fake);
            assert_eq!(count_text_dates(fake, anchor), 0);
            assert_eq!((shifted, count), ref_shifted);
        }
    }

    Ok(())
}

proptest! {
    #[test]
    fn prop_shift_and_relink_match_main_reference_oracle(
        anchor_date in valid_date_strategy(),
        d1 in valid_date_strategy(),
        d2 in valid_date_strategy(),
        prefix in "[а-яА-Я0-9()\":.,; -]{0,20}",
        mid in "[а-яА-Я0-9T+()\":.,; -]{0,20}",
        suffix in "[а-яА-Я0-9()\":.,; -]{0,20}",
    ) {
        use broxy_medical::domain::timeline_text::count_text_dates;

        let anchor = TimelineAnchor::new(anchor_date);
        let text = format!(
            "{prefix}{} {mid} {} 1.2.3.4 99.99.9999 12345-01-01 29.02.2024 31.12.2025{suffix}",
            d1.to_ru(),
            d2.to_iso(),
        );
        let got_shift = shift_text_dates(&text, anchor);
        let ref_shift = reference_main_shift_text_dates(&text, anchor);
        prop_assert_eq!(&got_shift, &ref_shift);
        prop_assert_eq!(count_text_dates(&text, anchor), got_shift.1);

        prop_assert_eq!(
            relink_markers(&got_shift.0, anchor, true),
            reference_main_relink_markers(&got_shift.0, anchor, true)
        );
        prop_assert_eq!(
            relink_markers(&got_shift.0, anchor, false),
            reference_main_relink_markers(&got_shift.0, anchor, false)
        );
    }
}

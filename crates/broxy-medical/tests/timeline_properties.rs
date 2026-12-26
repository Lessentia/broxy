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

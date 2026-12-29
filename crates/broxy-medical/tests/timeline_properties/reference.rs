use super::*;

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
            parse_iso_date(candidate)
                .or_else(|_| parse_ru_date(candidate))
                .ok()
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
        let left_ok = idx == 0
            || bytes
                .get(idx - 1)
                .is_none_or(|b| !b.is_ascii_alphanumeric());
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
        shift_text_dates(
            "31.12.2025 / 01.01.2026 / 01.02.2026 / 29.02.2024",
            anchor_ny
        ),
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
            assert_eq!(
                (shifted.as_str(), count),
                (ref_shifted.0.as_str(), ref_shifted.1),
                "RU oracle mismatch on `{raw}`"
            );
            assert_eq!(count_text_dates(raw, anchor), count);
            assert!(count >= 1, "expected at least one shifted date in `{raw}`");
            let relinked = relink_markers(&shifted, anchor, true);
            assert_eq!(
                relinked, raw,
                "RU roundtrip failed on `{raw}` -> `{shifted}`"
            );
            assert_eq!(
                relinked,
                reference_main_relink_markers(&shifted, anchor, true)
            );
        }

        for raw in iso_roundtrip_cases {
            let (shifted, count) = shift_text_dates(raw, anchor);
            let ref_shifted = reference_main_shift_text_dates(raw, anchor);
            assert_eq!(
                (shifted.as_str(), count),
                (ref_shifted.0.as_str(), ref_shifted.1),
                "ISO oracle mismatch on `{raw}`"
            );
            assert_eq!(count_text_dates(raw, anchor), count);
            assert!(count >= 1, "expected at least one shifted date in `{raw}`");
            let relinked = relink_markers(&shifted, anchor, false);
            assert_eq!(
                relinked, raw,
                "ISO roundtrip failed on `{raw}` -> `{shifted}`"
            );
            assert_eq!(
                relinked,
                reference_main_relink_markers(&shifted, anchor, false)
            );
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

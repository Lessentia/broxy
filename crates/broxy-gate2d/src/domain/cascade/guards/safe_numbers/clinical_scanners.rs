//! Typed safe public numeric scanners for calendar years, BSL epoch dates, and clinical units.

use super::{
    SafeNumericKind, SafeNumericSpan, is_word_left, is_word_right, legal_scanners::skip_inline_ws,
};

const YEAR_SUFFIXES: &[&str] = &["г.", "года", "году", "годом", "годов", "гг."];

const YEAR_LEFT_PREPOSITIONS: &[&str] = &[
    "в",
    "с",
    "до",
    "по",
    "на",
    "за",
    "от",
    "редакции",
    "образца",
    "версии",
    "года",
    "году",
];

const YEAR_PII_LEFT_CUES: &[&str] = &[
    "рожд",
    "г.р",
    "р.",
    "пасп",
    "снилс",
    "инн",
    "карт",
    "счет",
    "счёт",
    "код",
    "пин",
    "парол",
    "сери",
    "cvv",
    "cvc",
    "дом",
    "кв",
    "тел",
    "номер",
    "№",
];

const CLINICAL_UNITS: &[&str] = &[
    "МЕ",
    "мг/сут",
    "мг/кг",
    "мг/мл",
    "мг/л",
    "мг",
    "мкг",
    "мл",
    "ммоль/л",
    "г/л",
    "кг/м",
    "ЕД",
    "ед.",
];

/// Scans standalone public calendar years (`1900..=2035`), BSL epoch literals, and clinical units.
pub(super) fn scan_years_epochs_and_clinical(text: &str, out: &mut Vec<SafeNumericSpan>) {
    scan_bsl_epoch(text, out);
    scan_clinical_values(text, out);
    scan_calendar_years(text, out);
}

fn is_valid_bsl_date_args(inner: &str) -> bool {
    let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
    if !matches!(parts.len(), 3 | 6) {
        return false;
    }
    let Some(&year_s) = parts.first() else {
        return false;
    };
    if year_s.len() != 4 || !year_s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(year) = year_s.parse::<u16>() else {
        return false;
    };
    if !(1900..=2099).contains(&year) {
        return false;
    }
    let limits: &[std::ops::RangeInclusive<u16>] = if parts.len() == 3 {
        &[1..=12, 1..=31]
    } else {
        &[1..=12, 1..=31, 0..=23, 0..=59, 0..=59]
    };
    parts.get(1..).is_some_and(|rest| {
        rest.len() == limits.len()
            && rest.iter().zip(limits).all(|(&s, lim)| {
                (1..=2).contains(&s.len())
                    && s.bytes().all(|b| b.is_ascii_digit())
                    && s.parse::<u16>().is_ok_and(|v| lim.contains(&v))
            })
    })
}

fn scan_bsl_epoch(text: &str, out: &mut Vec<SafeNumericSpan>) {
    for prefix in ["Дата(", "ДатаВремя("] {
        let mut cur = 0usize;
        while let Some(rel) = text.get(cur..).and_then(|s| s.find(prefix)) {
            let pos = cur + rel;
            let body = text.get(pos + prefix.len()..).unwrap_or("");
            if let Some(close) = body.find(')')
                && let Some(inner) = body.get(..close)
                && is_valid_bsl_date_args(inner)
            {
                out.push(SafeNumericSpan {
                    kind: SafeNumericKind::BslEpochDate,
                    range: pos..pos + prefix.len() + close + 1,
                });
            }
            cur = pos + prefix.len();
        }
    }
}

fn match_clinical_unit_end(text: &str, num_end: usize, has_comma_frac: bool) -> Option<usize> {
    let ws = skip_inline_ws(text.get(num_end..).unwrap_or(""));
    let after = text.get(num_end + ws..).unwrap_or("");
    if let Some(unit) = CLINICAL_UNITS
        .iter()
        .find(|&&u| after.starts_with(u) && is_word_right(after, u.len()))
    {
        return Some(num_end + ws + unit.len());
    }
    if let Some(after_mm) = after.strip_prefix("мм") {
        let w2 = skip_inline_ws(after_mm);
        if after_mm.get(w2..).is_some_and(|s| s.starts_with("рт")) {
            return Some(num_end + ws + "мм".len() + w2 + "рт".len());
        }
    }
    if has_comma_frac
        && is_word_right(text, num_end)
        && crate::domain::adjudicate::is_public_medical_catalog_line(text)
    {
        let mut end = num_end;
        let tail = text.get(end..).unwrap_or("");
        let w = skip_inline_ws(tail);
        if w > 0 {
            let seg = tail.get(w..).unwrap_or("");
            let d = seg.bytes().take_while(u8::is_ascii_digit).count();
            if (1..=3).contains(&d) && !seg.starts_with('0') && is_word_right(tail, w + d) {
                end += w + d;
                if d == 1 {
                    let tail2 = text.get(end..).unwrap_or("");
                    let w2 = skip_inline_ws(tail2);
                    let seg2 = tail2.get(w2..).unwrap_or("");
                    let d2 = seg2.bytes().take_while(u8::is_ascii_digit).count();
                    if w2 > 0 && d2 == 3 && is_word_right(tail2, w2 + d2) {
                        end += w2 + d2;
                    }
                }
            }
        }
        return Some(end);
    }
    None
}

fn scan_clinical_values(text: &str, out: &mut Vec<SafeNumericSpan>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes.get(i).is_some_and(u8::is_ascii_digit) || !is_word_left(text, i) {
            i += 1;
            continue;
        }
        let mut j = i;
        while bytes.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
        let int_digits = j - i;
        let mut has_comma_frac = false;
        let mut frac_ok = true;
        if matches!(bytes.get(j), Some(b',' | b'.'))
            && bytes.get(j + 1).is_some_and(u8::is_ascii_digit)
        {
            has_comma_frac =
                bytes.get(j) == Some(&b',') && int_digits == 1 && bytes.get(i) == Some(&b'0');
            let frac_start = j + 1;
            j = frac_start;
            while bytes.get(j).is_some_and(u8::is_ascii_digit) {
                j += 1;
            }
            let frac_digits = j - frac_start;
            if frac_digits > 6 {
                frac_ok = false;
                has_comma_frac = false;
            }
        }
        if (1..=4).contains(&int_digits)
            && frac_ok
            && let Some(end) = match_clinical_unit_end(text, j, has_comma_frac)
        {
            out.push(SafeNumericSpan {
                kind: SafeNumericKind::ClinicalReferenceValue,
                range: i..end,
            });
            i = end;
        } else {
            i = j;
        }
    }
}

fn scan_calendar_years(text: &str, out: &mut Vec<SafeNumericSpan>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        let Some(slice) = text.get(i..i + 4) else {
            i += 1;
            continue;
        };
        if !slice.bytes().all(|b| b.is_ascii_digit()) {
            i += 1;
            continue;
        }
        let Ok(val) = slice.parse::<u16>() else {
            i += 4;
            continue;
        };
        if !(1900..=2035).contains(&val) {
            i += 4;
            continue;
        }
        let left_adj = i > 0
            && bytes
                .get(i - 1)
                .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'/'));
        let right_adj = bytes
            .get(i + 4)
            .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'/' | b'%'));
        let tail = text.get(i + 4..).unwrap_or("").trim_start();
        let has_year_word = YEAR_SUFFIXES.iter().any(|s| tail.starts_with(s));
        let left_start = text.floor_char_boundary(i.saturating_sub(32));
        let left_low = text.get(left_start..i).unwrap_or("").to_lowercase();
        let near_pii = YEAR_PII_LEFT_CUES.iter().any(|k| left_low.contains(k));
        let prev_word = left_low
            .split(|c: char| !c.is_alphabetic())
            .rev()
            .find(|w| !w.is_empty());
        let has_year_context =
            has_year_word || prev_word.is_some_and(|w| YEAR_LEFT_PREPOSITIONS.contains(&w));
        if !near_pii
            && has_year_context
            && ((!left_adj && !right_adj) || (!left_adj && has_year_word))
        {
            out.push(SafeNumericSpan {
                kind: SafeNumericKind::CalendarYear,
                range: i..i + 4,
            });
        }
        i += 4;
    }
}

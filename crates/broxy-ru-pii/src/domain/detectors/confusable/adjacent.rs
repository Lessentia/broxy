//! Additional OCR and keyboard errors require an adjacent, explicit document field.

use super::{MAX_CONFUSABLE_SUBS, anchors, classify_digit, push_span};
use crate::domain::detectors::context::{is_left_boundary, next_char_index};
use crate::domain::types::{DetectedRuSpan, RuEntityKind};
use regex::{Captures, Regex};
use std::sync::LazyLock;

// All repetitions are bounded. Capture the original text, including OCR pipes
// at either edge, and count damage only in the digit groups, never in a label.
static FIELDS: LazyLock<Result<Regex, regex::Error>> = LazyLock::new(|| {
    let slot = r"[0-9а-яёa-z|]";
    let gap = r"[\x20\t\u00a0\u202f,:№–—-]{1,8}(?:\r?\n[\x20\t]{0,4})?";
    let sep = r"[\x20\t\u00a0\u202f./,:\-–—]";
    Regex::new(&format!(
        r"(?ix)\b(?:
            (?:п[аa][сc]?п[оo0][рp][тt]т?(?:а|у|ом|е)?|п[аa][сc]п\b\.?|passport
              |паспортные\x20данные)
            {gap}(?:гражданина{gap})?(?:рф{gap})?(?:(?:сери[яию]|сер\.|номер){gap})?
            (?P<passport>
                (?P<series>{slot}{{2}}{sep}{{0,2}}{slot}{{2}}|{slot}{{3}})
                (?:{sep}{{0,5}}(?:№|n[оo°.]?|ном[её]р|ном\.?|н\.){sep}{{0,4}}|{sep}{{1,5}})
                (?P<number>{slot}{{5,7}})
                |{slot}{{10}}
            )
          | (?:снилс|snils){gap}
            (?P<snils>{slot}{{11}}|(?:{slot}{{3}}{sep}{{1,3}}){{3}}{slot}{{2}})
          | (?:омс|oms|енп){gap}
            (?P<oms>{slot}{{16}}|(?:{slot}{{4}}{sep}{{1,2}}){{3}}{slot}{{4}})
        )"
    ))
});

pub(super) fn scan(text: &str, out: &mut Vec<DetectedRuSpan>) {
    let Ok(pattern) = &*FIELDS else { return };
    let mut cursor = 0;
    while let Some(fields) = pattern.captures_at(text, cursor)
        && let Some(field) = fields.get(0)
    {
        if let Some((kind, start, end)) = document(&fields)
            && is_left_boundary(text, start)
            && text.get(end..).is_some_and(ends_field)
            && !anchors::excluded_field(text, field.start())
        {
            push_span(out, start, end, kind);
            cursor = end;
        } else {
            // A rejected, bounded candidate can contain the next label,
            // e.g. "паспорт: нет. Паспорт РФ ...".
            cursor = next_char_index(text, field.start());
        }
    }
}

fn document(fields: &Captures<'_>) -> Option<(RuEntityKind, usize, usize)> {
    let (kind, value) = if let Some(value) = fields.name("passport") {
        (RuEntityKind::PassportRf, value)
    } else if let Some(value) = fields.name("snils") {
        (RuEntityKind::Snils, value)
    } else {
        (RuEntityKind::OmsPolicy, fields.name("oms")?)
    };
    let series = fields.name("series").map_or("", |m| m.as_str());
    let number = fields.name("number").map_or(value.as_str(), |m| m.as_str());
    if kind != RuEntityKind::PassportRf
        && !number.contains(|ch: char| ch.is_alphabetic() || ch == '|')
    {
        // Leave intact insurance numbers to the existing checksum and format rules.
        return None;
    }
    valid_digits(series, number).then_some((kind, value.start(), value.end()))
}

fn valid_digits(series: &str, number: &str) -> bool {
    let slot = |ch: &char| ch.is_alphanumeric() || *ch == '|';
    let width = series.chars().filter(slot).count();
    let mut substitutions = 0;
    let mut keyboard = 0;
    for group in [series, number] {
        for (offset, ch) in group.char_indices() {
            if !slot(&ch) || ch.is_ascii_digit() {
                continue;
            }
            substitutions += 1;
            if classify_digit(ch).is_none() && !"ВвбЧSsBgqDT|".contains(ch) {
                // An arbitrary letter must replace an interior digit, never
                // an identifier prefix or a suffix denoting a unit.
                if offset == 0 || offset + ch.len_utf8() == group.len() {
                    return false;
                }
                keyboard += 1;
            }
        }
    }
    let shape = (width, number.chars().filter(slot).count());
    if matches!(shape, (4, 5 | 7) | (3, 6)) {
        // A four-digit dialling prefix followed by seven digits is ambiguous.
        let phone = shape == (4, 7)
            && matches!(
                series.as_bytes(),
                [b'7' | b'8', b'3' | b'4' | b'8' | b'9', ..]
            );
        return substitutions == 0 && !phone && !series.starts_with("00");
    }
    matches!(shape, (4, 6) | (0, 10 | 11 | 16))
        && substitutions <= MAX_CONFUSABLE_SUBS
        && (keyboard == 0 || substitutions == 1)
}

fn ends_field(tail: &str) -> bool {
    let mut chars = tail.chars();
    match chars.next() {
        Some('|') => false,
        Some('.' | '/' | '-') => !chars.next().is_some_and(|ch| ch.is_ascii_digit()),
        Some(ch) => ch != '_' && !ch.is_alphanumeric(),
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::{FIELDS, ends_field, valid_digits};

    #[test]
    fn damage_budgets_are_mutually_exclusive() {
        assert!(FIELDS.is_ok());
        assert!(valid_digits("45 1О", "12345S"));
        assert!(valid_digits("4510", "123а56"));
        assert!(valid_digits("451", "123456"));
        assert!(valid_digits("4510", "1234567"));
        assert!(!valid_digits("451", "12О456"));
        assert!(!valid_digits("4510", "1234S"));
        assert!(!valid_digits("451", "1234567"));
        assert!(!valid_digits("451О", "123а56"));
        assert!(!valid_digits("4510", "а23456"));
        assert!(!valid_digits("4510", "12345а"));
    }

    #[test]
    fn a_punctuation_mark_can_continue_an_identifier() {
        for tail in ["", ".", ", выдан", "»", " — копия"] {
            assert!(ends_field(tail));
        }
        for tail in ["|", "_id", ".21", "-2", "/1", "ё", "４"] {
            assert!(!ends_field(tail));
        }
    }
}

pub(super) fn is_atc_token(tok: &str) -> bool {
    let b = tok.as_bytes();
    b.len() == 5
        && b.first().is_some_and(u8::is_ascii_uppercase)
        && b.get(1..3)
            .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
        && b.get(3..5)
            .is_some_and(|u| u.iter().all(u8::is_ascii_uppercase))
}

/// Detects a leading public WHO ATC (`A10AE`), RF Minzdrav nomenclature (`A05.10.008`, `B03.016.004`),
/// or WHO ICD-10 (`I12.0 - ...`, `E10.7 Инсулинзависимый...`) catalog code and returns the byte
/// offset immediately after it.
pub(crate) fn leading_medical_catalog_code_end(text: &str) -> Option<usize> {
    let trimmed = text.trim_start();
    let offset = text.len() - trimmed.len();
    let (token, rest) = trimmed.split_once(char::is_whitespace)?;
    let tail = rest.trim_start();
    let icd_tail_ok = tail
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '-' | '–' | '—') || ('А'..='Я').contains(&c) || c == 'Ё');
    let ok = is_atc_token(token)
        || is_minzdrav_nomenclature_token(token)
        || (is_icd10_token(token) && !token.starts_with('U') && icd_tail_ok);
    ok.then_some(offset + token.len())
}

/// Checks `^[ABАВ]\d{2}\.\d{2,3}\.\d{3}$` for RF Minzdrav medical service nomenclature codes.
pub(crate) fn is_minzdrav_nomenclature_token(tok: &str) -> bool {
    let mut chars = tok.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !matches!(first, 'A' | 'B' | 'А' | 'В') {
        return false;
    }
    let mut parts = chars.as_str().split('.');
    let (Some(p1), Some(p2), Some(p3), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    p1.len() == 2
        && (2..=3).contains(&p2.len())
        && p3.len() == 3
        && [p1, p2, p3]
            .iter()
            .all(|p| p.bytes().all(|b| b.is_ascii_digit()))
}

/// Checks `^[A-Z]\d{2}(?:\.\d{1,2})?$` for WHO ICD-10 catalog codes.
pub(crate) fn is_icd10_token(tok: &str) -> bool {
    let b = tok.as_bytes();
    let head = b.len() >= 3
        && b.first().is_some_and(u8::is_ascii_uppercase)
        && b.get(1..3)
            .is_some_and(|d| d.iter().all(u8::is_ascii_digit));
    head && (b.len() == 3
        || (b.get(3) == Some(&b'.')
            && (5..=6).contains(&b.len())
            && b.get(4..).is_some_and(|d| d.iter().all(u8::is_ascii_digit))))
}

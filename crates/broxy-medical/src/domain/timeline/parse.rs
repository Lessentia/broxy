use super::{ClinicalDate, MedicalError};

/// Parses ISO-8601 date (`YYYY-MM-DD`, ignoring an optional `T...` timestamp suffix).
pub fn parse_iso_date(raw: &str) -> Result<ClinicalDate, MedicalError> {
    let trimmed = raw.trim();
    let date_part = trimmed
        .get(..10)
        .ok_or_else(|| MedicalError::InvalidDate(raw.to_string()))?;
    let bytes = date_part.as_bytes();
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return Err(MedicalError::InvalidDate(raw.to_string()));
    }
    let year = parse_ascii_digits(date_part.get(..4))?;
    let month = u8::try_from(parse_ascii_digits(date_part.get(5..7))?)
        .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
    let day = u8::try_from(parse_ascii_digits(date_part.get(8..10))?)
        .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
    ClinicalDate::new(year, month, day)
}

/// Parses Russian calendar date (`DD.MM.YYYY`).
pub fn parse_ru_date(raw: &str) -> Result<ClinicalDate, MedicalError> {
    let trimmed = raw.trim();
    if trimmed.len() < 10 {
        return Err(MedicalError::InvalidDate(raw.to_string()));
    }
    let bytes = trimmed.as_bytes();
    if bytes.get(2) != Some(&b'.') || bytes.get(5) != Some(&b'.') {
        return Err(MedicalError::InvalidDate(raw.to_string()));
    }
    let day = u8::try_from(parse_ascii_digits(trimmed.get(..2))?)
        .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
    let month = u8::try_from(parse_ascii_digits(trimmed.get(3..5))?)
        .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
    let year = parse_ascii_digits(trimmed.get(6..10))?;
    ClinicalDate::new(year, month, day)
}

/// Parses ISO (`YYYY-MM-DD[T...]`), Russian (`DD.MM.YYYY`), or compact CDA (`YYYYMMDD`) date.
pub fn parse_any_date(raw: &str) -> Result<ClinicalDate, MedicalError> {
    let trimmed = raw.trim();
    if trimmed.len() >= 10 && trimmed.as_bytes().get(4) == Some(&b'-') {
        return parse_iso_date(trimmed);
    }
    if trimmed.len() >= 10 && trimmed.as_bytes().get(2) == Some(&b'.') {
        return parse_ru_date(trimmed);
    }
    if trimmed.len() >= 8 && trimmed.bytes().take(8).all(|b| b.is_ascii_digit()) {
        let year = parse_ascii_digits(trimmed.get(..4))?;
        let month = u8::try_from(parse_ascii_digits(trimmed.get(4..6))?)
            .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
        let day = u8::try_from(parse_ascii_digits(trimmed.get(6..8))?)
            .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
        return ClinicalDate::new(year, month, day);
    }
    Err(MedicalError::InvalidDate(raw.to_string()))
}

fn parse_ascii_digits(segment: Option<&str>) -> Result<i32, MedicalError> {
    let s = segment.ok_or_else(|| MedicalError::InvalidDate(String::new()))?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MedicalError::InvalidDate(s.to_string()));
    }
    s.parse::<i32>()
        .map_err(|_| MedicalError::InvalidDate(s.to_string()))
}

use super::{ProxyError, crypto_error, read_der_tlv};

/// All 27 historical IERS UTC positive leap seconds (1972–2026); future years allow end-of-month per ITU-R TF.460-6.
const IERS_LEAP_SECONDS: &[(i64, i64)] = &[
    (1972, 6),
    (1972, 12),
    (1973, 12),
    (1974, 12),
    (1975, 12),
    (1976, 12),
    (1977, 12),
    (1978, 12),
    (1979, 12),
    (1981, 6),
    (1982, 6),
    (1983, 6),
    (1985, 6),
    (1987, 12),
    (1989, 12),
    (1990, 12),
    (1992, 6),
    (1993, 6),
    (1994, 6),
    (1995, 12),
    (1997, 6),
    (1998, 12),
    (2005, 12),
    (2008, 12),
    (2012, 6),
    (2015, 6),
    (2016, 12),
];

fn is_valid_utc_leap_second(year: i64, m: i64, d: i64, max_day: i64, h: i64, min: i64) -> bool {
    h == 23
        && min == 59
        && d == max_day
        && year >= 1972
        && (year > 2026 || IERS_LEAP_SECONDS.contains(&(year, m)))
}

/// Validate ITU-T X.690 §11.7 canonical DER GeneralizedTime (UTC `Z`, optional non-trailing-zero fraction).
pub(super) fn validate_generalized_time_der(val: &[u8]) -> Result<(), ProxyError> {
    let body = val.strip_suffix(b"Z").ok_or_else(crypto_error)?;
    let (base, frac) = match body.iter().position(|&b| b == b'.') {
        Some(dot) => (
            body.get(..dot).ok_or_else(crypto_error)?,
            Some(body.get(dot + 1..).ok_or_else(crypto_error)?),
        ),
        None => (body, None),
    };
    if base.len() != 14 {
        return Err(crypto_error());
    }
    let (year, m, d, h, min, s) = (
        parse_digits(base.get(0..4).ok_or_else(crypto_error)?).ok_or_else(crypto_error)?,
        parse_digits(base.get(4..6).ok_or_else(crypto_error)?).ok_or_else(crypto_error)?,
        parse_digits(base.get(6..8).ok_or_else(crypto_error)?).ok_or_else(crypto_error)?,
        parse_digits(base.get(8..10).ok_or_else(crypto_error)?).ok_or_else(crypto_error)?,
        parse_digits(base.get(10..12).ok_or_else(crypto_error)?).ok_or_else(crypto_error)?,
        parse_digits(base.get(12..14).ok_or_else(crypto_error)?).ok_or_else(crypto_error)?,
    );
    let max_day = days_in_month(year, m).ok_or_else(crypto_error)?;
    let valid_sec =
        (0..=59).contains(&s) || (s == 60 && is_valid_utc_leap_second(year, m, d, max_day, h, min));
    if !(1..=max_day).contains(&d)
        || !(0..=23).contains(&h)
        || !(0..=59).contains(&min)
        || !valid_sec
    {
        return Err(crypto_error());
    }
    if let Some(f) = frac
        && (f.is_empty() || !f.iter().all(|b| b.is_ascii_digit()) || f.last() == Some(&b'0'))
    {
        return Err(crypto_error());
    }
    Ok(())
}

fn parse_digits(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() {
        return None;
    }
    let mut val: i64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(i64::from(b - b'0'))?;
    }
    Some(val)
}

fn days_in_month(year: i64, month: i64) -> Option<i64> {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if leap { 29 } else { 28 }),
        _ => None,
    }
}

/// Parse X.509 UTCTime (0x17) or GeneralizedTime (0x18) into signed Unix seconds with exact calendar validation.
pub(crate) fn parse_x509_time(input: &[u8]) -> Option<(i64, &[u8])> {
    let (tag, val, rest) = read_der_tlv(input)?;
    if tag.high.is_some() {
        return None;
    }
    let (year, tail) = match tag.first {
        23 if val.len() == 13 && val.ends_with(b"Z") => {
            let yy = parse_digits(val.get(..2)?)?;
            (
                if yy >= 50 { 1900 + yy } else { 2000 + yy },
                val.get(2..12)?,
            )
        }
        24 if val.len() == 15 && val.ends_with(b"Z") => {
            (parse_digits(val.get(..4)?)?, val.get(4..14)?)
        }
        _ => return None,
    };
    let (m, d, h, min, s) = (
        parse_digits(tail.get(0..2)?)?,
        parse_digits(tail.get(2..4)?)?,
        parse_digits(tail.get(4..6)?)?,
        parse_digits(tail.get(6..8)?)?,
        parse_digits(tail.get(8..10)?)?,
    );
    let max_day = days_in_month(year, m)?;
    if !(1..=max_day).contains(&d)
        || !(0..=23).contains(&h)
        || !(0..=59).contains(&min)
        || !(0..=59).contains(&s)
    {
        return None;
    }
    let y = year - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some((
        days.checked_mul(86_400)?
            .checked_add(h * 3600 + min * 60 + s)?,
        rest,
    ))
}

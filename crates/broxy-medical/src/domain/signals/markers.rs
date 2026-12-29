use super::{STACK_LOWER_CAP, VitalKind};

const CYR_DOSAGE_UNITS: &[(&[u8], &str)] = &[
    ("мг".as_bytes(), "мг"),
    ("мл".as_bytes(), "мл"),
    ("ме".as_bytes(), "ме"),
    ("ед".as_bytes(), "ед"),
    ("мкг".as_bytes(), "мкг"),
    ("г".as_bytes(), "г"),
];

const CYR_LABS: &[(&[u8], &str)] = &[
    ("срб".as_bytes(), "CRP"),
    ("алт".as_bytes(), "ALT"),
    ("аст".as_bytes(), "AST"),
    ("соэ".as_bytes(), "ESR"),
    ("глюкоза".as_bytes(), "Glu"),
    ("лейкоциты".as_bytes(), "WBC"),
    ("креатинин".as_bytes(), "Cr"),
    ("гемоглобин".as_bytes(), "Hb"),
    ("тромбоциты".as_bytes(), "PLT"),
];

pub(super) fn classify_marker(
    tok: &str,
    lower_buf: &mut [u8; STACK_LOWER_CAP],
) -> (Option<VitalKind>, Option<&'static str>) {
    let bytes = tok.as_bytes();
    let Some(&first) = bytes.first() else {
        return (None, None);
    };
    if first.is_ascii() {
        if bytes.len() > 4 || !tok.is_ascii() {
            return (None, None);
        }
        let mut ascii = [0u8; 4];
        for (dst, &src) in ascii.iter_mut().zip(bytes) {
            *dst = src.to_ascii_lowercase();
        }
        return ascii
            .get(..bytes.len())
            .map_or((None, None), match_ascii_marker);
    }
    if !matches!(first, 0xD0 | 0xD1) || !matches!(bytes.len(), 2 | 4 | 6 | 14 | 18 | 20) {
        return (None, None);
    }
    if let Some(len) = fold_lower_stack(bytes, lower_buf) {
        return lower_buf
            .get(..len)
            .map_or((None, None), match_cyrillic_marker);
    }
    match_cyrillic_marker(tok.to_lowercase().as_bytes())
}

fn match_ascii_marker(folded: &[u8]) -> (Option<VitalKind>, Option<&'static str>) {
    match folded {
        b"t" | b"temp" => (Some(VitalKind::Temp), None),
        b"bp" => (Some(VitalKind::Bp), None),
        b"hr" => (Some(VitalKind::Hr), None),
        b"spo2" => (Some(VitalKind::SpO2), None),
        b"hb" => (None, Some("Hb")),
        b"cr" => (None, Some("Cr")),
        b"crp" => (None, Some("CRP")),
        b"wbc" => (None, Some("WBC")),
        b"plt" => (None, Some("PLT")),
        b"alt" => (None, Some("ALT")),
        b"ast" => (None, Some("AST")),
        b"esr" => (None, Some("ESR")),
        b"glu" => (None, Some("Glu")),
        _ => (None, None),
    }
}

fn match_cyrillic_marker(folded: &[u8]) -> (Option<VitalKind>, Option<&'static str>) {
    match folded {
        s if s == "т".as_bytes() => (Some(VitalKind::Temp), None),
        s if s == "ад".as_bytes() => (Some(VitalKind::Bp), None),
        s if s == "чсс".as_bytes() => (Some(VitalKind::Hr), None),
        _ => (None, lookup_bytes(CYR_LABS, folded)),
    }
}

pub(super) fn match_dosage_unit(
    unit: &str,
    lower_buf: &mut [u8; STACK_LOWER_CAP],
) -> Option<&'static str> {
    let clean = unit.trim_matches('.');
    let bytes = clean.as_bytes();
    let &first = bytes.first()?;
    if first.is_ascii() {
        return match clean.len() {
            2 if clean.eq_ignore_ascii_case("mg") => Some("mg"),
            2 if clean.eq_ignore_ascii_case("ml") => Some("ml"),
            2 if clean.eq_ignore_ascii_case("iu") => Some("iu"),
            3 if clean.eq_ignore_ascii_case("mcg") => Some("mcg"),
            _ => None,
        };
    }
    if !matches!(first, 0xD0 | 0xD1) || !matches!(bytes.len(), 2 | 4 | 6) {
        return None;
    }
    if let Some(len) = fold_lower_stack(bytes, lower_buf) {
        return lower_buf
            .get(..len)
            .and_then(|s| lookup_bytes(CYR_DOSAGE_UNITS, s));
    }
    lookup_bytes(CYR_DOSAGE_UNITS, clean.to_lowercase().as_bytes())
}

fn lookup_bytes(table: &[(&[u8], &'static str)], key: &[u8]) -> Option<&'static str> {
    table.iter().find_map(|&(k, v)| (k == key).then_some(v))
}

fn fold_lower_stack(mut rem: &[u8], buf: &mut [u8; STACK_LOWER_CAP]) -> Option<usize> {
    if rem.len() > buf.len() {
        return None;
    }
    let mut len = 0usize;
    while let Some((&b0, tail)) = rem.split_first() {
        if b0.is_ascii() {
            *buf.get_mut(len)? = b0.to_ascii_lowercase();
            len += 1;
            rem = tail;
            continue;
        }
        let (&b1, rest) = tail.split_first()?;
        let (lo0, lo1) = match (b0, b1) {
            (0xD0, 0x90..=0x9F) => (0xD0, b1 + 0x20),
            (0xD0, 0xA0..=0xAF) => (0xD1, b1 - 0x20),
            (0xD0, 0x81) => (0xD1, 0x91),
            (0xD0, 0xB0..=0xBF) => (0xD0, b1),
            (0xD1, 0x80..=0x8F | 0x91) => (0xD1, b1),
            _ => return None,
        };
        *buf.get_mut(len)? = lo0;
        *buf.get_mut(len + 1)? = lo1;
        len += 2;
        rem = rest;
    }
    Some(len)
}

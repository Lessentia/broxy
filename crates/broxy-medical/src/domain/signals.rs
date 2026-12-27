//! Extraction and preservation verification for clinical signal tokens
//! (ICD-10 codes, vitals, dosages, and numeric laboratory observations).

use std::collections::BTreeSet;

const STACK_LOWER_CAP: usize = 64;

const CYR_DOSAGE_UNITS: &[(&[u8], &str)] = &[
    ("мг".as_bytes(), "мг"), ("мл".as_bytes(), "мл"), ("ме".as_bytes(), "ме"),
    ("ед".as_bytes(), "ед"), ("мкг".as_bytes(), "мкг"), ("г".as_bytes(), "г"),
];

const CYR_LABS: &[(&[u8], &str)] = &[
    ("срб".as_bytes(), "CRP"), ("алт".as_bytes(), "ALT"), ("аст".as_bytes(), "AST"),
    ("соэ".as_bytes(), "ESR"), ("глюкоза".as_bytes(), "Glu"), ("лейкоциты".as_bytes(), "WBC"),
    ("креатинин".as_bytes(), "Cr"), ("гемоглобин".as_bytes(), "Hb"),
    ("тромбоциты".as_bytes(), "PLT"),
];

/// Structured inventory of high-value clinical signals extracted from a document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClinicalSignals {
    /// ICD-10 / МКБ-10 codes (e.g. `J18.9`, `I10`, `E11.9`).
    pub icd10_codes: BTreeSet<String>,
    /// Medication dosage expressions (e.g. `500 мг`, `1000 МЕ`, `5 мл`).
    pub dosages: BTreeSet<String>,
    /// Vital sign expressions (e.g. `АД 150/95`, `SpO2 94%`, `t 38.4`).
    pub vitals: BTreeSet<String>,
    /// Lab markers paired with their numeric values (e.g. `CRP 84`, `Hb 98`, `WBC 16.4`).
    pub lab_tokens: BTreeSet<String>,
}

/// Proof report comparing clinical signals before and after scrubbing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalPreservationReport {
    pub missing_icd10: Vec<String>,
    pub missing_dosages: Vec<String>,
    pub missing_vitals: Vec<String>,
    pub missing_labs: Vec<String>,
}

impl SignalPreservationReport {
    /// Returns true if 100% of extracted clinical signals survived scrubbing.
    #[must_use]
    pub fn is_fully_preserved(&self) -> bool {
        self.missing_icd10.is_empty()
            && self.missing_dosages.is_empty()
            && self.missing_vitals.is_empty()
            && self.missing_labs.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VitalKind { Bp, SpO2, Hr, Temp }

/// Extracts ICD-10 codes, dosages, vitals, and lab tokens from clinical text in a single pass.
#[must_use]
pub fn extract_clinical_signals(text: &str) -> ClinicalSignals {
    let mut signals = ClinicalSignals::default();
    let mut lower_buf = [0u8; STACK_LOWER_CAP];
    let mut pending_num: Option<&str> = None;
    let mut pending_vital: Option<VitalKind> = None;
    let mut pending_lab: Option<&'static str> = None;

    for tok in text.split(is_signal_delim).filter(|s| !s.is_empty()) {
        extract_icd10_from_token(tok, &mut signals.icd10_codes);
        pending_num = step_dosage(tok, pending_num, &mut lower_buf, &mut signals.dosages);
        if let Some(kind) = pending_vital {
            record_vital(kind, tok, &mut signals.vitals);
        }
        if tok.contains('=') {
            pending_vital = None;
            pending_lab = step_labs_split_eq(tok, pending_lab, &mut lower_buf, &mut signals.lab_tokens);
        } else {
            if let Some(canonical) = pending_lab {
                record_lab(canonical, tok, &mut signals.lab_tokens);
            }
            (pending_vital, pending_lab) = classify_marker(tok, &mut lower_buf);
        }
    }
    signals
}

/// Verifies that all signals present in `original` remain present in `scrubbed`.
#[must_use]
pub fn verify_signal_preservation(original: &str, scrubbed: &str) -> SignalPreservationReport {
    let before = extract_clinical_signals(original);
    let after = extract_clinical_signals(scrubbed);
    SignalPreservationReport {
        missing_icd10: before.icd10_codes.difference(&after.icd10_codes).cloned().collect(),
        missing_dosages: before.dosages.difference(&after.dosages).cloned().collect(),
        missing_vitals: before.vitals.difference(&after.vitals).cloned().collect(),
        missing_labs: before.lab_tokens.difference(&after.lab_tokens).cloned().collect(),
    }
}

fn is_signal_delim(c: char) -> bool {
    c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | ':' | '"')
}

fn extract_icd10_from_token(token: &str, out: &mut BTreeSet<String>) {
    let bytes = token.as_bytes();
    if bytes.len() < 3 || !bytes.iter().any(u8::is_ascii_uppercase) {
        return;
    }
    let is_run = |b: u8| b.is_ascii_alphanumeric() || b == b'.';
    let mut idx = 0usize;
    while let Some(rest) = bytes.get(idx..) {
        let Some(rel) = rest.iter().position(|&b| is_run(b)) else { break };
        let start = idx + rel;
        let run = bytes.get(start..).map_or(0, |s| s.iter().take_while(|&&b| is_run(b)).count());
        idx = start + run;
        if run >= 3 && let Some(cand) = token.get(start..idx).map(|s| s.trim_matches('.'))
            && is_valid_icd10(cand) && !out.contains(cand)
        {
            out.insert(cand.to_owned());
        }
    }
}

/// Checks strict ICD-10 syntax: `[A-Z][0-9]{2}(?:\.[0-9A-Z]{1,2})?`.
#[must_use]
pub fn is_valid_icd10(token: &str) -> bool {
    let [lead, d1, d2, rest @ ..] = token.as_bytes() else { return false };
    let ok = |b: &u8| b.is_ascii_digit() || b.is_ascii_uppercase();
    lead.is_ascii_uppercase() && d1.is_ascii_digit() && d2.is_ascii_digit()
        && match rest {
            [] => true,
            [b'.', a] => ok(a),
            [b'.', a, b] => ok(a) && ok(b),
            _ => false,
        }
}

fn step_dosage<'a>(
    tok: &'a str,
    pending_num: Option<&str>,
    lower_buf: &mut [u8; STACK_LOWER_CAP],
    out: &mut BTreeSet<String>,
) -> Option<&'a str> {
    if let Some(num) = pending_num && let Some(unit) = match_dosage_unit(tok, lower_buf) {
        insert_if_new(out, [num, " ", unit, ""]);
    }
    let first = tok.as_bytes().first()?;
    if !(first.is_ascii_digit() || *first == b'.' || *first == b',') {
        return None;
    }
    if let Some((num, unit)) = split_num_unit(tok) {
        if let Some(norm) = match_dosage_unit(unit, lower_buf) {
            insert_if_new(out, [num, " ", norm, ""]);
        }
        return None;
    }
    is_plain_number(tok).then_some(tok)
}

fn record_vital(kind: VitalKind, next: &str, out: &mut BTreeSet<String>) {
    match kind {
        VitalKind::Bp if is_bp_pair(next) => insert_if_new(out, ["BP", " ", next, ""]),
        VitalKind::SpO2 => {
            let pct = next.trim_end_matches('%');
            if !next.is_empty() && pct.bytes().all(|b| b.is_ascii_digit()) {
                insert_if_new(out, ["SpO2", " ", pct, "%"]);
            }
        }
        VitalKind::Hr if is_plain_number(next) => insert_if_new(out, ["HR", " ", next, ""]),
        VitalKind::Temp => {
            let trimmed = next.trim_end_matches("°C").trim_end_matches("°С").trim_end_matches('C');
            if is_plain_number(trimmed) {
                insert_if_new(out, ["t", " ", trimmed, ""]);
            }
        }
        VitalKind::Bp | VitalKind::Hr => {}
    }
}

fn record_lab(canonical: &str, next: &str, out: &mut BTreeSet<String>) {
    let stripped = next.trim_end_matches(['↑', '↓', 'N']);
    if is_plain_number(stripped) {
        insert_if_new(out, [canonical, " ", stripped, ""]);
    }
}

fn step_labs_split_eq(
    tok: &str,
    mut pending_lab: Option<&'static str>,
    lower_buf: &mut [u8; STACK_LOWER_CAP],
    out: &mut BTreeSet<String>,
) -> Option<&'static str> {
    for sub in tok.split('=').filter(|s| !s.is_empty()) {
        if let Some(canonical) = pending_lab {
            record_lab(canonical, sub, out);
        }
        pending_lab = classify_marker(sub, lower_buf).1;
    }
    pending_lab
}

fn classify_marker(tok: &str, lower_buf: &mut [u8; STACK_LOWER_CAP]) -> (Option<VitalKind>, Option<&'static str>) {
    let bytes = tok.as_bytes();
    let Some(&first) = bytes.first() else { return (None, None) };
    if first.is_ascii() {
        if bytes.len() > 4 || !tok.is_ascii() {
            return (None, None);
        }
        let mut ascii = [0u8; 4];
        for (dst, &src) in ascii.iter_mut().zip(bytes) {
            *dst = src.to_ascii_lowercase();
        }
        return ascii.get(..bytes.len()).map_or((None, None), match_ascii_marker);
    }
    if !matches!(first, 0xD0 | 0xD1) || !matches!(bytes.len(), 2 | 4 | 6 | 14 | 18 | 20) {
        return (None, None);
    }
    if let Some(len) = fold_lower_stack(bytes, lower_buf) {
        return lower_buf.get(..len).map_or((None, None), match_cyrillic_marker);
    }
    match_cyrillic_marker(tok.to_lowercase().as_bytes())
}

fn match_ascii_marker(folded: &[u8]) -> (Option<VitalKind>, Option<&'static str>) {
    match folded {
        b"t" | b"temp" => (Some(VitalKind::Temp), None),
        b"bp" => (Some(VitalKind::Bp), None),  b"hr" => (Some(VitalKind::Hr), None),
        b"spo2" => (Some(VitalKind::SpO2), None),
        b"hb" => (None, Some("Hb")),   b"cr" => (None, Some("Cr")),
        b"crp" => (None, Some("CRP")), b"wbc" => (None, Some("WBC")),
        b"plt" => (None, Some("PLT")), b"alt" => (None, Some("ALT")),
        b"ast" => (None, Some("AST")), b"esr" => (None, Some("ESR")),
        b"glu" => (None, Some("Glu")), _ => (None, None),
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

fn match_dosage_unit(unit: &str, lower_buf: &mut [u8; STACK_LOWER_CAP]) -> Option<&'static str> {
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
        return lower_buf.get(..len).and_then(|s| lookup_bytes(CYR_DOSAGE_UNITS, s));
    }
    lookup_bytes(CYR_DOSAGE_UNITS, clean.to_lowercase().as_bytes())
}

fn lookup_bytes(table: &[(&[u8], &'static str)], key: &[u8]) -> Option<&'static str> {
    table.iter().find_map(|&(k, v)| (k == key).then_some(v))
}

fn fold_lower_stack(mut rem: &[u8], buf: &mut [u8; STACK_LOWER_CAP]) -> Option<usize> {
    if rem.len() > buf.len() { return None; }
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

fn insert_if_new(out: &mut BTreeSet<String>, parts: [&str; 4]) {
    let mut buf = [0u8; STACK_LOWER_CAP];
    if let Some(s) = join_stack(&mut buf, parts) {
        if !out.contains(s) { out.insert(s.to_owned()); }
        return;
    }
    let [a, b, c, d] = parts;
    out.insert(format!("{a}{b}{c}{d}"));
}

fn join_stack<'a>(buf: &'a mut [u8; STACK_LOWER_CAP], parts: [&str; 4]) -> Option<&'a str> {
    let mut len = 0usize;
    for part in parts {
        let end = len.checked_add(part.len())?;
        buf.get_mut(len..end)?.copy_from_slice(part.as_bytes());
        len = end;
    }
    std::str::from_utf8(buf.get(..len)?).ok()
}

fn split_num_unit(token: &str) -> Option<(&str, &str)> {
    let split = token.bytes().position(|b| !(b.is_ascii_digit() || b == b'.' || b == b','))?;
    if split == 0 { return None; }
    let (num, unit) = (token.get(..split)?, token.get(split..)?);
    (is_plain_number(num) && !unit.is_empty()).then_some((num, unit))
}

fn is_plain_number(s: &str) -> bool {
    let (mut seen_sep, mut has_digit) = (false, false);
    for b in s.bytes() {
        if b.is_ascii_digit() { has_digit = true; }
        else if (b == b'.' || b == b',') && !seen_sep { seen_sep = true; }
        else { return false; }
    }
    has_digit
}

fn is_bp_pair(s: &str) -> bool {
    let Some((sys, dia)) = s.split_once('/') else { return false };
    !sys.is_empty() && !dia.is_empty()
        && sys.bytes().all(|b| b.is_ascii_digit())
        && dia.bytes().all(|b| b.is_ascii_digit())
}

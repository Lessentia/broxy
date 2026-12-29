use super::{BTreeSet, ClinicalSignals};

pub fn extract_clinical_signals(text: &str) -> ClinicalSignals {
    let mut signals = ClinicalSignals::default();
    extract_icd10(text, &mut signals.icd10_codes);
    extract_dosages(text, &mut signals.dosages);
    extract_vitals(text, &mut signals.vitals);
    extract_labs(text, &mut signals.lab_tokens);
    signals
}

fn extract_icd10(text: &str, out: &mut BTreeSet<String>) {
    for raw in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.')) {
        let token = raw.trim_matches('.');
        if is_valid_icd10(token) {
            out.insert(token.to_string());
        }
    }
}

fn is_valid_icd10(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() < 3 || bytes.len() > 6 {
        return false;
    }
    let Some(&lead) = bytes.first() else {
        return false;
    };
    if !lead.is_ascii_uppercase() {
        return false;
    }
    let Some(&d1) = bytes.get(1) else {
        return false;
    };
    let Some(&d2) = bytes.get(2) else {
        return false;
    };
    if !d1.is_ascii_digit() || !d2.is_ascii_digit() {
        return false;
    }
    if bytes.len() == 3 {
        return true;
    }
    if bytes.get(3) != Some(&b'.') {
        return false;
    }
    let suffix = bytes.get(4..).unwrap_or(&[]);
    (1..=2).contains(&suffix.len())
        && suffix
            .iter()
            .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
}

const DOSAGE_UNITS: &[&str] = &["мкг", "мг", "мл", "ме", "ед", "г", "mcg", "mg", "ml", "iu"];

fn extract_dosages(text: &str, out: &mut BTreeSet<String>) {
    let tokens: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | ':' | '"'))
        .filter(|s| !s.is_empty())
        .collect();
    for (idx, &tok) in tokens.iter().enumerate() {
        if let Some((num, unit)) = split_num_unit(tok)
            && is_dosage_unit(unit)
        {
            out.insert(format!("{num} {}", normalize_unit(unit)));
            continue;
        }
        if is_plain_number(tok)
            && let Some(&next) = tokens.get(idx + 1)
            && is_dosage_unit(next)
        {
            out.insert(format!("{tok} {}", normalize_unit(next)));
        }
    }
}

fn is_dosage_unit(unit: &str) -> bool {
    let clean = unit.trim_matches('.').to_lowercase();
    DOSAGE_UNITS.contains(&clean.as_str())
}

fn normalize_unit(unit: &str) -> String {
    unit.trim_matches('.').to_lowercase()
}

fn extract_vitals(text: &str, out: &mut BTreeSet<String>) {
    let tokens: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | ':' | '"'))
        .filter(|s| !s.is_empty())
        .collect();
    for (idx, &tok) in tokens.iter().enumerate() {
        let lower = tok.to_lowercase();
        let Some(&next) = tokens.get(idx + 1) else {
            continue;
        };
        if matches!(lower.as_str(), "ад" | "bp") && is_bp_pair(next) {
            out.insert(format!("BP {next}"));
        } else if lower == "spo2"
            && next
                .trim_end_matches('%')
                .chars()
                .all(|c| c.is_ascii_digit())
            && !next.is_empty()
        {
            out.insert(format!("SpO2 {}%", next.trim_end_matches('%')));
        } else if matches!(lower.as_str(), "чсс" | "hr") && is_plain_number(next) {
            out.insert(format!("HR {next}"));
        } else if matches!(lower.as_str(), "t" | "т" | "temp") {
            let trimmed = next
                .trim_end_matches("°C")
                .trim_end_matches("°С")
                .trim_end_matches('C');
            if is_plain_number(trimmed) {
                out.insert(format!("t {trimmed}"));
            }
        }
    }
}

const LAB_NAMES: &[(&str, &str)] = &[
    ("crp", "CRP"),
    ("срб", "CRP"),
    ("hb", "Hb"),
    ("гемоглобин", "Hb"),
    ("wbc", "WBC"),
    ("лейкоциты", "WBC"),
    ("plt", "PLT"),
    ("тромбоциты", "PLT"),
    ("cr", "Cr"),
    ("креатинин", "Cr"),
    ("alt", "ALT"),
    ("алт", "ALT"),
    ("ast", "AST"),
    ("аст", "AST"),
    ("соэ", "ESR"),
    ("esr", "ESR"),
    ("глюкоза", "Glu"),
    ("glu", "Glu"),
];

fn extract_labs(text: &str, out: &mut BTreeSet<String>) {
    let tokens: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | ':' | '=' | '"'))
        .filter(|s| !s.is_empty())
        .collect();
    for (idx, &tok) in tokens.iter().enumerate() {
        let lower = tok.to_lowercase();
        let Some((_, canonical)) = LAB_NAMES.iter().find(|(k, _)| *k == lower) else {
            continue;
        };
        if let Some(&next) = tokens.get(idx + 1) {
            let stripped = next.trim_end_matches(['↑', '↓', 'N']);
            if is_plain_number(stripped) {
                out.insert(format!("{canonical} {stripped}"));
            }
        }
    }
}

fn split_num_unit(token: &str) -> Option<(&str, &str)> {
    let split = token
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_digit() || *c == '.' || *c == ','))?
        .0;
    if split == 0 {
        return None;
    }
    let num = token.get(..split)?;
    let unit = token.get(split..)?;
    if is_plain_number(num) && !unit.is_empty() {
        Some((num, unit))
    } else {
        None
    }
}

fn is_plain_number(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let mut seen_sep = false;
    let mut digits = 0usize;
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            digits += 1;
        } else if (ch == '.' || ch == ',') && !seen_sep {
            seen_sep = true;
        } else {
            return false;
        }
    }
    digits > 0
}

fn is_bp_pair(s: &str) -> bool {
    let Some((sys, dia)) = s.split_once('/') else {
        return false;
    };
    !sys.is_empty()
        && !dia.is_empty()
        && sys.bytes().all(|b| b.is_ascii_digit())
        && dia.bytes().all(|b| b.is_ascii_digit())
}

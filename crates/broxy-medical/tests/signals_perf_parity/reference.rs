//! Keep the frozen extractor for inputs whose token boundaries did not change.
//! For commas and equals signs use the independent multipass parser from 4120ef0b.
//! Including the snapshot here lets both versions use its private marker tables.
include!("baseline_40d33fc.rs");

pub(super) fn expected(text: &str) -> ClinicalSignals {
    if !text.contains([',', '=']) {
        return extract_clinical_signals(text);
    }
    let mut signals = ClinicalSignals::default();
    extract_icd10(text, &mut signals.icd10_codes);
    let tokens = signal_tokens(text);
    dosages_from_tokens(&tokens, &mut signals.dosages);
    vitals_from_tokens(&tokens, &mut signals.vitals);
    labs_from_tokens(&tokens, &mut signals.lab_tokens);
    signals
}

fn signal_tokens(text: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut start = 0;
    let bytes = text.as_bytes();
    for (i, ch) in text.char_indices() {
        if ch == ','
            && i > start
            && bytes
                .get(start..i)
                .is_some_and(|n| n.iter().all(u8::is_ascii_digit))
            && text
                .get(i + 1..)
                .is_some_and(|tail| starts_fraction(tail, tokens.last().copied()))
        {
            continue;
        }
        if signal_separator(ch) {
            if let Some(token) = text.get(start..i).filter(|s| !s.is_empty()) {
                tokens.push(token);
            }
            start = i + ch.len_utf8();
        }
    }
    if let Some(token) = text.get(start..).filter(|s| !s.is_empty()) {
        tokens.push(token);
    }
    tokens
}

fn signal_separator(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, ',' | ';' | '(' | ')' | ':' | '=' | '"')
}

fn starts_fraction(after_comma: &str, label: Option<&str>) -> bool {
    let rest = after_comma.trim_start_matches(|ch: char| ch.is_ascii_digit());
    // In "HR 80,0.5 mg" the digits start a new dose with its own decimal point.
    if rest.len() == after_comma.len()
        || rest
            .strip_prefix('.')
            .is_some_and(|s| s.starts_with(|ch: char| ch.is_ascii_digit()))
    {
        return false;
    }
    let Some(name) = label else { return true };
    // SpO2 accepts whole numbers only. In "SpO2 98,0,5 mg" the second comma belongs to the dose.
    if name.eq_ignore_ascii_case("spo2") && rest.starts_with(',') {
        return false;
    }
    if matches!(
        name.to_lowercase().as_str(),
        "spo2" | "hr" | "чсс" | "t" | "т" | "temp"
    ) {
        return !rest
            .trim_start()
            .split(signal_separator)
            .next()
            .is_some_and(is_dosage_unit);
    }
    true
}

fn dosages_from_tokens(tokens: &[&str], out: &mut BTreeSet<String>) {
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

fn vitals_from_tokens(tokens: &[&str], out: &mut BTreeSet<String>) {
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

fn labs_from_tokens(tokens: &[&str], out: &mut BTreeSet<String>) {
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

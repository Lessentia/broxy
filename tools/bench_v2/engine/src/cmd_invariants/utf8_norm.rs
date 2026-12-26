//! 6A UTF-8 boundary monotonicity & NBSP/Cf/multi-script normalization checks.
use super::{CheckKind, CheckRecord, CheckStatus};
use broxy_ru_pii::{
    AuditDay, NormalizedText, RuEntityKind, RuPiiSession, SessionDictionaryBuilder,
    domain::orthography::normalize, normalize_for_match, strip_invisibles,
};
use broxy_vault::{SessionSalt, Vault, VaultConfig};
use std::ops::Range;

const MULTISCRIPT_SAMPLES: &[&str] = &[
    "🟢 Cлoвo\u{00a0}тeст, ёлкa!",
    "İvanov\u{00a0}Ивa\u{200b}нoв ẞ Σ ς ა Ա ع א 漢字 नमस्ते 🟢",
    "e\u{0301}\u{200e}Cл\u{200f}oв\u{202e}o\u{2066}И\u{061c}в\u{00ad}aн\u{feff}oв",
    "\u{00a0}aб\u{200b}в\u{200c}г\u{200d}д\u{2060}е\u{00a0}İ\u{202a}漢字\u{202c}🟢",
    "a\u{200b}б\u{00ad}\nв\u{00ad}\r\nг\u{00a0}д\u{2002}е\u{202f}ё",
];

fn char_boundaries(s: &str) -> Vec<usize> {
    s.char_indices()
        .map(|(i, _)| i)
        .chain(std::iter::once(s.len()))
        .collect()
}

pub(super) fn verify_char_span_monotonicity(
    orig: &str,
    norm: &NormalizedText,
) -> std::result::Result<(), String> {
    let mut prev_norm_end = 0usize;
    let mut prev_orig_end = 0usize;
    for (idx, span) in norm.spans.iter().enumerate() {
        if span.norm_start >= span.norm_end || span.norm_end > norm.text.len() {
            return Err(format!("span[{idx}] invalid norm bounds {:?}", span));
        }
        if !norm.text.is_char_boundary(span.norm_start)
            || !norm.text.is_char_boundary(span.norm_end)
        {
            return Err(format!("span[{idx}] non-UTF-8 norm boundary {:?}", span));
        }
        if span.orig_start >= span.orig_end || span.orig_end > orig.len() {
            return Err(format!("span[{idx}] invalid orig bounds {:?}", span));
        }
        if !orig.is_char_boundary(span.orig_start) || !orig.is_char_boundary(span.orig_end) {
            return Err(format!("span[{idx}] non-UTF-8 orig boundary {:?}", span));
        }
        if span.norm_start != prev_norm_end {
            return Err(format!(
                "span[{idx}] norm gap/overlap: prev_end={prev_norm_end} != start={}",
                span.norm_start
            ));
        }
        if span.orig_start < prev_orig_end {
            return Err(format!(
                "span[{idx}] orig non-monotonic: prev_end={prev_orig_end} > start={}",
                span.orig_start
            ));
        }
        prev_norm_end = span.norm_end;
        prev_orig_end = span.orig_end;
    }
    if prev_norm_end != norm.text.len() {
        return Err(format!(
            "spans cover {prev_norm_end} bytes but norm.text is {} bytes",
            norm.text.len()
        ));
    }
    verify_map_span_pairs(orig, norm)
}

fn verify_map_span_pairs(orig: &str, norm: &NormalizedText) -> std::result::Result<(), String> {
    let bounds = char_boundaries(&norm.text);
    let mut mapped: Vec<(usize, usize, usize, usize)> = Vec::new();
    for (i, &a) in bounds.iter().enumerate() {
        for &b in bounds.iter().skip(i + 1) {
            let Some((oa, ob)) = norm.map_span(a, b) else {
                return Err(format!("map_span({a}, {b}) returned None on valid bounds"));
            };
            if oa >= ob || ob > orig.len() || !orig.is_char_boundary(oa) || !orig.is_char_boundary(ob) {
                return Err(format!("map_span({a}, {b}) -> ({oa}, {ob}) invalid UTF-8 range"));
            }
            mapped.push((a, b, oa, ob));
        }
    }
    for (i, &(a1, b1, oa1, ob1)) in mapped.iter().enumerate() {
        for &(a2, b2, oa2, ob2) in mapped.iter().skip(i + 1) {
            if a1 <= a2 && b1 <= b2 && (oa1 > oa2 || ob1 > ob2) {
                return Err(format!(
                    "map_span non-monotonic: [{a1}..{b1}]->[{oa1}..{ob1}] vs [{a2}..{b2}]->[{oa2}..{ob2}]"
                ));
            }
        }
    }
    Ok(())
}

fn verify_orthography_monotonicity(
    orig: &str,
    protected: &[Range<usize>],
) -> std::result::Result<(), String> {
    let view = normalize(orig, protected).map_err(|e| format!("normalize failed: {e}"))?;
    let bounds = char_boundaries(view.text());
    let mut mapped: Vec<(usize, usize, usize, usize)> = Vec::new();
    for (i, &a) in bounds.iter().enumerate() {
        for &b in bounds.iter().skip(i + 1) {
            match view.original(a..b) {
                Ok(o) => {
                    if o.start >= o.end
                        || o.end > orig.len()
                        || !orig.is_char_boundary(o.start)
                        || !orig.is_char_boundary(o.end)
                    {
                        return Err(format!("original({a}..{b}) -> {o:?} invalid UTF-8"));
                    }
                    if protected.iter().any(|p| p.start < o.end && o.start < p.end) {
                        return Err(format!("original({a}..{b}) -> {o:?} crossed protected range"));
                    }
                    mapped.push((a, b, o.start, o.end));
                }
                Err(e) => {
                    if protected.is_empty() {
                        return Err(format!("original({a}..{b}) unexpected err without locks: {e}"));
                    }
                }
            }
        }
    }
    for (i, &(a1, b1, oa1, ob1)) in mapped.iter().enumerate() {
        for &(a2, b2, oa2, ob2) in mapped.iter().skip(i + 1) {
            if a1 <= a2 && b1 <= b2 && (oa1 > oa2 || ob1 > ob2) {
                return Err(format!(
                    "orthography non-monotonic: [{a1}..{b1}]->[{oa1}..{ob1}] vs [{a2}..{b2}]->[{oa2}..{ob2}]"
                ));
            }
            if b1 <= a2 && ob1 > oa2 {
                return Err(format!(
                    "orthography disjoint inversion: [{a1}..{b1}]->[{oa1}..{ob1}] vs [{a2}..{b2}]->[{oa2}..{ob2}]"
                ));
            }
        }
    }
    Ok(())
}

fn check_boundary_monotonicity_control() -> CheckRecord {
    let mut failures = Vec::new();
    for (idx, sample) in MULTISCRIPT_SAMPLES.iter().enumerate() {
        if let Err(e) = verify_char_span_monotonicity(sample, &strip_invisibles(sample)) {
            failures.push(format!("strip_invisibles[{idx}]: {e}"));
        }
        if let Err(e) = verify_char_span_monotonicity(sample, &normalize_for_match(sample)) {
            failures.push(format!("normalize_for_match[{idx}]: {e}"));
        }
        if let Err(e) = verify_orthography_monotonicity(sample, &[]) {
            failures.push(format!("orthography[{idx}]: {e}"));
        }
    }
    let locked_sample = "Cлoвo @P1 İ\u{00a0}Cл\u{200b}oвo 🟢";
    if let Some(at) = locked_sample.find("@P1") {
        let lock_span = at..at + 3;
        if let Err(e) =
            verify_orthography_monotonicity(locked_sample, std::slice::from_ref(&lock_span))
        {
            failures.push(format!("orthography_locked: {e}"));
        }
    }
    CheckRecord::from_failures(
        "rust.6a.utf8_boundary_monotonicity_scripts_nbsp_cf",
        "6A",
        "utf8_normalization",
        CheckKind::Control,
        CheckStatus::Pass,
        failures,
    )
}

fn check_map_span_invalid_bounds() -> CheckRecord {
    let mut failures = Vec::new();
    let sample = "а漢字🟢";
    let stripped = strip_invisibles(sample);
    for (label, a, b) in [
        ("mid_2byte_end", 0usize, 1usize),
        ("mid_2byte_start", 1, 2),
        ("mid_3byte_end", 2, 4),
        ("mid_4byte_end", 5, 7),
        ("oob_end", 0, stripped.text.len() + 10),
        ("oob_both", stripped.text.len() + 1, stripped.text.len() + 5),
    ] {
        if let Some(got) = stripped.map_span(a, b) {
            failures.push(format!("map_span({a},{b}) [{label}] accepted invalid range -> {got:?}"));
        }
    }
    CheckRecord::from_failures(
        "rust.6a.map_span_rejects_invalid_utf8_and_oob",
        "6A",
        "utf8_normalization",
        CheckKind::Invariant,
        CheckStatus::Fail,
        failures,
    )
}

fn build_nbsp_cf_session() -> std::result::Result<(RuPiiSession, AuditDay), String> {
    let mut builder = SessionDictionaryBuilder::new();
    builder
        .add_person(RuEntityKind::EmployeeName, "Иванов Иван Иванович")
        .map_err(|e| e.to_string())?;
    let dict = builder.build().map_err(|e| e.to_string())?;
    let vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([0x6D; 32]));
    let day = AuditDay::from_ymd(2026, 12, 26).map_err(|e| e.to_string())?;
    Ok((RuPiiSession::new(vault, dict), day))
}

fn check_nbsp_cf_orthography(failures: &mut Vec<String>) {
    for (label, cf) in [("lrm", '\u{200e}'), ("rlm", '\u{200f}'), ("rlo", '\u{202e}'), ("alm", '\u{061c}')] {
        let word = format!("Cл{cf}oвo");
        match normalize(&word, &[]) {
            Ok(view) if view.text() == "Слово" => {}
            Ok(view) => failures.push(format!(
                "orthography[{label}]: expected \"Слово\", got len={} with Cf preserved",
                view.text().len()
            )),
            Err(e) => failures.push(format!("orthography[{label}]: err {e}")),
        }
    }
}

fn check_nbsp_cf_detection_monotonicity() -> CheckRecord {
    let (mut session, day) = match build_nbsp_cf_session() {
        Ok(pair) => pair,
        Err(e) => {
            return CheckRecord::from_error(
                "rust.6a.nbsp_cf_scripts_detection_monotonicity",
                "6A",
                "utf8_normalization",
                CheckKind::Invariant,
                CheckStatus::Fail,
                e,
            );
        }
    };
    let mut failures = Vec::new();
    let cases = [
        ("nbsp_passport", "İ 漢字 Паспорт 45\u{00a0}09\u{00a0}123456 🟢", "123456"),
        ("nbsp_snils", "СНИЛС 001-001-999\u{00a0}65 🟢", "001-001-999"),
        ("nbsp_dict_fio", "İ 漢字 Иванов\u{00a0}Иван\u{00a0}Иванович 🟢", "Иванов"),
        ("cf_lrm_inn", "ИНН 7712\u{200e}345671", "7712"),
        ("cf_rlo_inn", "ИНН 7712\u{202e}345671", "345671"),
        ("cf_alm_dict_fio", "Ив\u{061c}анов Иван Иванович", "анов"),
        ("cf_lri_dict_fio", "Ив\u{2066}анов Иван Иванович", "Иванович"),
    ];
    for (label, input, raw_leak_marker) in cases {
        match session.pseudonymize_for_cloud(input, 1000, day) {
            Ok(out) => {
                if out.replacements == 0 || out.text.contains(raw_leak_marker) {
                    failures.push(format!(
                        "{label}: PII escaped normalization (replacements={})",
                        out.replacements
                    ));
                }
            }
            Err(e) => failures.push(format!("{label}: session error: {e}")),
        }
    }
    check_nbsp_cf_orthography(&mut failures);

    CheckRecord::from_failures(
        "rust.6a.nbsp_cf_scripts_detection_monotonicity",
        "6A",
        "utf8_normalization",
        CheckKind::Invariant,
        CheckStatus::Fail,
        failures,
    )
}

pub(super) fn run_checks() -> Vec<CheckRecord> {
    vec![
        check_boundary_monotonicity_control(),
        check_map_span_invalid_bounds(),
        check_nbsp_cf_detection_monotonicity(),
    ]
}

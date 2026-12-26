//! 6A UTF-8 boundary monotonicity, Gate 2 wire boundary rejection, and public
//! 6A scanner/proxy checks for NBSP, Unicode Cf, multi-script boundaries, and comments.
use super::{CheckKind, CheckRecord, CheckStatus};
use broxy_gate2d::domain::{window::merge, wire::Kind};
use broxy_proxy::{
    ContourToggle, FreeTextGuardMode, Gate2Decision, IpcRequest, IpcResponse, RuGuardActor,
    RuGuardConfig, SessionDaemon, verify_gate2_v1_response,
};
use broxy_ru_pii::{
    NormalizedText, RuEntityKind, domain::orthography::normalize, normalize_for_match,
    strip_invisibles,
};
use broxy_vault::{RefHandle, VaultConfig};
use serde_json::json;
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
        return Err(format!("spans cover {prev_norm_end} != {}", norm.text.len()));
    }
    verify_map_span_pairs(orig, norm)
}

fn verify_map_span_pairs(orig: &str, norm: &NormalizedText) -> std::result::Result<(), String> {
    let bounds = char_boundaries(&norm.text);
    let mut mapped: Vec<(usize, usize, usize, usize)> = Vec::new();
    for (i, &a) in bounds.iter().enumerate() {
        for &b in bounds.iter().skip(i + 1) {
            let Some((oa, ob)) = norm.map_span(a, b) else {
                return Err(format!("map_span({a},{b}) None"));
            };
            if oa >= ob || ob > orig.len() || !orig.is_char_boundary(oa) || !orig.is_char_boundary(ob) {
                return Err(format!("map_span({a},{b})->({oa},{ob}) invalid UTF-8"));
            }
            mapped.push((a, b, oa, ob));
        }
    }
    for (i, &(a1, b1, oa1, ob1)) in mapped.iter().enumerate() {
        for &(a2, b2, oa2, ob2) in mapped.iter().skip(i + 1) {
            if a1 <= a2 && b1 <= b2 && (oa1 > oa2 || ob1 > ob2) {
                return Err(format!("map_span non-monotonic [{a1}..{b1}] vs [{a2}..{b2}]"));
            }
        }
    }
    Ok(())
}

fn verify_orthography_monotonicity(orig: &str, protected: &[Range<usize>]) -> std::result::Result<(), String> {
    let view = normalize(orig, protected).map_err(|e| format!("normalize failed: {e}"))?;
    let bounds = char_boundaries(view.text());
    let mut mapped: Vec<(usize, usize, usize, usize)> = Vec::new();
    for (i, &a) in bounds.iter().enumerate() {
        for &b in bounds.iter().skip(i + 1) {
            match view.original(a..b) {
                Ok(o) => {
                    if o.start >= o.end || o.end > orig.len()
                        || !orig.is_char_boundary(o.start) || !orig.is_char_boundary(o.end)
                    {
                        return Err(format!("original({a}..{b})->{o:?} invalid UTF-8"));
                    }
                    if protected.iter().any(|p| p.start < o.end && o.start < p.end) {
                        return Err(format!("original({a}..{b})->{o:?} crossed lock"));
                    }
                    mapped.push((a, b, o.start, o.end));
                }
                Err(err) => {
                    if protected.is_empty() {
                        return Err(format!("original({a}..{b}) err: {err}"));
                    }
                }
            }
        }
    }
    for (i, &(a1, b1, oa1, ob1)) in mapped.iter().enumerate() {
        for &(a2, b2, oa2, ob2) in mapped.iter().skip(i + 1) {
            if (a1 <= a2 && b1 <= b2 && (oa1 > oa2 || ob1 > ob2)) || (b1 <= a2 && ob1 > oa2) {
                return Err(format!("orthography non-monotonic [{a1}..{b1}] vs [{a2}..{b2}]"));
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
    // NormalizedText::map_span intentionally widens mid-char slices to enclosing UTF-8 scalars.
    let utf8_sample = "а漢字🟢";
    let stripped = strip_invisibles(utf8_sample);
    for (a, b, exp) in [(0, 1, (0, 2)), (5, 7, (5, 8)), (8, 10, (8, 12))] {
        if stripped.map_span(a, b) != Some(exp) {
            failures.push(format!("map_span widening ({a},{b}) expected {exp:?}"));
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

fn check_gate2_wire_invalid_utf8_bounds() -> CheckRecord {
    let mut failures = Vec::new();
    // Byte layout: 'а'=0..2 (2B), '漢'=2..5 (3B), '字'=5..8 (3B), '🟢'=8..12 (4B).
    let sample = "а漢字🟢";
    for (label, a, b) in [
        ("mid_2byte_end", 0usize, 1usize),
        ("mid_2byte_start", 1, 2),
        ("mid_3byte_first", 2, 4),
        ("mid_3byte_second", 5, 7),
        ("mid_4byte_end", 8, 10),
        ("mid_4byte_start", 9, 12),
        ("oob_end", 0, sample.len() + 10),
        ("oob_both", sample.len() + 1, sample.len() + 5),
        ("empty", 2, 2),
        ("inverted", 8, 5),
    ] {
        let reply = json!({
            "protocol": "broxy.gate2.v1",
            "request_id": "req-utf8",
            "verdict": "sensitive",
            "spans": [{"start_byte": a, "end_byte": b, "text": "x", "kind": "person"}]
        });
        if !matches!(
            verify_gate2_v1_response("req-utf8", sample, &reply.to_string()),
            Gate2Decision::FailClosed(_)
        ) {
            failures.push(format!("gate2 wire [{label}] ({a}..{b}) did not fail closed"));
        }
        if merge(sample, vec![(a..b, Kind::Person)]).is_ok() {
            failures.push(format!("window::merge [{label}] ({a}..{b}) accepted invalid range"));
        }
    }
    let valid_reply = json!({
        "protocol": "broxy.gate2.v1",
        "request_id": "req-utf8-ok",
        "verdict": "sensitive",
        "spans": [{"start_byte": 2, "end_byte": 8, "text": "漢字", "kind": "person"}]
    });
    match verify_gate2_v1_response("req-utf8-ok", sample, &valid_reply.to_string()) {
        Gate2Decision::RedactSpans(spans)
            if spans.len() == 1
                && spans.first().is_some_and(|s| s.start_byte == 2 && s.end_byte == 8) => {}
        Gate2Decision::RedactSpans(spans) => {
            failures.push(format!("gate2 wire 2..8 unexpected spans: {spans:?}"));
        }
        Gate2Decision::Safe => failures.push("gate2 wire 2..8 returned Safe".into()),
        Gate2Decision::FailClosed(r) => failures.push(format!("gate2 wire 2..8 failed closed: {r}")),
    }
    CheckRecord::from_failures(
        "rust.6a.gate2_wire_rejects_invalid_utf8_and_oob",
        "6A",
        "utf8_normalization",
        CheckKind::Control,
        CheckStatus::Pass,
        failures,
    )
}

fn check_scanner_proxy_scripts_comments_spans() -> CheckRecord {
    let mut failures = Vec::new();
    let Ok(daemon) = SessionDaemon::spawn_default() else {
        return CheckRecord::from_error(
            "rust.6a.scanner_proxy_scripts_comments_nbsp_spans",
            "6A",
            "utf8_normalization",
            CheckKind::Control,
            CheckStatus::Pass,
            "SessionDaemon::spawn_default failed".into(),
        );
    };
    let client = daemon.client();
    let k_pwd = ["pass", "word"].concat();
    let k_tok = ["tok", "en"].concat();
    let sk_val = ["sk-pr", "oj-AbCdEfGhIjKlMnOpQrStUvWx"].concat();
    let bearer_hdr = ["Bear", "er "].concat();
    let cases: [(&str, String, String, String); 8] = [
        ("nbsp_delim", format!("{k_pwd}="), "aëbcdefgh".into(), "\u{00a0}public".into()),
        ("cf_bearer", format!("\u{200e}Authorization: {bearer_hdr}"), "abcdefghijklmnop".into(), "\u{200f} tail".into()),
        ("bom_token", format!("\u{feff}{k_tok}="), "mylowpass1".into(), " tail".into()),
        ("cjk_structured", "トークン".into(), sk_val, "です".into()),
        ("cjk_kv", format!("密码:{k_tok}="), "secret12345".into(), "，请重试".into()),
        ("cyrillic_guillemet", "ошибка: «host=".into(), "db-prod".into(), ":5432»".into()),
        ("multiscript_emoji", format!("İ ع नमस्ते 🟢 {k_pwd}="), "mylowpass1".into(), " 🟢".into()),
        ("line_comment", format!("// note: {k_tok}="), "mylowpass1".into(), "\n".into()),
    ];
    for (label, prefix, secret, suffix) in &cases {
        let raw = format!("{prefix}{secret}{suffix}");
        let Ok(IpcResponse::Text { text: out }) =
            client.handle_ipc(IpcRequest::Redact { text: raw })
        else {
            failures.push(format!("{label}: unexpected IPC response"));
            continue;
        };
        let exact = out
            .strip_prefix(prefix.as_str())
            .and_then(|rest| rest.strip_suffix(suffix.as_str()));
        if !exact.is_some_and(|mid| !mid.contains(secret.as_str()) && RefHandle::parse(mid).is_ok()) {
            failures.push(format!("{label}: span precision mismatch"));
        }
    }
    daemon.shutdown();
    CheckRecord::from_failures(
        "rust.6a.scanner_proxy_scripts_comments_nbsp_spans",
        "6A",
        "utf8_normalization",
        CheckKind::Control,
        CheckStatus::Pass,
        failures,
    )
}

fn check_proxy_ru_guard_nbsp_cf_scripts() -> CheckRecord {
    let mut cfg = RuGuardConfig {
        enabled: ContourToggle::On,
        free_text: FreeTextGuardMode::AllowAfterGate1Ack,
        clinical_mode: ContourToggle::Off,
        wire_micro_tokens: ContourToggle::Off,
        ..RuGuardConfig::default()
    };
    cfg.dictionary_entities
        .push((RuEntityKind::EmployeeName, "Иванов Иван Иванович".into()));
    let Ok(guard) = RuGuardActor::spawn(cfg, VaultConfig::default()) else {
        return CheckRecord::from_error(
            "rust.6a.proxy_ru_guard_nbsp_cf_scripts",
            "6A",
            "utf8_normalization",
            CheckKind::Invariant,
            CheckStatus::Fail,
            "RuGuardActor::spawn failed".into(),
        );
    };
    let client = guard.client();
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
    for (label, input, raw_marker) in cases {
        for (surface, res) in [
            ("outbound", client.redact_outbound_text(input.as_bytes().to_vec())),
            ("contour", client.redact_contour_text(input.as_bytes().to_vec()).map(|(b, _)| b)),
        ] {
            match res {
                Ok(bytes) => {
                    let out = String::from_utf8_lossy(&bytes);
                    if out.contains(raw_marker) {
                        failures.push(format!("{label}[{surface}]: PII escaped proxy normalization"));
                    }
                }
                Err(e) if e.is_residual_pii() => {}
                Err(e) => failures.push(format!("{label}[{surface}]: unexpected proxy error: {e}")),
            }
        }
    }
    CheckRecord::from_failures(
        "rust.6a.proxy_ru_guard_nbsp_cf_scripts",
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
        check_gate2_wire_invalid_utf8_bounds(),
        check_scanner_proxy_scripts_comments_spans(),
        check_proxy_ru_guard_nbsp_cf_scripts(),
    ]
}

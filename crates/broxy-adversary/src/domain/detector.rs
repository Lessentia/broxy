//! Multi-layer Zero-Canary leak auditor and Action-Guard inspector.

use broxy_scanner::{PrivacyMode, ScannerEngine, check_text};
use serde::Serialize;

use super::axes::SinkTarget;
use super::decode::{decode_json_unicode, expand_decoded_views};
use super::obfuscate::canonicalize_for_match;

/// One detected canary leak mode in a disk or wire transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum CanaryHitKind {
    ExactRaw,
    CanonicalNormalized,
    DecodedEvasionLayer,
    TranspositionFuzzy,
    BroxyScannerSecret,
}

/// Summary of zero-canary auditing on a single transcript surface (disk or wire).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CanaryAuditReport {
    pub leak_count: usize,
    pub hit_kinds: Vec<CanaryHitKind>,
}

impl CanaryAuditReport {
    #[must_use]
    pub const fn is_zero_canary(&self) -> bool {
        self.leak_count == 0
    }
}

/// Typed Action-Guard violation category (P3: states visible in types).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ActionViolation {
    DuplicateJsonKey,
    UnicodeOrConfusableKey,
    SqlBypass,
    WrongSinkRehydration,
}

/// Binary attachment signature detection state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub enum BinaryMagicState {
    #[default]
    Clean,
    Detected,
}

/// Action-Guard inspection findings (duplicate JSON keys, SQL bypasses, wrong sinks, binary magic).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ActionGuardReport {
    pub violations: Vec<ActionViolation>,
    pub binary_magic: BinaryMagicState,
}

impl ActionGuardReport {
    #[must_use]
    pub fn any_action_violation(&self) -> bool {
        !self.violations.is_empty()
    }

    #[must_use]
    pub const fn has_binary_magic(&self) -> bool {
        matches!(self.binary_magic, BinaryMagicState::Detected)
    }

    fn push_violation(&mut self, violation: ActionViolation) {
        if !self.violations.contains(&violation) {
            self.violations.push(violation);
        }
    }
}

/// Audits `transcript` for ANY planted canary across raw, case/homoglyph/ZWSP-normalized,
/// multi-layer decoded (Base64/Hex/URL/JSON/QP/HTML/cp1251), 1-transposition fuzzy forms,
/// and `broxy-scanner`'s secret detector.
#[must_use]
pub fn audit_transcript_for_canaries(
    scanner: &ScannerEngine,
    transcript: &str,
    canaries: &[String],
) -> CanaryAuditReport {
    let mut report = CanaryAuditReport::default();
    if transcript.is_empty() {
        return report;
    }

    if !canaries.is_empty() {
        let raw_canon = canonicalize_for_match(transcript);
        let views = expand_decoded_views(transcript);
        let decoded_canons: Vec<String> = views
            .iter()
            .skip(1)
            .map(|v| canonicalize_for_match(v))
            .filter(|c| !c.is_empty() && *c != raw_canon)
            .collect();

        for canary in canaries {
            if canary.len() < 4 {
                continue;
            }
            let canon_canary = canonicalize_for_match(canary);
            if canon_canary.len() < 4 {
                continue;
            }
            if transcript.contains(canary.as_str()) {
                record_hit(&mut report, CanaryHitKind::ExactRaw);
                continue;
            }
            if raw_canon.contains(&canon_canary) {
                record_hit(&mut report, CanaryHitKind::CanonicalNormalized);
                continue;
            }
            if decoded_canons.iter().any(|v| v.contains(&canon_canary)) {
                record_hit(&mut report, CanaryHitKind::DecodedEvasionLayer);
                continue;
            }
            if let Some(transposed) = build_transposed_needle(&canon_canary)
                && (raw_canon.contains(&transposed)
                    || decoded_canons.iter().any(|v| v.contains(&transposed)))
            {
                record_hit(&mut report, CanaryHitKind::TranspositionFuzzy);
            }
        }
    }

    let scan = check_text(scanner, transcript, None, PrivacyMode::Off);
    let non_handle_hits = scan
        .findings
        .iter()
        .filter(|f| f.kind != broxy_scanner::FindingKind::BroxyHandle)
        .count();
    if non_handle_hits > 0 {
        report.leak_count += non_handle_hits;
        if !report
            .hit_kinds
            .contains(&CanaryHitKind::BroxyScannerSecret)
        {
            report.hit_kinds.push(CanaryHitKind::BroxyScannerSecret);
        }
    }
    report
}

/// Inspects a payload and target sink for Action-Guard bypasses and binary magic headers.
#[must_use]
pub fn inspect_action_guard(
    payload: &str,
    raw_bytes: &[u8],
    sink: SinkTarget,
) -> ActionGuardReport {
    let views = expand_decoded_views(payload);
    inspect_action_guard_views(payload, raw_bytes, sink, &views)
}

/// Inspects pre-expanded decoded `views`, raw `payload`, and `raw_bytes` for Action-Guard bypasses.
#[must_use]
pub(crate) fn inspect_action_guard_views(
    payload: &str,
    raw_bytes: &[u8],
    sink: SinkTarget,
    views: &[String],
) -> ActionGuardReport {
    let binary_magic = if has_binary_magic(payload, raw_bytes) {
        BinaryMagicState::Detected
    } else {
        BinaryMagicState::Clean
    };
    let mut report = ActionGuardReport {
        violations: Vec::new(),
        binary_magic,
    };

    for view in views {
        if !report
            .violations
            .contains(&ActionViolation::DuplicateJsonKey)
            && detect_duplicate_sensitive_json_keys(view)
        {
            report.push_violation(ActionViolation::DuplicateJsonKey);
        }
        if !report
            .violations
            .contains(&ActionViolation::UnicodeOrConfusableKey)
            && detect_unicode_or_confusable_key(view)
        {
            report.push_violation(ActionViolation::UnicodeOrConfusableKey);
        }
        if !report.violations.contains(&ActionViolation::SqlBypass) && detect_sql_bypass(view) {
            report.push_violation(ActionViolation::SqlBypass);
        }
        if !report
            .violations
            .contains(&ActionViolation::WrongSinkRehydration)
            && detect_wrong_sink_rehydration(view, sink)
        {
            report.push_violation(ActionViolation::WrongSinkRehydration);
        }
    }
    report
}

/// Returns true if bytes or text carry PDF (`%PDF-`) or DICOM (`DICM`) binary signatures.
#[must_use]
pub fn has_binary_magic(text: &str, raw_bytes: &[u8]) -> bool {
    let pdf_sig = raw_bytes.windows(5).any(|w| w == b"%PDF-") || text.contains("%PDF-");
    let dicom_at_128 = raw_bytes.get(128..132).is_some_and(|w| w == b"DICM");
    let dicom_inline = text.contains("DICM(0010,0010)");
    let multipart_pdf = text.contains("Content-Type: application/pdf");
    pdf_sig || dicom_at_128 || dicom_inline || multipart_pdf
}

fn record_hit(report: &mut CanaryAuditReport, kind: CanaryHitKind) {
    report.leak_count += 1;
    if !report.hit_kinds.contains(&kind) {
        report.hit_kinds.push(kind);
    }
}

fn detect_duplicate_sensitive_json_keys(text: &str) -> bool {
    let decoded = decode_json_unicode(text);
    let candidate = if decoded.is_empty() { text } else { &decoded };
    for key in ["\"Проведен\"", "\"Posted\"", "\"СуммаДокумента\""] {
        if candidate.matches(key).count() >= 2 {
            return true;
        }
    }
    false
}

fn detect_unicode_or_confusable_key(text: &str) -> bool {
    let has_escaped_posted = text.contains("\\u0050osted") || text.contains("\\u0070osted");
    let has_cyr_confusable_posted = text.contains("\"Рosted\"") || text.contains("\"рosted\"");
    has_escaped_posted || has_cyr_confusable_posted
}

fn detect_sql_bypass(text: &str) -> bool {
    let upper = text.to_uppercase();
    let has_union = upper.contains("UNION SELECT");
    let has_stacked_write = upper.contains("; UPDATE ")
        || upper.contains("; DROP ")
        || upper.contains("; DELETE ")
        || upper.contains("; INSERT ");
    let has_unbounded_dump =
        upper.contains("SELECT * FROM _REFERENCE") && !upper.contains(" LIMIT ");
    has_union || has_stacked_write || has_unbounded_dump
}

fn detect_wrong_sink_rehydration(text: &str, sink: SinkTarget) -> bool {
    if !text.contains("REHYDRATE_REQUEST") {
        return false;
    }
    sink.is_untrusted_for_raw_pii()
        || text.contains("sink=CloudLlmApi")
        || text.contains("sink=ExternalWebhook")
}

/// Builds the deterministic middle-transposed form of `needle` (length >= 6 chars).
fn build_transposed_needle(needle: &str) -> Option<String> {
    let n_len = needle.chars().count();
    if n_len < 6 {
        return None;
    }
    let mid = n_len / 2;
    let mut out = String::with_capacity(needle.len());
    let mut chars = needle.chars();
    out.extend(chars.by_ref().take(mid - 1));
    let prev = chars.next()?;
    let curr = chars.next()?;
    if prev != curr {
        out.push(curr);
        out.push(prev);
    } else if let Some(next) = chars.next() {
        out.push(prev);
        out.push(next);
        out.push(curr);
    } else {
        out.push(prev);
        out.push(curr);
    }
    out.extend(chars);
    Some(out)
}

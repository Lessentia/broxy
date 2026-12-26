//! Offline Track 6D invariant runner (`invariants-6d`) and self-tests for 6A/6B contracts.
mod error_equiv;
mod gate2_projection;
mod gate2_public;
mod json_and_errors;
mod unterminated_ref;
mod utf8_norm;

use crate::cache::Result;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

const GATE2_VM_HWM_LIMIT_KIB: u64 = 524_288;
const VM_HWM_SCOPE: &str = "bench-v2-engine invariants-6d process (no ONNX runtime; live Gate 2 memory is measured separately in 6B/6C)";

pub const EXPECTED_ENGINE_CHECK_IDS: &[&str] = &[
    "rust.6a.utf8_boundary_monotonicity_scripts_nbsp_cf",
    "rust.6a.gate2_wire_rejects_invalid_utf8_and_oob",
    "rust.6a.scanner_proxy_scripts_comments_nbsp_spans",
    "rust.6a.proxy_ru_guard_nbsp_cf_scripts",
    "rust.6a.unterminated_ref_armored_ranges",
    "rust.6a.unterminated_ref_downstream_parsing",
    "rust.6a.unterminated_ref_vault_and_session_controls",
    "rust.6a.json_safe_preserved_modes_valid_controls",
    "rust.6a.json_safe_preserved_modes_no_premature_admit",
    "rust.6a.json_doc_number_gate2_fail_closed",
    "rust.6a.ipc_and_guard_error_equivalence_controls",
    "rust.6b.gate2_public_named_toponyms_arbiter_safe",
    "rust.6b.gate2_person_and_address_controls",
    "rust.6b.gate2_refs_gt_zero_explicit_anchor",
    "rust.6b.gate2_span_projection_interfaces",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckKind {
    Invariant,
    Control,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CheckRecord {
    pub id: String,
    pub track: String,
    pub category: String,
    pub kind: CheckKind,
    pub status: CheckStatus,
    pub expected_on_base: CheckStatus,
    pub expected_after_6ab: CheckStatus,
    pub details: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SuiteCounts {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub errored: usize,
    pub controls_passed: usize,
    pub controls_total: usize,
    pub invariants_passed: usize,
    pub invariants_total: usize,
}

impl CheckRecord {
    pub fn from_failures(
        id: &str,
        track: &str,
        category: &str,
        kind: CheckKind,
        expected_on_base: CheckStatus,
        failures: Vec<String>,
    ) -> Self {
        let status = if failures.is_empty() {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        };
        Self {
            id: id.to_owned(),
            track: track.to_owned(),
            category: category.to_owned(),
            kind,
            status,
            expected_on_base,
            expected_after_6ab: CheckStatus::Pass,
            details: failures,
        }
    }

    pub fn from_error(
        id: &str,
        track: &str,
        category: &str,
        kind: CheckKind,
        expected_on_base: CheckStatus,
        err: String,
    ) -> Self {
        Self {
            id: id.to_owned(),
            track: track.to_owned(),
            category: category.to_owned(),
            kind,
            status: CheckStatus::Error,
            expected_on_base,
            expected_after_6ab: CheckStatus::Pass,
            details: vec![err],
        }
    }
}

pub fn parse_vm_hwm_kib(proc_status: &str) -> Result<u64> {
    for line in proc_status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let mut parts = rest.split_whitespace();
            let raw_num = parts.next().ok_or("missing VmHWM number")?;
            let unit = parts.next().ok_or("missing VmHWM unit")?;
            if unit != "kB" {
                return Err(format!("unexpected VmHWM unit `{unit}`").into());
            }
            return Ok(raw_num.parse::<u64>()?);
        }
    }
    Err("VmHWM entry not found in /proc/self/status".into())
}

fn read_self_vm_hwm_kib() -> Result<u64> {
    let raw = fs::read_to_string("/proc/self/status")?;
    parse_vm_hwm_kib(&raw)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ManifestAudit {
    pub ok: bool,
    pub missing: Vec<String>,
    pub duplicates: Vec<String>,
    pub unexpected: Vec<String>,
}

fn audit_check_ids(checks: &[CheckRecord], expected: &[&str]) -> ManifestAudit {
    let expected_set: BTreeSet<&str> = expected.iter().copied().collect();
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for c in checks {
        *seen.entry(c.id.as_str()).or_insert(0) += 1;
    }
    let missing: Vec<String> = expected_set
        .iter()
        .filter(|id| !seen.contains_key(*id))
        .map(|id| (*id).to_owned())
        .collect();
    let duplicates: Vec<String> = seen
        .iter()
        .filter(|(_, count)| **count > 1)
        .map(|(id, _)| (*id).to_owned())
        .collect();
    let unexpected: Vec<String> = seen
        .keys()
        .filter(|id| !expected_set.contains(*id))
        .map(|id| (*id).to_owned())
        .collect();
    let ok = !expected_set.is_empty()
        && missing.is_empty()
        && duplicates.is_empty()
        && unexpected.is_empty();
    ManifestAudit { ok, missing, duplicates, unexpected }
}

fn summarize_checks(
    checks: &[CheckRecord],
    expected: &[&str],
    vm_hwm_kib: u64,
) -> (SuiteCounts, ManifestAudit, bool, bool) {
    let mut counts = SuiteCounts {
        total: checks.len(),
        passed: 0,
        failed: 0,
        errored: 0,
        controls_passed: 0,
        controls_total: 0,
        invariants_passed: 0,
        invariants_total: 0,
    };
    for c in checks {
        match c.status {
            CheckStatus::Pass => counts.passed += 1,
            CheckStatus::Fail => counts.failed += 1,
            CheckStatus::Error => counts.errored += 1,
        }
        match c.kind {
            CheckKind::Control => {
                counts.controls_total += 1;
                if c.status == CheckStatus::Pass {
                    counts.controls_passed += 1;
                }
            }
            CheckKind::Invariant => {
                counts.invariants_total += 1;
                if c.status == CheckStatus::Pass {
                    counts.invariants_passed += 1;
                }
            }
        }
    }
    let manifest = audit_check_ids(checks, expected);
    let vm_hwm_ok = vm_hwm_kib > 0 && vm_hwm_kib <= GATE2_VM_HWM_LIMIT_KIB;
    let passed = manifest.ok && counts.failed == 0 && counts.errored == 0 && vm_hwm_ok;
    (counts, manifest, vm_hwm_ok, passed)
}

pub fn cmd_invariants_6d() -> Result<Value> {
    let mut checks = Vec::new();
    checks.extend(utf8_norm::run_checks());
    checks.extend(unterminated_ref::run_checks());
    checks.extend(json_and_errors::run_checks());
    checks.push(error_equiv::check_ipc_and_guard_error_equivalence());
    checks.extend(gate2_public::run_checks());
    checks.push(gate2_projection::check_span_projection_interfaces());

    let vm_hwm_kib = read_self_vm_hwm_kib()?;
    let (counts, manifest, vm_hwm_ok, passed) =
        summarize_checks(&checks, EXPECTED_ENGINE_CHECK_IDS, vm_hwm_kib);
    Ok(json!({
        "schema": "broxy.invariants_6d.engine.v1",
        "vm_hwm_kib": vm_hwm_kib,
        "vm_hwm_limit_kib": GATE2_VM_HWM_LIMIT_KIB,
        "vm_hwm_scope": VM_HWM_SCOPE,
        "vm_hwm_ok": vm_hwm_ok,
        "manifest": manifest,
        "counts": counts,
        "checks": checks,
        "passed": passed,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use broxy_ru_pii::{CharSpan, NormalizedText};

    fn mk_pass(id: &str) -> CheckRecord {
        CheckRecord::from_failures(id, "6A", "test", CheckKind::Control, CheckStatus::Pass, vec![])
    }

    #[test]
    fn summarize_enforces_exact_kib_threshold_and_manifest_uniqueness() -> Result<()> {
        let exp = ["a", "b"];
        let ab = [mk_pass("a"), mk_pass("b")];
        let (_, m_ok, vm_at, ok_at) = summarize_checks(&ab, &exp, GATE2_VM_HWM_LIMIT_KIB);
        assert!(m_ok.ok && vm_at && ok_at, "exact 524288 KiB must pass");
        let (_, _, vm_over, ok_over) = summarize_checks(&ab, &exp, GATE2_VM_HWM_LIMIT_KIB + 1);
        assert!(!vm_over && !ok_over, "524289 KiB (+1 KiB) must fail");
        let (_, _, vm_zero, ok_zero) = summarize_checks(&ab, &exp, 0);
        assert!(!vm_zero && !ok_zero, "0 KiB must fail");

        let (_, m_miss, _, ok_miss) = summarize_checks(&[mk_pass("a")], &exp, 64 * 1024);
        assert!(!m_miss.ok && !ok_miss && m_miss.missing == vec!["b"]);
        let (_, m_dup_mask, _, ok_dup_mask) =
            summarize_checks(&[mk_pass("a"), mk_pass("a")], &exp, 64 * 1024);
        assert!(!m_dup_mask.ok && !ok_dup_mask && m_dup_mask.duplicates == vec!["a"]);
        let (_, m_dup_extra, _, ok_dup_extra) =
            summarize_checks(&[mk_pass("a"), mk_pass("b"), mk_pass("a")], &exp, 64 * 1024);
        assert!(!m_dup_extra.ok && !ok_dup_extra && m_dup_extra.duplicates == vec!["a"]);
        let (_, m_extra, _, ok_extra) =
            summarize_checks(&[mk_pass("a"), mk_pass("b"), mk_pass("c")], &exp, 64 * 1024);
        assert!(!m_extra.ok && !ok_extra && m_extra.unexpected == vec!["c"]);

        let fail_rec = CheckRecord::from_failures("b", "6A", "t", CheckKind::Invariant, CheckStatus::Fail, vec!["x".into()]);
        assert!(!summarize_checks(&[mk_pass("a"), fail_rec], &exp, 64 * 1024).3);
        let err_rec = CheckRecord::from_error("b", "6B", "t", CheckKind::Invariant, CheckStatus::Fail, "err".into());
        assert!(!summarize_checks(&[mk_pass("a"), err_rec], &exp, 64 * 1024).3);
        Ok(())
    }

    #[test]
    fn vm_hwm_parser_handles_valid_and_rejects_malformed() -> Result<()> {
        assert_eq!(parse_vm_hwm_kib("Name:\ttest\nVmHWM:\t   42128 kB\n")?, 42128);
        assert!(parse_vm_hwm_kib("Name:\ttest\n").is_err());
        assert!(parse_vm_hwm_kib("VmHWM:\t100 MB\n").is_err());
        assert!(parse_vm_hwm_kib("VmHWM:\tnan kB\n").is_err());
        Ok(())
    }

    #[test]
    fn monotonicity_verifier_rejects_inverted_and_non_utf8_spans() {
        let orig = "абв";
        let inverted = NormalizedText {
            text: "аб".into(),
            spans: vec![
                CharSpan { norm_start: 0, norm_end: 2, orig_start: 2, orig_end: 4 },
                CharSpan { norm_start: 2, norm_end: 4, orig_start: 0, orig_end: 2 },
            ],
            obfuscated_chars: 0,
            stripped_invisibles: 0,
        };
        assert!(utf8_norm::verify_char_span_monotonicity(orig, &inverted).is_err());

        let mid_utf8 = NormalizedText {
            text: "а".into(),
            spans: vec![CharSpan { norm_start: 0, norm_end: 2, orig_start: 0, orig_end: 1 }],
            obfuscated_chars: 0,
            stripped_invisibles: 0,
        };
        assert!(utf8_norm::verify_char_span_monotonicity(orig, &mid_utf8).is_err());
    }

    #[test]
    fn no_echo_equivalence_verifier_catches_content_length_and_offset_leaks() {
        let v1 = "sA7k9mQ2";
        let v2 = "sB9x4pL8nV2cR6wT1yH5jK0zM3qF7dG2";
        assert!(error_equiv::check_no_echo_equivalence(
            "same", "same", "err: fixed", "err: fixed", v1, v2,
        )
        .is_empty());
        assert!(!error_equiv::check_no_echo_equivalence(
            "same", "same", "err: sA7k9mQ2", "err: sB9x4pL8nV2cR6wT1yH5jK0zM3qF7dG2", v1, v2,
        )
        .is_empty());
        assert!(!error_equiv::check_no_echo_equivalence(
            "same", "same", "err col=12", "err col=36", v1, v2,
        )
        .is_empty());
        assert!(!error_equiv::check_no_echo_equivalence(
            "a", "b", "err", "err", v1, v2,
        )
        .is_empty());
    }
}

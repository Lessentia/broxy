//! 6A JSON `SafePreserved` across symmetric surfaces (Contour & Outbound) × all 3 policies
//! (`StrictDrop`, `AllowAfterGate1Ack`, `Gate2UnixSocket`) for `module_name` and `НомерДокумента`
//! without premature admission, executing all 30 matrix cells without early returns.
use super::{CheckKind, CheckRecord, CheckStatus};
use broxy_proxy::{
    BLOCKED_GATE2_MARKER, ContourToggle, DROPPED_FREE_TEXT_MARKER, FreeTextGuardMode, ProxyError,
    RuGuardActor, RuGuardConfig,
};
use broxy_ru_pii::RuEntityKind;
use broxy_vault::VaultConfig;
use serde_json::{Value, json};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug)]
enum SurfaceKind { Contour, Outbound }

#[derive(Clone, Copy, Debug)]
enum PolicyKind { StrictDrop, AllowGate1Ack, Gate2FailClosed }

#[derive(Clone, Copy, Debug)]
struct ModeSpec { surface: SurfaceKind, policy: PolicyKind, label: &'static str }

#[derive(Clone, Copy, Debug)]
struct FieldCase { key: &'static str, val: &'static str, leak_marker: &'static str, free_text_only: bool }

const SYMMETRIC_MODES: [ModeSpec; 6] = [
    ModeSpec { surface: SurfaceKind::Contour, policy: PolicyKind::StrictDrop, label: "contour_strict_drop" },
    ModeSpec { surface: SurfaceKind::Outbound, policy: PolicyKind::StrictDrop, label: "outbound_strict_drop" },
    ModeSpec { surface: SurfaceKind::Contour, policy: PolicyKind::AllowGate1Ack, label: "contour_allow_gate1_ack" },
    ModeSpec { surface: SurfaceKind::Outbound, policy: PolicyKind::AllowGate1Ack, label: "outbound_allow_gate1_ack" },
    ModeSpec { surface: SurfaceKind::Contour, policy: PolicyKind::Gate2FailClosed, label: "contour_gate2_fail_closed" },
    ModeSpec { surface: SurfaceKind::Outbound, policy: PolicyKind::Gate2FailClosed, label: "outbound_gate2_fail_closed" },
];

fn spawn_policy_guard(policy: PolicyKind, with_dict: bool) -> std::result::Result<RuGuardActor, String> {
    let missing_sock = std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/nonexistent"))
        .join("broxy-6d-absent-gate2.sock");
    let free_text = match policy {
        PolicyKind::StrictDrop => FreeTextGuardMode::StrictDrop,
        PolicyKind::AllowGate1Ack => FreeTextGuardMode::AllowAfterGate1Ack,
        PolicyKind::Gate2FailClosed => FreeTextGuardMode::Gate2UnixSocket(missing_sock),
    };
    let mut cfg = RuGuardConfig {
        enabled: ContourToggle::On,
        free_text,
        clinical_mode: ContourToggle::Off,
        wire_micro_tokens: ContourToggle::Off,
        gate2_timeout_ms: 200,
        ..RuGuardConfig::default()
    };
    if with_dict {
        cfg.dictionary_entities
            .push((RuEntityKind::EmployeeName, "Иванов Иван Иванович".into()));
        cfg.dictionary_entities
            .push((RuEntityKind::EmployeeName, "Иванов Иван".into()));
    }
    RuGuardActor::spawn(cfg, VaultConfig::default()).map_err(|e| e.to_string())
}

fn run_single_field_with_guard(
    guard: &RuGuardActor,
    surface: SurfaceKind,
    key: &str,
    value: &str,
) -> std::result::Result<std::result::Result<String, ProxyError>, String> {
    let raw = serde_json::to_vec(&json!({ key: value })).map_err(|e| e.to_string())?;
    let res = match surface {
        SurfaceKind::Contour => guard.client().redact_contour_json(raw),
        SurfaceKind::Outbound => guard.client().redact_outbound_json(raw),
    };
    match res {
        Ok(bytes) => {
            let doc: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            doc.get(key)
                .and_then(Value::as_str)
                .map(|s| Ok(s.to_owned()))
                .ok_or_else(|| format!("missing string key `{key}` in output"))
        }
        Err(err) => Ok(Err(err)),
    }
}

fn run_single_field(
    surface: SurfaceKind,
    policy: PolicyKind,
    key: &str,
    value: &str,
) -> std::result::Result<std::result::Result<String, ProxyError>, String> {
    let guard = spawn_policy_guard(policy, true)?;
    run_single_field_with_guard(&guard, surface, key, value)
}

fn run_plain_text(
    guard: &RuGuardActor,
    surface: SurfaceKind,
    value: &str,
) -> std::result::Result<std::result::Result<String, ProxyError>, String> {
    let bytes = value.as_bytes().to_vec();
    let res = match surface {
        SurfaceKind::Contour => guard.client().redact_contour_text(bytes).map(|(b, _)| b),
        SurfaceKind::Outbound => guard.client().redact_outbound_text(bytes),
    };
    match res {
        Ok(out) => String::from_utf8(out).map(Ok).map_err(|e| e.to_string()),
        Err(err) => Ok(Err(err)),
    }
}

fn expect_unchanged(mode: ModeSpec, key: &str, val: &str, failures: &mut Vec<String>) {
    let label = mode.label;
    match run_single_field(mode.surface, mode.policy, key, val) {
        Ok(Ok(got)) if got == val => {}
        Ok(Ok(got)) => failures.push(format!("{label}[{key}]: expected unchanged `{val}`, got `{got}`")),
        Ok(Err(e)) => failures.push(format!("{label}[{key}]: proxy error {e}")),
        Err(e) => failures.push(format!("{label}[{key}]: harness error {e}")),
    }
}

fn check_valid_safe_preserved_modes() -> CheckRecord {
    let mut failures = Vec::new();
    // Strictly whitelisted SafePreserved literals preserved across all 6 modes (incl. Gate2FailClosed).
    let whitelisted = [
        ("module_name", "Процедура"),
        ("СчетДт", "60.01"),
        ("СтавкаНДС", "20%"),
        ("ДатаДокумента", "2026-12-19"),
        ("Валюта", "RUB"),
    ];
    for mode in SYMMETRIC_MODES {
        for &(key, val) in &whitelisted {
            expect_unchanged(mode, key, val, &mut failures);
        }
        // Structured document number goes through handle_free_text in 6A: preserved in StrictDrop & AllowGate1Ack.
        if !matches!(mode.policy, PolicyKind::Gate2FailClosed) {
            expect_unchanged(mode, "НомерДокумента", "0000-000123", &mut failures);
        }
        // Known-rejected full-FIO control must be handled without raw PII on every surface/policy.
        for key in ["module_name", "НомерДокумента"] {
            let label = mode.label;
            match run_single_field(mode.surface, mode.policy, key, "Иванов Иван Иванович") {
                Ok(Ok(got)) if !got.contains("Иванов") => {}
                Ok(Ok(_)) => failures.push(format!("{label}[{key}]: control full-FIO leaked")),
                Ok(Err(e)) => failures.push(format!("{label}[{key}]: control full-FIO err: {e}")),
                Err(e) => failures.push(format!("{label}[{key}]: harness error {e}")),
            }
        }
    }
    CheckRecord::from_failures(
        "rust.6a.json_safe_preserved_modes_valid_controls",
        "6A",
        "json_safe_preserved",
        CheckKind::Control,
        CheckStatus::Pass,
        failures,
    )
}

fn check_doc_number_gate2_fail_closed() -> CheckRecord {
    let mut failures = Vec::new();
    let val = "0000-000123";
    let contour = run_single_field(SurfaceKind::Contour, PolicyKind::Gate2FailClosed, "НомерДокумента", val);
    let outbound = run_single_field(SurfaceKind::Outbound, PolicyKind::Gate2FailClosed, "НомерДокумента", val);
    for (label, res) in [("contour_gate2_fail_closed", &contour), ("outbound_gate2_fail_closed", &outbound)] {
        match res {
            Ok(Ok(got)) if got == BLOCKED_GATE2_MARKER => {}
            Ok(Ok(got)) => failures.push(format!("{label}[НомерДокумента={val}]: expected fail-closed, got {got:?}")),
            Ok(Err(e)) => failures.push(format!("{label}[НомерДокумента={val}]: proxy error {e}")),
            Err(e) => failures.push(format!("{label}[НомерДокумента={val}]: harness error {e}")),
        }
    }
    if let (Ok(Ok(c)), Ok(Ok(o))) = (&contour, &outbound) && c != o {
        failures.push(format!("НомерДокумента={val} diverged across Gate2 surfaces: contour={c:?} vs outbound={o:?}"));
    }
    CheckRecord::from_failures(
        "rust.6a.json_doc_number_gate2_fail_closed",
        "6A",
        "json_safe_preserved",
        CheckKind::Invariant,
        CheckStatus::Fail,
        failures,
    )
}

fn verify_requiring_processing_case(mode: ModeSpec, case: FieldCase, failures: &mut Vec<String>) {
    let (label, key, val) = (mode.label, case.key, case.val);
    let guard = match spawn_policy_guard(mode.policy, true) {
        Ok(g) => g,
        Err(e) => {
            failures.push(format!("{label}[{key}={val}]: harness error {e}"));
            return;
        }
    };
    match run_single_field_with_guard(&guard, mode.surface, key, val) {
        Ok(Ok(got)) => match mode.policy {
            PolicyKind::StrictDrop if case.free_text_only => {
                if got != DROPPED_FREE_TEXT_MARKER {
                    failures.push(format!("{label}[{key}={val}]: expected StrictDrop marker, got {got:?}"));
                }
            }
            PolicyKind::Gate2FailClosed if case.free_text_only => {
                if got != BLOCKED_GATE2_MARKER {
                    failures.push(format!("{label}[{key}={val}]: expected Gate2 block marker, got {got:?}"));
                }
            }
            PolicyKind::AllowGate1Ack if case.free_text_only => {
                match run_plain_text(&guard, mode.surface, val) {
                    Ok(Ok(plain)) if got == plain => {}
                    Ok(Ok(plain)) => failures.push(format!(
                        "{label}[{key}={val}]: Ack JSON diverged from Gate1 plain text (json={got:?}, plain={plain:?})"
                    )),
                    Ok(Err(e)) => failures.push(format!("{label}[{key}={val}]: Gate1 plain err ({e})")),
                    Err(e) => failures.push(format!("{label}[{key}={val}]: plain harness err ({e})")),
                }
            }
            PolicyKind::StrictDrop | PolicyKind::AllowGate1Ack | PolicyKind::Gate2FailClosed => {
                if got.contains(case.leak_marker) {
                    failures.push(format!(
                        "{label}[{key}={val}]: premature admission or missing policy (out={got:?})"
                    ));
                }
            }
        },
        Ok(Err(e)) => failures.push(format!("{label}[{key}={val}]: proxy err ({e})")),
        Err(e) => failures.push(format!("{label}[{key}={val}]: harness err ({e})")),
    }
}

fn check_no_premature_safe_preserved_modes() -> CheckRecord {
    let mut failures = Vec::new();
    let cases = [
        FieldCase { key: "module_name", val: "7712345671", leak_marker: "7712345671", free_text_only: false },
        FieldCase { key: "module_name", val: "Иванов.Иван", leak_marker: "Иванов", free_text_only: true },
        FieldCase { key: "module_name", val: "ЗаметкаКлиента", leak_marker: "ЗаметкаКлиента", free_text_only: true },
        FieldCase { key: "НомерДокумента", val: "Иванов Иван", leak_marker: "Иванов", free_text_only: false },
        FieldCase { key: "НомерДокумента", val: "Пётр Сидоров", leak_marker: "Сидоров", free_text_only: true },
    ];
    for mode in SYMMETRIC_MODES {
        for case in cases {
            verify_requiring_processing_case(mode, case, &mut failures);
        }
    }
    CheckRecord::from_failures(
        "rust.6a.json_safe_preserved_modes_no_premature_admit",
        "6A",
        "json_safe_preserved",
        CheckKind::Invariant,
        CheckStatus::Fail,
        failures,
    )
}

pub(super) fn run_checks() -> Vec<CheckRecord> {
    vec![
        check_valid_safe_preserved_modes(),
        check_no_premature_safe_preserved_modes(),
        check_doc_number_gate2_fail_closed(),
    ]
}

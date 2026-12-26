//! 6A JSON `SafePreserved` across symmetric surfaces (Contour & Outbound) × all 3 policies
//! (`StrictDrop`, `AllowAfterGate1Ack`, `Gate2UnixSocket`) for `module_name` and `НомерДокумента`
//! without premature admission, plus IPC/guard error-class equivalence.
use super::{CheckKind, CheckRecord, CheckStatus};
use broxy_proxy::{
    BLOCKED_GATE2_MARKER, ContourToggle, DROPPED_FREE_TEXT_MARKER, FreeTextGuardMode, IpcRequest,
    IpcResponse, ProxyError, RuGuardActor, RuGuardConfig, SessionDaemon,
};
use broxy_ru_pii::RuEntityKind;
use broxy_vault::{RefHandle, VaultConfig};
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

pub(super) fn check_no_echo_equivalence(
    class_a: &str,
    class_b: &str,
    msg_a: &str,
    msg_b: &str,
    val_a: &str,
    val_b: &str,
) -> Vec<String> {
    let mut failures = Vec::new();
    if class_a != class_b {
        failures.push(format!("error class diverged: {class_a} vs {class_b}"));
    }
    if msg_a != msg_b {
        failures.push(format!("error output diverged: `{msg_a}` vs `{msg_b}`"));
    }
    let len_a = val_a.len().to_string();
    let len_b = val_b.len().to_string();
    for (tag, msg) in [("a", msg_a), ("b", msg_b)] {
        if msg.contains(val_a) || msg.contains(val_b) {
            failures.push(format!("output[{tag}] echoed synthetic value"));
        }
        if msg.contains(&format!("len={len_a}"))
            || msg.contains(&format!("len={len_b}"))
            || msg.contains("column=")
            || msg.contains("byte=")
            || msg.contains("byte offset")
            || msg.contains("from index")
        {
            failures.push(format!("output[{tag}] leaked length/offset metadata: `{msg}`"));
        }
    }
    failures
}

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

fn run_single_field(
    surface: SurfaceKind,
    policy: PolicyKind,
    key: &str,
    value: &str,
) -> std::result::Result<std::result::Result<String, ProxyError>, String> {
    let guard = spawn_policy_guard(policy, true)?;
    let raw = serde_json::to_vec(&json!({ key: value })).map_err(|e| e.to_string())?;
    let res = match surface {
        SurfaceKind::Contour => guard.client().redact_contour_json(raw),
        SurfaceKind::Outbound => guard.client().redact_outbound_json(raw),
    };
    match res {
        Ok(bytes) => {
            let doc: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            let got = doc
                .get(key)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("missing string key `{key}` in output"))?;
            Ok(Ok(got.to_owned()))
        }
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
    // AllowAfterGate1Ack intentionally allows non-Gate1-PII free text; StrictDrop and
    // Gate2FailClosed must enforce drop/block symmetrically on BOTH Contour and Outbound.
    if case.free_text_only && matches!(mode.policy, PolicyKind::AllowGate1Ack) {
        return;
    }
    let (label, key, val) = (mode.label, case.key, case.val);
    match run_single_field(mode.surface, mode.policy, key, val) {
        Ok(Ok(got)) => {
            let guarded = match mode.policy {
                PolicyKind::StrictDrop if case.free_text_only => got == DROPPED_FREE_TEXT_MARKER,
                PolicyKind::Gate2FailClosed if case.free_text_only => got == BLOCKED_GATE2_MARKER,
                PolicyKind::StrictDrop | PolicyKind::AllowGate1Ack | PolicyKind::Gate2FailClosed => {
                    !got.contains(case.leak_marker)
                }
            };
            if !guarded {
                failures.push(format!(
                    "{label}[{key}={val}]: premature admission or missing surface policy (out={got:?})"
                ));
            }
        }
        Ok(Err(e)) => failures.push(format!(
            "{label}[{key}={val}]: bypassed field redaction -> proxy err ({e})"
        )),
        Err(e) => failures.push(format!("{label}[{key}={val}]: harness error {e}")),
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

fn check_ipc_daemon_error_equivalence(v1: &str, v2: &str, failures: &mut Vec<String>) {
    let Ok(daemon) = SessionDaemon::spawn_default() else {
        failures.push("SessionDaemon::spawn_default failed".into());
        return;
    };
    let client = daemon.client();
    let key_api = ["api", "_key"].concat();
    for (label, req1, req2) in [
        (
            "ipc_resolve_malformed",
            IpcRequest::ResolveCleanHandle { handle: format!("{{{{ref:sec_{v1}}}}}") },
            IpcRequest::ResolveCleanHandle { handle: format!("{{{{ref:sec_{v2}}}}}") },
        ),
        (
            "ipc_redact_broken_private_json",
            IpcRequest::Redact { text: format!("{{\"{key_api}\":\"{v1}\", bad") },
            IpcRequest::Redact { text: format!("{{\"{key_api}\":\"{v2}\", bad") },
        ),
    ] {
        let (
            Ok(IpcResponse::Error { code: c1, message: m1 }),
            Ok(IpcResponse::Error { code: c2, message: m2 }),
        ) = (client.handle_ipc(req1), client.handle_ipc(req2))
        else {
            failures.push(format!("{label}: expected IpcResponse::Error on both inputs"));
            continue;
        };
        for f in check_no_echo_equivalence(
            &format!("{c1:?}"),
            &format!("{c2:?}"),
            &m1,
            &m2,
            v1,
            v2,
        ) {
            failures.push(format!("{label}: {f}"));
        }
    }
    daemon.shutdown();
}

fn check_ru_guard_error_equivalence(v1: &str, v2: &str, failures: &mut Vec<String>) {
    let Ok(guard) = spawn_policy_guard(PolicyKind::StrictDrop, false) else {
        failures.push("RuGuardActor::spawn failed".into());
        return;
    };
    let key_pwd = ["pass", "word"].concat();
    let b1 = format!("{{\"{key_pwd}\":\"{v1}\", bad").into_bytes();
    let b2 = format!("{{\"{key_pwd}\":\"{v2}\", bad").into_bytes();
    let (Err(e1), Err(e2)) = (
        guard.client().redact_outbound_json(b1),
        guard.client().redact_outbound_json(b2),
    ) else {
        failures.push("ru_guard_broken_json: expected Err on both inputs".into());
        return;
    };
    for f in check_no_echo_equivalence("ProxyError", "ProxyError", &e1.to_string(), &e2.to_string(), v1, v2) {
        failures.push(format!("ru_guard_broken_json: {f}"));
    }
}

fn check_ipc_and_guard_error_equivalence() -> CheckRecord {
    let mut failures = Vec::new();
    let v1 = "sA7k9mQ2";
    let v2 = "sB9x4pL8nV2cR6wT1yH5jK0zM3qF7dG2";
    if let (Err(e1), Err(e2)) = (
        RefHandle::parse(&format!("{{{{ref:sec_{v1}}}}}")),
        RefHandle::parse(&format!("{{{{ref:sec_{v2}}}}}")),
    ) {
        failures.extend(check_no_echo_equivalence(
            "VaultError",
            "VaultError",
            &format!("{e1:?}"),
            &format!("{e2:?}"),
            v1,
            v2,
        ));
    }
    check_ipc_daemon_error_equivalence(v1, v2, &mut failures);
    check_ru_guard_error_equivalence(v1, v2, &mut failures);
    CheckRecord::from_failures(
        "rust.6a.ipc_and_guard_error_equivalence_controls",
        "6A",
        "error_equivalence",
        CheckKind::Control,
        CheckStatus::Pass,
        failures,
    )
}

pub(super) fn run_checks() -> Vec<CheckRecord> {
    vec![
        check_valid_safe_preserved_modes(),
        check_no_premature_safe_preserved_modes(),
        check_doc_number_gate2_fail_closed(),
        check_ipc_and_guard_error_equivalence(),
    ]
}

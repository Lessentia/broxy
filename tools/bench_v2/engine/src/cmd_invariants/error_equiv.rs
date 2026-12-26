//! 6A IPC, Vault `RefHandle`, and `RuGuardActor` error-class equivalence controls
//! ensuring synthetic value substitution never echoes content, lengths, or offsets.
use super::{CheckKind, CheckRecord, CheckStatus};
use broxy_proxy::{
    ContourToggle, FreeTextGuardMode, IpcRequest, IpcResponse, RuGuardActor, RuGuardConfig,
    SessionDaemon,
};
use broxy_vault::{RefHandle, VaultConfig};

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

pub(super) fn check_ref_handle_parse_equivalence(
    v1: &str,
    v2: &str,
    failures: &mut Vec<String>,
) {
    let r1 = RefHandle::parse(&format!("{{{{ref:sec_{v1}}}}}"));
    let r2 = RefHandle::parse(&format!("{{{{ref:sec_{v2}}}}}"));
    match (r1, r2) {
        (Err(e1), Err(e2)) => failures.extend(check_no_echo_equivalence(
            "VaultError",
            "VaultError",
            &format!("{e1:?}"),
            &format!("{e2:?}"),
            v1,
            v2,
        )),
        (a, b) => failures.push(format!(
            "ref_handle_parse: expected Err on both malformed inputs, got ({}, {})",
            if a.is_ok() { "Ok" } else { "Err" },
            if b.is_ok() { "Ok" } else { "Err" },
        )),
    }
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
    let cfg = RuGuardConfig {
        enabled: ContourToggle::On,
        free_text: FreeTextGuardMode::StrictDrop,
        clinical_mode: ContourToggle::Off,
        wire_micro_tokens: ContourToggle::Off,
        gate2_timeout_ms: 200,
        ..RuGuardConfig::default()
    };
    let Ok(guard) = RuGuardActor::spawn(cfg, VaultConfig::default()) else {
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
    for f in check_no_echo_equivalence(
        "ProxyError",
        "ProxyError",
        &e1.to_string(),
        &e2.to_string(),
        v1,
        v2,
    ) {
        failures.push(format!("ru_guard_broken_json: {f}"));
    }
}

pub(super) fn check_ipc_and_guard_error_equivalence() -> CheckRecord {
    let mut failures = Vec::new();
    let (v1, v2) = ("sA7k9mQ2", "sB9x4pL8nV2cR6wT1yH5jK0zM3qF7dG2");
    check_ref_handle_parse_equivalence(v1, v2, &mut failures);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ref_handle_parse_equivalence_fails_if_either_input_parses_ok() {
        let mut f_ok_first = Vec::new();
        check_ref_handle_parse_equivalence("01234567", "sB9x4pL8nV2cR6wT1yH5jK0zM3qF7dG2", &mut f_ok_first);
        assert_eq!(f_ok_first.len(), 1);
        assert!(f_ok_first.first().is_some_and(|s| s.contains("(Ok, Err)")));

        let mut f_ok_both = Vec::new();
        check_ref_handle_parse_equivalence("01234567", "deadbeef", &mut f_ok_both);
        assert_eq!(f_ok_both.len(), 1);
        assert!(f_ok_both.first().is_some_and(|s| s.contains("(Ok, Ok)")));

        let mut f_err_both = Vec::new();
        check_ref_handle_parse_equivalence("sA7k9mQ2", "sB9x4pL8nV2cR6wT1yH5jK0zM3qF7dG2", &mut f_err_both);
        assert!(f_err_both.is_empty());
    }
}

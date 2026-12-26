//! 6A JSON `SafePreserved` valid controls, spoof rejection, and IPC/guard error equivalence.
use super::{CheckKind, CheckRecord, CheckStatus};
use broxy_proxy::{
    ContourToggle, FreeTextGuardMode, IpcRequest, IpcResponse, ProxyError, RuGuardActor,
    RuGuardConfig, SessionDaemon,
};
use broxy_ru_pii::{AuditDay, RuEntityKind, RuPiiSession, SessionDictionaryBuilder};
use broxy_vault::{RefHandle, SessionSalt, Vault, VaultConfig};
use serde_json::{Value, json};

const SAFE_PRESERVED_EXPECTED: &[(&str, &str)] = &[
    ("СчетДт", "60.01"),
    ("СчётКт", "51"),
    ("КодСчета", "68.04.1"),
    ("СтавкаНДС", "20%"),
    ("СистемаНалогообложения", "УСН доходы-расходы"),
    ("ДатаДокумента", "2026-12-19"),
    ("Валюта", "RUB"),
    ("ВидДокумента", "АктСверки"),
    ("НомерДокумента", "УТ-000123"),
    ("ИмяПроцедуры", "Процедура"),
    ("ИмяМодуля", "РегистрыБухгалтерии"),
];

const INVALID_SAFE_VALUES: &[(&str, &str)] = &[
    ("СтавкаНДС", "ИНН 7712345671"),
    ("СчетДт", "7712345671"),
    ("ДатаДокумента", "Иванов Иван Иванович"),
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

fn build_ru_guard(with_dict: bool) -> std::result::Result<RuGuardActor, String> {
    let mut cfg = RuGuardConfig {
        enabled: ContourToggle::On,
        free_text: FreeTextGuardMode::StrictDrop,
        clinical_mode: ContourToggle::Off,
        wire_micro_tokens: ContourToggle::Off,
        ..RuGuardConfig::default()
    };
    if with_dict {
        cfg.dictionary_entities
            .push((RuEntityKind::EmployeeName, "Иванов Иван Иванович".into()));
    }
    RuGuardActor::spawn(cfg, VaultConfig::default()).map_err(|e| e.to_string())
}

fn build_ru_session(salt: u8) -> std::result::Result<RuPiiSession, String> {
    let mut builder = SessionDictionaryBuilder::new();
    builder
        .add_person(RuEntityKind::EmployeeName, "Иванов Иван Иванович")
        .map_err(|e| e.to_string())?;
    let dict = builder.build().map_err(|e| e.to_string())?;
    let vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([salt; 32]));
    Ok(RuPiiSession::new(vault, dict))
}

fn verify_safe_preserved_doc(label: &str, doc: &Value, failures: &mut Vec<String>) {
    for &(k, v) in SAFE_PRESERVED_EXPECTED {
        if doc.get(k).and_then(Value::as_str) != Some(v) {
            failures.push(format!("{label}: valid SafePreserved field `{k}` altered"));
        }
    }
    let dumped = doc.to_string();
    for pii in ["Иванов", "7712345671", "001-001-999", "555-01-11"] {
        if dumped.contains(pii) {
            failures.push(format!("{label}: sibling PII `{pii}` leaked"));
        }
    }
}

fn check_valid_safe_preserved_controls() -> CheckRecord {
    let mut failures = Vec::new();
    let payload = json!({
        "СчетДт": "60.01",
        "СчётКт": "51",
        "КодСчета": "68.04.1",
        "СтавкаНДС": "20%",
        "СистемаНалогообложения": "УСН доходы-расходы",
        "ДатаДокумента": "2026-12-19",
        "Валюта": "RUB",
        "ВидДокумента": "АктСверки",
        "НомерДокумента": "УТ-000123",
        "ИмяПроцедуры": "Процедура",
        "ИмяМодуля": "РегистрыБухгалтерии",
        "ФИО": "Иванов Иван Иванович",
        "ИНН": "7712345671",
        "СНИЛС": "001-001-999 65",
        "Телефон": "+7 (916) 555-01-11",
        "Комментарий": "{{ref:x ИНН 7712345671 и Иванов Иван Иванович"
    });
    match build_ru_session(0x6F).and_then(|mut s| {
        let day = AuditDay::from_ymd(2026, 12, 26).map_err(|e| e.to_string())?;
        let out = s.pseudonymize_json(&payload, 100, day).map_err(|e| e.to_string())?;
        let odata = json!({
            "ВидДокумента": "ПоступлениеТоваровУслуг",
            "СчетДт": "60.01",
            "ИНН": "7712345671"
        });
        let odata_out = s.pseudonymize_json(&odata, 101, day).map_err(|e| e.to_string())?;
        let invalid = json!({
            "СтавкаНДС": "ИНН 7712345671",
            "СчетДт": "7712345671",
            "ДатаДокумента": "Иванов Иван Иванович"
        });
        let invalid_out = s.pseudonymize_json(&invalid, 102, day).map_err(|e| e.to_string())?;
        Ok((out, odata_out, invalid_out))
    }) {
        Ok((out, odata_out, invalid_out)) => {
            verify_safe_preserved_doc("session", &out, &mut failures);
            if odata_out.get("ВидДокумента").and_then(Value::as_str)
                != Some("ПоступлениеТоваровУслуг")
            {
                failures.push("session: OData ВидДокумента altered".into());
            }
            for &(k, raw) in INVALID_SAFE_VALUES {
                if invalid_out.get(k).and_then(Value::as_str) == Some(raw) {
                    failures.push(format!("session: invalid SafePreserved `{k}` passed verbatim"));
                }
            }
        }
        Err(e) => failures.push(format!("session pseudonymize_json error: {e}")),
    }

    verify_guard_safe_preserved(&payload, &mut failures);

    CheckRecord::from_failures(
        "rust.6a.json_safe_preserved_valid_controls",
        "6A",
        "json_safe_preserved",
        CheckKind::Control,
        CheckStatus::Pass,
        failures,
    )
}

fn verify_guard_safe_preserved(payload: &Value, failures: &mut Vec<String>) {
    let guard = match build_ru_guard(true) {
        Ok(g) => g,
        Err(e) => {
            failures.push(format!("RuGuardActor init failed: {e}"));
            return;
        }
    };
    let raw = match serde_json::to_vec(payload) {
        Ok(b) => b,
        Err(e) => {
            failures.push(format!("payload serialize failed: {e}"));
            return;
        }
    };
    let c = guard
        .client()
        .redact_contour_json(raw.clone())
        .and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|e| ProxyError::InvalidHttp(e.to_string())));
    let o = guard
        .client()
        .redact_outbound_json(raw)
        .and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|e| ProxyError::InvalidHttp(e.to_string())));
    for (label, res) in [("guard_contour", c), ("guard_outbound", o)] {
        match res {
            Ok(doc) => verify_safe_preserved_doc(label, &doc, failures),
            Err(e) => failures.push(format!("{label} error: {e}")),
        }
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
    let Ok(guard) = build_ru_guard(false) else {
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
        check_valid_safe_preserved_controls(),
        check_ipc_and_guard_error_equivalence(),
    ]
}

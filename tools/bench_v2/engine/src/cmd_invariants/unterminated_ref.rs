//! 6A unterminated `{{ref:x` subsequent parsing preservation checks & controls.
use super::{CheckKind, CheckRecord, CheckStatus};
use broxy_gate2d::domain::{
    adjudicate::Priors,
    cascade::has_unmasked_digit_sequence,
    window::project,
    wire::{Hit, Kind},
};
use broxy_proxy::{Gate2Decision, domain::gate2_proto::armored_ranges, verify_gate2_v1_response};
use broxy_ru_pii::{
    AuditDay, RuEntityKind, RuPiiSession, SessionDictionaryBuilder,
    domain::orthography::normalize, iter_semantic_tokens,
};
use broxy_vault::{SessionSalt, Vault, VaultConfig, extract_handles};
use serde_json::json;

fn check_armored_ranges_unterminated() -> CheckRecord {
    let mut failures = Vec::new();

    let case_eof = "префикс {{ref:x далее @P1 и Иван Петров";
    let ranges_eof = armored_ranges(case_eof);
    if let Some(name_start) = case_eof.find("Иван Петров") {
        let name_end = name_start + "Иван Петров".len();
        if ranges_eof.iter().any(|r| r.start < name_end && name_start < r.end) {
            failures.push(format!(
                "unterminated_eof: armored_ranges swallowed trailing person name: {ranges_eof:?}"
            ));
        }
    }
    if let Some(alias_start) = case_eof.find("@P1") {
        let alias_end = alias_start + 3;
        if !ranges_eof.contains(&(alias_start..alias_end)) {
            failures.push(format!(
                "unterminated_eof: trailing valid @P1 not locked distinctly: {ranges_eof:?}"
            ));
        }
    }

    let valid_handle = ["{{", "ref:sec_01234567", "}}"].concat();
    let case_next = format!("префикс {{{{ref:x середина Иван Петров {valid_handle} хвост");
    let ranges_next = armored_ranges(&case_next);
    if let Some(name_start) = case_next.find("Иван Петров") {
        let name_end = name_start + "Иван Петров".len();
        if ranges_next.iter().any(|r| r.start < name_end && name_start < r.end) {
            failures.push(format!(
                "unterminated_then_valid: armored_ranges bridged across middle text: {ranges_next:?}"
            ));
        }
    }
    if let Some(h_start) = case_next.find(&valid_handle) {
        let h_end = h_start + valid_handle.len();
        if !ranges_next.contains(&(h_start..h_end)) {
            failures.push(format!(
                "unterminated_then_valid: subsequent valid handle not locked distinctly: {ranges_next:?}"
            ));
        }
    }

    CheckRecord::from_failures(
        "rust.6a.unterminated_ref_armored_ranges",
        "6A",
        "unterminated_ref",
        CheckKind::Invariant,
        CheckStatus::Fail,
        failures,
    )
}

fn verify_gate2_span_after_unterminated(text: &str, target: &str, failures: &mut Vec<String>) {
    if let Some(start) = text.find(target) {
        let reply = json!({
            "protocol": "broxy.gate2.v1",
            "request_id": "req-6d-ref",
            "verdict": "sensitive",
            "spans": [{
                "start_byte": start,
                "end_byte": start + target.len(),
                "text": target,
                "kind": "person"
            }]
        });
        if !matches!(
            verify_gate2_v1_response("req-6d-ref", text, &reply.to_string()),
            Gate2Decision::RedactSpans(_)
        ) {
            failures.push(
                "verify_gate2_v1_response failed closed on valid span after unterminated ref".into(),
            );
        }
    }
    let locked = armored_ranges(text);
    match normalize(text, &locked) {
        Ok(view) => {
            let proj = project(
                text,
                &view,
                vec![Hit {
                    substring: "Иванов Петр".into(),
                    kind: Kind::Person,
                }],
            );
            match proj {
                Ok(hits) if hits.iter().any(|h| h.substring == target) => {}
                Ok(hits) => failures.push(format!(
                    "window::project missed expected span after unterminated ref (got {})",
                    hits.len()
                )),
                Err(e) => failures.push(format!(
                    "window::project rejected valid span after unterminated ref: {e}"
                )),
            }
        }
        Err(e) => failures.push(format!("orthography::normalize failed: {e}")),
    }
}

fn check_downstream_after_unterminated() -> CheckRecord {
    let priors = match Priors::new() {
        Ok(p) => p,
        Err(e) => {
            return CheckRecord::from_error(
                "rust.6a.unterminated_ref_downstream_parsing",
                "6A",
                "unterminated_ref",
                CheckKind::Invariant,
                CheckStatus::Fail,
                e.to_owned(),
            );
        }
    };
    let mut failures = Vec::new();
    let text = "Запись {{ref:x Паспорт 45 10 123456 и Ивa\u{200b}нoв Петр";
    if !priors.assess(text).has_person_name {
        failures.push("Priors::assess missed person name after unterminated ref".into());
    }
    if !has_unmasked_digit_sequence(text) {
        failures.push("has_unmasked_digit_sequence missed digits after unterminated ref".into());
    }
    verify_gate2_span_after_unterminated(text, "Ивa\u{200b}нoв Петр", &mut failures);
    CheckRecord::from_failures(
        "rust.6a.unterminated_ref_downstream_parsing",
        "6A",
        "unterminated_ref",
        CheckKind::Invariant,
        CheckStatus::Fail,
        failures,
    )
}

fn check_vault_and_session_controls() -> CheckRecord {
    let mut failures = Vec::new();
    let valid_h = ["{{", "ref:sec_01234567", "}}"].concat();
    let probe = format!("pre {{{{ref:x mid {valid_h} post");
    let handles = extract_handles(&probe);
    if handles.len() != 1 || handles.first().map(|h| h.handle.as_str()) != Some(valid_h.as_str()) {
        failures.push(format!(
            "extract_handles failed after unterminated ref: len={}",
            handles.len()
        ));
    }
    let sem_tok = format!("[Сотрудник:{}]", ["{{", "ref:pii_01234567", "}}"].concat());
    let sem_probe = format!("[Сотрудник:{{{{ref:x gap {sem_tok}");
    let sem_found: Vec<_> = iter_semantic_tokens(&sem_probe).collect();
    if sem_found.len() != 1 || sem_found.first().map(|s| s.token.as_str()) != Some(sem_tok.as_str()) {
        failures.push("iter_semantic_tokens failed after unterminated ref".into());
    }

    let vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([0x6E; 32]));
    let mut builder = SessionDictionaryBuilder::new();
    if builder.add_person(RuEntityKind::EmployeeName, "Иванов Иван Иванович").is_ok()
        && let Ok(dict) = builder.build()
        && let Ok(day) = AuditDay::from_ymd(2026, 12, 26)
    {
        let mut session = RuPiiSession::new(vault, dict);
        match session.pseudonymize_for_cloud("{{ref:x ИНН 7712345671 и Иванов Иван Иванович", 10, day) {
            Ok(out) => {
                if out.text.contains("7712345671") || out.text.contains("Иванов") {
                    failures.push("RuPiiSession missed PII after unterminated ref".into());
                }
            }
            Err(e) => failures.push(format!("RuPiiSession error: {e}")),
        }
    } else {
        failures.push("failed to initialize RuPiiSession control".into());
    }

    CheckRecord::from_failures(
        "rust.6a.unterminated_ref_vault_and_session_controls",
        "6A",
        "unterminated_ref",
        CheckKind::Control,
        CheckStatus::Pass,
        failures,
    )
}

pub(super) fn run_checks() -> Vec<CheckRecord> {
    vec![
        check_armored_ranges_unterminated(),
        check_downstream_after_unterminated(),
        check_vault_and_session_controls(),
    ]
}

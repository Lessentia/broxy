//! Track 6A regression tests for Items 1, 2, 3, 4, and 7 in `broxy-proxy`:
//! - Item 1: Unclosed `{{ref:x` before EOF does not suspend parsing/redaction/verification.
//! - Item 2: `SafePreserved` (`module_name`, `НомерДокумента`) checked identically across all 4 JSON modes.
//! - Item 3: `ParsedUpstream` extracts `authority`/`host`; query & fragment never match allowed domains.
//! - Item 4: Unified NBSP & Unicode `Cf` normalization in `RuGuardActor` and residual checks.
//! - Item 7: Static proxy/HTTP/IPC errors without input echo, exact lengths/limits, or offsets.

use broxy_proxy::domain::cloud_envelope::is_strict_drop_safe_structured;
use broxy_proxy::domain::gate2_proto::{Gate2Decision, armored_ranges, verify_gate2_v1_response};
use broxy_proxy::domain::ru_guard::{
    is_non_ascii_horizontal_space, is_strict_safe_field_value, is_unicode_format_char,
};
use broxy_proxy::{
    ChunkedDecoder, ContourToggle, DROPPED_FREE_TEXT_MARKER, FreeTextGuardMode, HttpRequest,
    HttpResponseHead, IpcErrorCode, IpcRequest, IpcResponse, IpcServer, ParsedUpstream,
    ProxyConfig, ProxyError, ProxyRuntimeOptions, ProxyServer, RuEgressPolicy, RuGuardActor,
    RuGuardConfig, Scheme, SessionDaemon, SessionTokenAliaser, SseMode, SseStreamProcessor,
};
use broxy_ru_pii::{RuEntityKind, SafeFieldReason};
use broxy_scanner::{RehydratePolicy, ScanPolicy, ScannerEngine};
use broxy_vault::{CleanResolveCap, RefKind, SessionId, SessionSalt, Vault, VaultConfig};
use serde_json::{Value, json};
use std::error::Error;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

type TestResult = Result<(), Box<dyn Error>>;

struct TestTempDir(PathBuf);

impl TestTempDir {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        let id = SessionId::mint()?;
        let short = id.as_str().get(..8).unwrap_or(id.as_str());
        let dir = std::env::temp_dir().join(format!("b6a-{tag}-{short}"));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct MockGate2 {
    socket: PathBuf,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl MockGate2 {
    fn spawn(socket: PathBuf, needle: &'static str) -> Result<Self, Box<dyn Error>> {
        let listener = UnixListener::bind(&socket)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(cloned) = stream.try_clone() else {
                    continue;
                };
                let mut line = String::new();
                if BufReader::new(cloned).read_line(&mut line).is_err() || line.trim().is_empty() {
                    continue;
                }
                let Ok(req) = serde_json::from_str::<Value>(line.trim()) else {
                    continue;
                };
                let req_id = req["request_id"].as_str().unwrap_or("");
                let text = req["text"].as_str().unwrap_or("");
                let reply = if let Some(start) = text.find(needle) {
                    json!({
                        "protocol": "broxy.gate2.v1",
                        "request_id": req_id,
                        "verdict": "sensitive",
                        "spans": [{
                            "start_byte": start,
                            "end_byte": start + needle.len(),
                            "text": needle,
                            "kind": "person"
                        }]
                    })
                } else {
                    json!({
                        "protocol": "broxy.gate2.v1",
                        "request_id": req_id,
                        "verdict": "safe",
                        "spans": []
                    })
                };
                let _ = stream.write_all(format!("{reply}\n").as_bytes());
                let _ = stream.flush();
            }
        });
        Ok(Self {
            socket,
            stop,
            join: Some(join),
        })
    }
}

impl Drop for MockGate2 {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.socket);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        let _ = fs::remove_file(&self.socket);
    }
}

#[test]
fn item1_unclosed_ref_x_does_not_armour_rest_of_stream_or_swallow_secrets() -> TestResult {
    // 1. Gate-2 armored_ranges must NOT lock from unclosed `{{ref:x` to EOF.
    let text = "{{ref:x телефон +7 (916) 555-12-34 и СНИЛС 112-233-445 95";
    assert!(
        armored_ranges(text).is_empty(),
        "unclosed {{{{ref:x must not create an armored range to EOF"
    );
    let phone = "+7 (916) 555-12-34";
    let start = text.find(phone).ok_or("phone")?;
    let reply = json!({
        "protocol": "broxy.gate2.v1",
        "request_id": "req-1",
        "verdict": "sensitive",
        "spans": [{
            "start_byte": start,
            "end_byte": start + phone.len(),
            "text": phone,
            "kind": "person"
        }]
    });
    assert!(
        matches!(
            verify_gate2_v1_response("req-1", text, &reply.to_string()),
            Gate2Decision::RedactSpans(spans) if spans.len() == 1
        ),
        "Gate-2 must be allowed to redact formatted numbers after unclosed {{{{ref:x"
    );

    // 2. Unclosed `{{ref:x` before a LATER valid handle must ONLY lock the valid handle
    //    (including many unclosed openers in linear time via rfind).
    let valid_handle = concat!("{{ref:", "pii_01234567}}");
    let mixed = format!("{{{{ref:x +7 (916) 555-12-34 {valid_handle}");
    let ranges = armored_ranges(&mixed);
    let expected_start = mixed.find(valid_handle).ok_or("valid handle")?;
    assert_eq!(
        ranges,
        vec![expected_start..expected_start + valid_handle.len()],
        "only the genuine closed handle may be locked"
    );
    let many_openers = format!("{}{}", "{{ref:x ".repeat(4000), valid_handle);
    let many_start = many_openers.len() - valid_handle.len();
    assert_eq!(
        armored_ranges(&many_openers),
        vec![many_start..many_openers.len()],
        "many unclosed openers before one close must lock only the final valid handle linearly"
    );

    // 2b. Closed opaque placeholders (used by gate2d reverify) retain edit locks while
    //     NOT granting scanner/StrictDrop bypass permission.
    let opaque_at = concat!("тайна {{ref:", "opaque@P1}} после");
    let opaque_at_span = concat!("{{ref:", "opaque@P1}}");
    let oa_start = opaque_at.find(opaque_at_span).ok_or("opaque@P1")?;
    assert!(
        armored_ranges(opaque_at).contains(&(oa_start..oa_start + opaque_at_span.len())),
        "closed opaque {{{{ref:opaque@P1}}}} must remain edit-locked"
    );
    let opaque_dot = concat!("тайна {{ref:", "opaque. продолжение}} после");
    let opaque_dot_span = concat!("{{ref:", "opaque. продолжение}}");
    let od_start = opaque_dot.find(opaque_dot_span).ok_or("opaque dot")?;
    assert_eq!(
        armored_ranges(opaque_dot),
        vec![od_start..od_start + opaque_dot_span.len()],
        "closed opaque placeholder with space/period must remain edit-locked"
    );
    assert!(
        !is_strict_drop_safe_structured(opaque_dot_span),
        "edit lock must not permit opaque non-vault ref to bypass StrictDrop"
    );

    // 3. StrictDrop `is_strict_drop_safe_structured` must NEVER swallow secret text
    //    between unclosed `{{ref:x` and a later valid `}}`.
    let smuggled = format!("{{{{ref:x секретный пароль {valid_handle}");
    assert!(
        !is_strict_drop_safe_structured(&smuggled),
        "unclosed {{{{ref:x before valid handle must not bypass StrictDrop"
    );
    let smuggled_sem = format!("[X:{{{{ref:x секрет [ФизЛицо:{valid_handle}]");
    assert!(
        !is_strict_drop_safe_structured(&smuggled_sem),
        "unclosed semantic prefix must not bypass StrictDrop"
    );
    assert!(is_strict_drop_safe_structured(&format!(
        "ИНН {valid_handle} 60.01 20%"
    )));
    assert!(is_strict_drop_safe_structured(&format!(
        "[ФизЛицо:{valid_handle}] 60.01"
    )));

    // 4. SSE streaming rehydrator does not stall on `{{ref:x` followed by a valid clean handle.
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([5; 32]));
    let uuid = "550e8400-e29b-41d4-a716-446655440000";
    let h = vault.put(RefKind::Uuid, uuid.as_bytes(), 1)?;
    let mut proc = SseStreamProcessor::new(SseMode::Rehydrate(RehydratePolicy::CleanOnly));
    let mut store_vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([6; 32]));
    let mut store = |k, b: &[u8]| store_vault.put(k, b, 1);
    let mut resolve = |handle: &broxy_vault::RefHandle| {
        let cap = CleanResolveCap::try_new(handle.clone())?;
        vault.resolve_clean(cap, 1).map(<[u8]>::to_vec)
    };
    let ev1 = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"{{ref:x\"}}]}\n\n";
    let ev2 = format!(
        "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"-112-233-445 {}\"}}}}]}}\n\ndata: [DONE]\n\n",
        h.as_str()
    );
    let out1 = String::from_utf8(proc.push_bytes(
        ev1.as_bytes(),
        &engine,
        &policy,
        &mut store,
        &mut resolve,
    )?)?;
    assert!(
        out1.contains("{{ref:x"),
        "SSE stream must emit unclosed {{{{ref:x immediately without waiting for EOF: {out1}"
    );
    let mut out2 = String::from_utf8(proc.push_bytes(
        ev2.as_bytes(),
        &engine,
        &policy,
        &mut store,
        &mut resolve,
    )?)?;
    out2.push_str(&String::from_utf8(proc.flush(
        &engine,
        &policy,
        &mut store,
        &mut resolve,
    )?)?);
    assert!(
        out2.contains("-112-233-445 ") && out2.contains(uuid),
        "SSE stream must preserve formatted numbers and rehydrate valid handle: {out2}"
    );
    Ok(())
}

#[test]
fn item2_safe_preserved_module_name_and_doc_number_identical_across_all_4_json_modes() -> TestResult
{
    let tmp = TestTempDir::new("g2")?;
    let sock = tmp.path().join("gate2.sock");
    let _g2 = MockGate2::spawn(sock.clone(), "Петров")?;

    let payload_prose = json!({
        "module_name": "МодульПетровСекрет",
        "НомерДокумента": "Акт Петров",
        "ДатаДокумента": "2026-01-15T10:20:30 Петров",
        "ДатаПроводки": "2026-01-15T10:20:30ZПетров"
    });
    let payload_dict = json!({
        "module_name": "Модуль ООО Ромашка",
        "НомерДокумента": "ООО Ромашка",
        "ДатаДокумента": "2026-01-15T10:20:30 ООО Ромашка"
    });
    let payload_valid = json!({
        "module_name": "Процедура",
        "НомерДокумента": "0000-000123",
        "Дата": "15.01.2026",
        "ДатаДокумента": "2026-01-15T10:20:30",
        "ДатаПроводки": "2026-01-15T10:20:30+03:00",
        "ДатаОперации": "2026-01-15T10:20:30.250Z",
        "Период": "2026-01-15",
        "Валюта": "RUB",
        "СчетДт": "60.01",
        "СтавкаНДС": "20%"
    });

    // Direct strict document-date unit check: exact dates/RFC3339 pass; trailing suffixes fail.
    for valid_date in [
        "15.01.2026",
        "2026-01-15",
        "2026-01-15T10:20:30",
        "2026-01-15T10:20:30Z",
        "2026-01-15T10:20:30+03:00",
        "2026-01-15T10:20:30.123456Z",
        "2026-01-15T10:20:30.5-05:00",
    ] {
        assert!(
            is_strict_safe_field_value(SafeFieldReason::DocumentMetadata, valid_date),
            "valid document date must pass strict SafePreserved check: {valid_date}"
        );
    }
    for spoofed_date in [
        "2026-01-15T10:20:30 Петров",
        "2026-01-15T10:20:30Петров",
        "2026-01-15T10:20:30Z Петров",
        "2026-01-15T10:20:30+03:00 extra",
        "2026-01-15T10:20:30.",
        "2026-01-15T10:20:30.123abc",
        "2026-01-15T25:00:00",
        "2026-01-15T10:20:30+25:00",
        "15.01.2026 Петров",
    ] {
        assert!(
            !is_strict_safe_field_value(SafeFieldReason::DocumentMetadata, spoofed_date),
            "spoofed document date with trailing text must NOT pass SafePreserved: {spoofed_date}"
        );
    }

    // Modes 1 & 4a: StrictDrop on BOTH CloudEgress and ContourResponse.
    let mut strict_actor = RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::StrictDrop,
            wire_micro_tokens: ContourToggle::Off,
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )?;
    let strict = strict_actor.client();
    let cloud_strict: Value = serde_json::from_slice(
        &strict.redact_outbound_json(payload_prose.to_string().into_bytes())?,
    )?;
    let contour_strict: Value = serde_json::from_slice(
        &strict.redact_contour_json(payload_prose.to_string().into_bytes())?,
    )?;
    assert_eq!(cloud_strict["module_name"], DROPPED_FREE_TEXT_MARKER);
    assert_eq!(cloud_strict["НомерДокумента"], DROPPED_FREE_TEXT_MARKER);
    assert_eq!(cloud_strict["ДатаДокумента"], DROPPED_FREE_TEXT_MARKER);
    assert_eq!(cloud_strict["ДатаПроводки"], DROPPED_FREE_TEXT_MARKER);
    assert_eq!(
        contour_strict, cloud_strict,
        "ContourResponse must match CloudEgress for SafePreserved StrictDrop"
    );

    // Valid closed-set & structured numeric values remain preserved in both surfaces.
    let cloud_valid: Value = serde_json::from_slice(
        &strict.redact_outbound_json(payload_valid.to_string().into_bytes())?,
    )?;
    let contour_valid: Value = serde_json::from_slice(
        &strict.redact_contour_json(payload_valid.to_string().into_bytes())?,
    )?;
    assert_eq!(cloud_valid, payload_valid);
    assert_eq!(contour_valid, payload_valid);
    strict_actor.shutdown();

    // Modes 2 & 4b: Gate2UnixSocket on BOTH CloudEgress and ContourResponse.
    let mut g2_actor = RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::Gate2UnixSocket(sock),
            wire_micro_tokens: ContourToggle::Off,
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )?;
    let g2c = g2_actor.client();
    let cloud_g2: Value = serde_json::from_slice(
        &g2c.redact_outbound_json(payload_prose.to_string().into_bytes())?,
    )?;
    let contour_g2: Value = serde_json::from_slice(
        &g2c.redact_contour_json(payload_prose.to_string().into_bytes())?,
    )?;
    for (label, val) in [("cloud", &cloud_g2), ("contour", &contour_g2)] {
        let m = val["module_name"].as_str().ok_or("module_name")?;
        let d = val["НомерДокумента"].as_str().ok_or("НомерДокумента")?;
        let dt = val["ДатаДокумента"].as_str().ok_or("ДатаДокумента")?;
        let dp = val["ДатаПроводки"].as_str().ok_or("ДатаПроводки")?;
        assert!(
            !m.contains("Петров") && m.contains("{{ref:"),
            "{label} Gate2 must redact module_name: {m}"
        );
        assert!(
            !d.contains("Петров") && d.contains("{{ref:"),
            "{label} Gate2 must redact НомерДокумента: {d}"
        );
        assert!(
            !dt.contains("Петров") && dt.contains("{{ref:"),
            "{label} Gate2 must redact trailing text in ДатаДокумента: {dt}"
        );
        assert!(
            !dp.contains("Петров") && dp.contains("{{ref:"),
            "{label} Gate2 must redact trailing text in ДатаПроводки: {dp}"
        );
    }
    assert_eq!(cloud_g2, contour_g2);
    g2_actor.shutdown();

    // Modes 3 & 4c: AllowAfterGate1Ack on BOTH CloudEgress and ContourResponse.
    let mut ack_actor = RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::AllowAfterGate1Ack,
            wire_micro_tokens: ContourToggle::Off,
            dictionary_entities: vec![(RuEntityKind::OrgOoo, "ООО Ромашка".into())],
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )?;
    let ack = ack_actor.client();
    let cloud_ack: Value = serde_json::from_slice(
        &ack.redact_outbound_json(payload_dict.to_string().into_bytes())?,
    )?;
    let contour_ack: Value = serde_json::from_slice(
        &ack.redact_contour_json(payload_dict.to_string().into_bytes())?,
    )?;
    for (label, val) in [("cloud", &cloud_ack), ("contour", &contour_ack)] {
        let m = val["module_name"].as_str().ok_or("module_name")?;
        let d = val["НомерДокумента"].as_str().ok_or("НомерДокумента")?;
        let dt = val["ДатаДокумента"].as_str().ok_or("ДатаДокумента")?;
        assert!(
            !m.contains("Ромашка") && m.contains("{{ref:"),
            "{label} AllowAfterGate1Ack must redact module_name: {m}"
        );
        assert!(
            !d.contains("Ромашка") && d.contains("{{ref:"),
            "{label} AllowAfterGate1Ack must redact НомерДокумента: {d}"
        );
        assert!(
            !dt.contains("Ромашка") && dt.contains("{{ref:"),
            "{label} AllowAfterGate1Ack must redact trailing text in ДатаДокумента: {dt}"
        );
    }
    assert_eq!(cloud_ack, contour_ack);
    ack_actor.shutdown();
    Ok(())
}

#[test]
fn item3_parsed_upstream_extracts_authority_host_excluding_query_and_fragment() -> TestResult {
    let policy = RuEgressPolicy::RuSovereign {
        allow_hosts: Vec::new(),
    };

    // Query and fragment spoofing `.sbercloud.ru` MUST extract host `evil.com` and be DENIED.
    for spoof in [
        "https://evil.com?foo=.sbercloud.ru",
        "https://evil.com#.sbercloud.ru",
        "https://evil.com:443?foo=.sbercloud.ru",
        "https://evil.com:8443#.sbercloud.ru",
        "https://evil.com/?foo=.sbercloud.ru",
        "https://evil.com/#.sbercloud.ru",
    ] {
        let parsed = ParsedUpstream::parse(spoof)?;
        assert_eq!(parsed.host, "evil.com", "wrong host for {spoof}");
        assert_eq!(parsed.base_path, "", "unexpected base_path for {spoof}");
        assert!(
            policy.check_egress_host(&parsed.host).is_err(),
            "sovereign policy must refuse spoofed upstream {spoof}"
        );
    }

    // Legitimate localhost with query or IPv6 with query extracts clean host & passes sovereign policy.
    let local_q = ParsedUpstream::parse("http://localhost?example=1")?;
    assert_eq!(local_q.scheme, Scheme::Http);
    assert_eq!(local_q.host, "localhost");
    assert_eq!(local_q.port, 80);
    assert_eq!(local_q.base_path, "");
    assert!(policy.check_egress_host(&local_q.host).is_ok());

    let local_path_q = ParsedUpstream::parse("http://127.0.0.1:8000/v1/?foo=.sbercloud.ru#frag")?;
    assert_eq!(local_path_q.host, "127.0.0.1");
    assert_eq!(local_path_q.port, 8000);
    assert_eq!(local_path_q.base_path, "/v1");

    let v6_q = ParsedUpstream::parse("https://[::1]:8443?foo=.sbercloud.ru")?;
    assert_eq!(v6_q.host, "::1");
    assert_eq!(v6_q.port, 8443);
    assert_eq!(v6_q.base_path, "");
    assert!(policy.check_egress_host(&v6_q.host).is_ok());

    // Malformed authority (userinfo, backslash, empty, spaces) MUST fail closed.
    for bad in [
        "http://user:topsecret@127.0.0.1:8000",
        "https://evil.com\\@127.0.0.1",
        "https://?foo=.sbercloud.ru",
        "https://#.sbercloud.ru",
        "https://bad host.local:8000",
        "https://127.0.0.1:0",
    ] {
        assert!(
            matches!(ParsedUpstream::parse(bad), Err(ProxyError::InvalidUpstream(_))),
            "expected InvalidUpstream for {bad}"
        );
    }

    // Defense in depth: check_egress_host itself rejects query/fragment/userinfo characters.
    for raw_host in [
        "evil.com?foo=.sbercloud.ru",
        "evil.com#.sbercloud.ru",
        "user@127.0.0.1",
        "evil.com/path.sbercloud.ru",
    ] {
        assert!(
            policy.check_egress_host(raw_host).is_err(),
            "check_egress_host must reject raw host {raw_host}"
        );
    }
    Ok(())
}

#[test]
fn item4_ru_guard_normalizes_nbsp_and_unicode_cf_consistently() -> TestResult {
    let mut actor = RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::AllowAfterGate1Ack,
            wire_micro_tokens: ContourToggle::Off,
            dictionary_entities: vec![
                (RuEntityKind::EmployeeName, "Иванов Иван Иванович".into()),
                (RuEntityKind::OrgOoo, "ООО Ромашка".into()),
            ],
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )?;
    let client = actor.client();

    let strip_validated_handles = |text: &str| -> (usize, String) {
        let mut count = 0usize;
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for h in broxy_vault::iter_handles(text) {
            if let Some(prefix) = text.get(cursor..h.start) {
                out.push_str(prefix);
            }
            count += 1;
            cursor = h.end;
        }
        if let Some(tail) = text.get(cursor..) {
            out.push_str(tail);
        }
        (count, out)
    };

    let nbsp_cases = [
        ("СНИЛС\u{00A0}112-233-445\u{00A0}95", "112-233-445"),
        ("Тел:\u{00A0}+7\u{00A0}916\u{00A0}555-12-34", "916"),
        ("Карта\u{00A0}2200\u{00A0}7001\u{00A0}1234\u{00A0}5674", "2200"),
        ("Клиент\u{00A0}Иванов\u{00A0}Иван\u{00A0}Иванович", "Иванов"),
        ("Договор\u{202F}ООО\u{202F}Ромашка", "Ромашка"),
    ];
    for (input, forbidden) in nbsp_cases {
        let out_text = String::from_utf8(client.redact_outbound_text(input.as_bytes().to_vec())?)?;
        let (text_handles, text_residual) = strip_validated_handles(&out_text);
        assert!(
            text_handles >= 1 && !text_residual.contains(forbidden),
            "NBSP PII not redacted cleanly in outbound text (`{input}`): handles={text_handles} residual={text_residual:?}"
        );
        let payload = json!({ "note": input }).to_string();
        let out_json: Value =
            serde_json::from_slice(&client.redact_outbound_json(payload.into_bytes())?)?;
        let note = out_json["note"].as_str().ok_or("note string")?;
        let (json_handles, json_residual) = strip_validated_handles(note);
        assert!(
            json_handles >= 1 && !json_residual.contains(forbidden),
            "NBSP PII not redacted cleanly in outbound JSON (`{input}`): handles={json_handles} residual={json_residual:?}"
        );
    }

    let cf_cases = [
        ("ИНН 7707\u{200E}083893", "7707"),
        ("СНИЛС 112-\u{202E}233-445 95", "233"),
        ("Ива\u{061C}нов Иван Иванович", "Иван"),
    ];
    for (input, forbidden) in cf_cases {
        let out = String::from_utf8(client.redact_outbound_text(input.as_bytes().to_vec())?)?;
        let (handles, residual) = strip_validated_handles(&out);
        assert!(
            handles >= 1 && !residual.contains(forbidden),
            "Unicode Cf PII not redacted cleanly (`{input}`): handles={handles} residual={residual:?}"
        );
    }

    for split_payload in [
        json!({"parts": [{"text": "112-233-445"}, {"text": "\u{00A0}95"}]}),
        json!({"parts": [{"text": "ИНН 7707"}, {"text": "\u{200E}083893"}]}),
    ] {
        let res = client.redact_outbound_json(split_payload.to_string().into_bytes());
        assert!(
            matches!(res, Err(ProxyError::ResidualPii)),
            "expected ResidualPii for {split_payload}, got {res:?}"
        );
    }

    let benign = "Норма\u{00A0}3.9–5.5\u{00A0}ммоль/л";
    let benign_out = String::from_utf8(client.redact_outbound_text(benign.as_bytes().to_vec())?)?;
    assert_eq!(benign_out, benign);

    // Unified predicates shared with broxy-scanner preserve proxy's ASCII distinction.
    assert!(broxy_scanner::is_horizontal_space(' '));
    assert!(broxy_scanner::is_horizontal_space('\t'));
    assert!(!is_non_ascii_horizontal_space(' '));
    assert!(!is_non_ascii_horizontal_space('\t'));
    assert!(is_non_ascii_horizontal_space('\u{00A0}'));
    assert!(is_non_ascii_horizontal_space('\u{202F}'));
    assert!(is_unicode_format_char('\u{200E}'));
    assert!(broxy_scanner::is_format_char('\u{200E}'));

    actor.shutdown();
    Ok(())
}

#[test]
fn item7_proxy_http_and_ipc_errors_are_static_without_echo_lengths_or_offsets() -> TestResult {
    // 1. Domain Display errors must never echo raw inputs or exact limits.
    let err_up = ProxyError::InvalidUpstream("https://user:CANARY_UP@evil.test/secret".into())
        .to_string();
    assert!(!err_up.contains("CANARY_UP") && !err_up.contains("evil.test"), "{err_up}");

    let err_big = ProxyError::BodyTooLarge { limit: 777_123 }.to_string();
    assert!(!err_big.contains("777123") && !err_big.contains("777_123"), "{err_big}");

    let err_status = HttpResponseHead::parse_head(b"HTTP/1.1 CANARY_STATUS OK\r\n\r\n")
        .expect_err("bad status")
        .to_string();
    assert!(!err_status.contains("CANARY_STATUS"), "{err_status}");

    let bad_req = HttpRequest {
        method: "POST".into(),
        path: "/".into(),
        version: "HTTP/1.1".into(),
        headers: vec![("Content-Length".into(), "CANARY_CL".into())],
        body: Vec::new(),
    };
    let err_cl = bad_req.content_length().expect_err("bad cl").to_string();
    assert!(!err_cl.contains("CANARY_CL"), "{err_cl}");

    let mut dec = ChunkedDecoder::new(1024);
    dec.push(b"CANARY_HEX\r\n")?;
    let err_hex = dec.next_step().expect_err("bad hex").to_string();
    assert!(!err_hex.contains("CANARY_HEX"), "{err_hex}");

    let denial = RuEgressPolicy::RuSovereign {
        allow_hosts: Vec::new(),
    }
    .check_egress_host("canary-host.example")
    .expect_err("denied")
    .to_string();
    assert!(
        denial.contains("ru-sovereign") && !denial.contains("canary-host.example"),
        "{denial}"
    );

    let mut aliaser = SessionTokenAliaser::with_capacity(1);
    let _ = aliaser.encode(concat!("{{ref:", "pii_01234567}}"))?;
    let err_cap = aliaser
        .encode(concat!("{{ref:", "pii_89abcdef}}"))
        .expect_err("capacity")
        .to_string();
    assert!(!err_cap.contains("limit=1") && !err_cap.contains('1'), "{err_cap}");

    let err_sink = RuGuardActor::spawn(
        RuGuardConfig {
            authorized_sinks: vec!["CANARY SINK!".into()],
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )
    .err()
    .ok_or("expected invalid sink")?
    .to_string();
    assert!(!err_sink.contains("CANARY"), "{err_sink}");

    // 2. Live HTTP proxy 413, 415, 403, 400 responses stay static.
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        broxy_ops::AntiSpinConfig::default(),
    )?;
    let proxy = ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: "https://canary-egress.example".into(),
            max_body_bytes: 777,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: ScanPolicy::default(),
        },
        ProxyRuntimeOptions {
            ru_egress: RuEgressPolicy::RuSovereign {
                allow_hosts: Vec::new(),
            },
            ..ProxyRuntimeOptions::default()
        },
        daemon.client(),
    )?;
    let send_raw = |raw: &[u8]| -> Result<String, Box<dyn Error>> {
        let mut s = TcpStream::connect(proxy.local_addr())?;
        // Proxy rejects oversized headers (400) or body (413) and closes early;
        // unread client bytes in the kernel buffer can trigger EPIPE/ECONNRESET on Linux.
        let _ = s.write_all(raw);
        let _ = s.flush();
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(err)
                    if err.kind() == std::io::ErrorKind::ConnectionReset && !out.is_empty() =>
                {
                    break;
                }
                Err(err) => return Err(err.into()),
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    };

    // 413: headers alone trigger Content-Length check; must not echo `777`.
    let resp_413 =
        send_raw(b"POST /v1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 900\r\n\r\n")?;
    assert!(resp_413.starts_with("HTTP/1.1 413") && !resp_413.contains("777"), "{resp_413}");

    // 403: must keep `ru-sovereign` and must NOT echo `canary-egress.example`.
    let resp_403 = send_raw(b"GET /v1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")?;
    assert!(
        resp_403.starts_with("HTTP/1.1 403")
            && resp_403.contains("ru-sovereign")
            && !resp_403.contains("canary-egress.example"),
        "{resp_403}"
    );

    // 400 oversized header: exact 64 KiB without terminator avoids unread-byte TCP RST,
    // and response must not echo `64 KiB` or header text.
    let hdr_prefix = "GET / HTTP/1.1\r\nX-Canary: ";
    let big_hdr = format!("{hdr_prefix}{}", "X".repeat(64 * 1024 - hdr_prefix.len()));
    let resp_400 = send_raw(big_hdr.as_bytes())?;
    assert!(
        resp_400.starts_with("HTTP/1.1 400")
            && !resp_400.contains("64 KiB")
            && !resp_400.contains("X-Canary"),
        "{resp_400}"
    );
    proxy.shutdown();

    // 415 compressed outbound body: must not echo Content-Encoding token.
    let proxy2 = ProxyServer::bind(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: "http://127.0.0.1:9".into(),
            max_body_bytes: 1024,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: ScanPolicy::default(),
        },
        daemon.client(),
    )?;
    let mut s = TcpStream::connect(proxy2.local_addr())?;
    let _ = s.write_all(
        b"POST /v1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Encoding: canary_gzip_token\r\nContent-Length: 4\r\n\r\ntest",
    );
    let _ = s.flush();
    let mut resp_415 = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => resp_415.extend_from_slice(&buf[..n]),
            Err(err)
                if err.kind() == std::io::ErrorKind::ConnectionReset && !resp_415.is_empty() =>
            {
                break;
            }
            Err(err) => return Err(err.into()),
        }
    }
    let resp_415 = String::from_utf8_lossy(&resp_415);
    assert!(
        resp_415.starts_with("HTTP/1.1 415") && !resp_415.contains("canary_gzip_token"),
        "{resp_415}"
    );
    proxy2.shutdown();

    // 3. Live IPC server malformed JSON and LogZoom errors must not echo input or coordinates.
    let tmp = TestTempDir::new("ipc")?;
    let ipc_sock = tmp.path().join("ipc.sock");
    let ipc = IpcServer::bind(ipc_sock.clone(), daemon.client())?;
    let send_ipc = |payload: &str| -> Result<String, Box<dyn Error>> {
        let mut u = UnixStream::connect(&ipc_sock)?;
        u.write_all(payload.as_bytes())?;
        u.write_all(b"\n")?;
        u.flush()?;
        let mut reply = String::new();
        BufReader::new(u).read_line(&mut reply)?;
        Ok(reply)
    };
    let ipc_reply = send_ipc("{\"CANARY_IPC\": broken}")?;
    assert!(
        !ipc_reply.contains("CANARY_IPC")
            && !ipc_reply.contains("line")
            && !ipc_reply.contains("column"),
        "{ipc_reply}"
    );

    let ingest_reply: Value = serde_json::from_str(&send_ipc(
        &json!({"op": "log_ingest", "raw": "alpha\nbeta\ngamma\n"}).to_string(),
    )?)?;
    let log_handle = ingest_reply["handle"]
        .as_str()
        .ok_or("expected ingested log handle")?;

    // LogSlice invalid range via actor state (`state.rs:92`) must stay static without `777`/`333`.
    let actor_range = daemon.client().handle_ipc(IpcRequest::LogSlice {
        handle: log_handle.to_owned(),
        start: 777,
        end: 333,
    })?;
    match actor_range {
        IpcResponse::Error {
            message,
            code: Some(IpcErrorCode::InvalidRequest),
        } => {
            assert_eq!(message, "invalid 1-based line range");
            assert!(!message.contains("777") && !message.contains("333"));
        }
        other => return Err(format!("expected static InvalidRange error, got {other:?}").into()),
    }

    // Wire LogSlice invalid range also stays static without echoing `777`/`333`.
    let range_reply = send_ipc(
        &json!({"op": "log_slice", "handle": log_handle, "start": 777, "end": 333}).to_string(),
    )?;
    assert!(
        !range_reply.contains("777") && !range_reply.contains("333"),
        "wire LogSlice range error leaked coordinates: {range_reply}"
    );

    // LogGrep invalid regex must stay static without echoing pattern or regex coordinates.
    let grep_reply = send_ipc(
        &json!({"op": "log_grep", "handle": log_handle, "pattern": "[CANARY_REGEX_BAD", "max_matches": 5}).to_string(),
    )?;
    assert!(
        grep_reply.contains("invalid grep pattern")
            && !grep_reply.contains("CANARY_REGEX_BAD")
            && !grep_reply.contains("column")
            && !grep_reply.contains("line"),
        "LogGrep pattern error leaked input/coordinates: {grep_reply}"
    );

    // Missing log handle stays static without echoing handle ID.
    let missing_handle = concat!("{{ref:", "log_deadbeef}}");
    let missing_reply = send_ipc(
        &json!({"op": "log_triage", "handle": missing_handle}).to_string(),
    )?;
    assert!(
        missing_reply.contains("log reference not found") && !missing_reply.contains("deadbeef"),
        "LogTriage missing handle leaked id: {missing_reply}"
    );

    // IPC client connect errors on distinct missing socket paths produce identical static text (zero path echo).
    // Keep these paths shorter than the bound socket so both reach the missing-file check.
    let sock_a = tmp.path().join("a.sock");
    let sock_b = tmp.path().join("b.sock");
    let conn_err_a = broxy_proxy::send_ipc_request(&sock_a, &IpcRequest::Stats)
        .expect_err("missing sock a")
        .to_string();
    let conn_err_b = broxy_proxy::send_ipc_request(&sock_b, &IpcRequest::Stats)
        .expect_err("missing sock b")
        .to_string();
    assert_eq!(conn_err_a, conn_err_b);
    assert!(
        conn_err_a.contains("IPC socket not found")
            && !conn_err_a.contains("a.sock")
            && !conn_err_a.contains(&tmp.path().display().to_string()),
        "IPC connect error echoed socket path: {conn_err_a}"
    );
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

//! Track 6A regression tests for Items 1, 2, 3, 4, and 7 in `broxy-proxy`:
//! - Item 1: Unclosed `{{ref:x` before EOF does not suspend parsing/redaction/verification.
//! - Item 2: `SafePreserved` (`module_name`, `НомерДокумента`) checked identically across all 4 JSON modes.
//! - Item 3: `ParsedUpstream` extracts `authority`/`host`; query & fragment never match allowed domains.
//! - Item 4: Unified NBSP & Unicode `Cf` normalization in `RuGuardActor` and residual checks.
//! - Item 7: Static proxy/HTTP/IPC errors without input echo, exact lengths/limits, or offsets.

#[path = "track6a_hardening/diagnostics.rs"]
mod diagnostics;
#[path = "track6a_hardening/preserved_fields.rs"]
mod preserved_fields;
#[path = "track6a_hardening/upstream_and_unicode.rs"]
mod upstream_and_unicode;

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
    let mut store_vault =
        Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([6; 32]));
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

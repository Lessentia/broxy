//! HTTP framing and checks for the proxy end-to-end fixtures.

use super::*;

pub(super) type TestResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub(super) fn head(stream: &mut impl Read) -> TestResult<String> {
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") {
        if buf.len() >= 65536 {
            return Err("oversized fixture header".into());
        }
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        buf.push(byte[0]);
    }
    Ok(String::from_utf8(buf)?)
}

pub(super) fn read_fixture_request(stream: &mut impl Read) -> TestResult<(String, Vec<u8>)> {
    let header = head(stream)?;
    let len = header
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))
        .ok_or("no length")?
        .parse::<usize>()?;
    if len > 1024 * 1024 {
        return Err("oversized fixture body".into());
    }
    let mut body = vec![0; len];
    stream.read_exact(&mut body)?;
    Ok((header, body))
}

pub(super) fn without_fixture_host(
    request: &str,
    addr: std::net::SocketAddr,
) -> TestResult<String> {
    // A randomly assigned port can contain the fixture PIN. Only exclude the
    // exact Host generated for this listener, keeping the request line intact.
    let (line, headers) = request.split_once("\r\n").ok_or("no request line")?;
    let rest = headers
        .strip_prefix(&format!("Host: {addr}\r\n"))
        .ok_or("unexpected upstream Host")?;
    Ok(format!("{line}\r\n{rest}"))
}

#[test]
fn only_the_exact_fixture_host_is_exempt() -> TestResult<()> {
    let addr = "127.0.0.1:41234".parse()?;
    let head = format!("POST / HTTP/1.1\r\nHost: {addr}\r\n");
    assert!(!without_fixture_host(&head, addr)?.contains("1234"));
    let extra = format!("{head}X-Test: 1234\r\n\r\n");
    assert!(without_fixture_host(&extra, addr)?.contains("1234"));
    assert!(without_fixture_host(&head, "127.0.0.1:49876".parse()?).is_err());
    Ok(())
}

#[test]
fn fixture_requires_the_entire_declared_body() -> TestResult<()> {
    let head = b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\n12";
    let mut split = head.as_slice().chain(&b"34"[..]);
    assert_eq!(read_fixture_request(&mut split)?.1, b"1234");
    assert!(read_fixture_request(&mut head.as_slice()).is_err());
    Ok(())
}

pub(super) fn exposes_marker(
    text: &str,
    marker: &str,
    live: impl Fn(&broxy_vault::RefHandle) -> bool,
) -> bool {
    // A session-salted ID can contain a fixture PIN. Every occurrence outside
    // a canonical, live handle is still a failure, including adjacent text.
    text.match_indices(marker).any(|(start, _)| {
        !broxy_vault::iter_handles(text).any(|span| {
            start >= span.start + broxy_vault::HANDLE_PREFIX.len()
                && start + marker.len() <= span.end - broxy_vault::HANDLE_SUFFIX.len()
                && !span.handle.as_str().contains('|')
                && live(&span.handle)
        })
    })
}

pub(super) fn known_ref(
    client: &broxy_proxy::SessionClient,
    handle: &broxy_vault::RefHandle,
) -> bool {
    if !handle.is_tainted() {
        return client.vault_resolve_clean(handle).is_ok();
    }
    // The credential field preserves an exact live handle and seals an unknown
    // one. Never request the underlying secret. An error fails the check.
    let probe = serde_json::json!({"password": handle.as_str()}).to_string();
    client
        .redact_json_body(probe.as_bytes().to_vec())
        .is_ok_and(|redacted| redacted == probe.as_bytes())
}

#[test]
fn only_live_ids_may_coincide_with_numeric_markers() -> Result<(), Box<dyn std::error::Error>> {
    use broxy_vault::RefHandle;
    let handle = RefHandle::build(RefKind::Secret, "12349876", b"")?;
    let wire = handle.as_str();
    for marker in ["1234", "9876"] {
        let known = |h: &RefHandle| h == &handle;
        assert!(!exposes_marker(wire, marker, known));
        assert!(exposes_marker(wire, marker, |_| false));
        assert!(exposes_marker(&format!("前{marker}{wire}"), marker, known));
        assert!(exposes_marker(&format!("{wire}{marker}"), marker, known));
        assert!(exposes_marker(
            &format!("{{{{ref:sec_{marker}!}}}}"),
            marker,
            known
        ));
    }
    Ok(())
}

#[test]
fn marker_exception_requires_the_current_session() -> Result<(), Box<dyn std::error::Error>> {
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let client = daemon.client();
    let unknown = broxy_vault::RefHandle::build(RefKind::Secret, "12349876", b"")?;
    let live_in_session = |h: &broxy_vault::RefHandle| known_ref(&client, h);
    assert!(exposes_marker(unknown.as_str(), "1234", live_in_session));
    let live = client.vault_put(RefKind::Secret, b"synthetic fixture")?;
    assert!(known_ref(&client, &live));
    let clean = client.vault_put(RefKind::Sha256, b"synthetic digest")?;
    assert!(known_ref(&client, &clean));
    daemon.shutdown();
    Ok(())
}

pub(super) fn assert_vaulted_fields(daemon: &SessionDaemon, body: &str, upstream_seen: &str) {
    // Bind all four short or handle-shaped inputs to the exact vaulted bytes.
    let original: serde_json::Value = serde_json::from_str(body).expect("fixture JSON");
    let (_, sent) = upstream_seen.split_once("\r\n\r\n").expect("HTTP body");
    let actual: serde_json::Value = serde_json::from_str(sent).expect("upstream JSON");
    for path in [
        "/user_data/short_auth/pin",
        "/user_data/numeric_pw/password",
        "/user_data/forged_preview/password",
        "/user_data/forged_preview/api_key",
    ] {
        let field = original.pointer(path).expect("fixture field");
        let raw = field
            .as_str()
            .map_or_else(|| field.to_string(), str::to_owned);
        let expected = daemon
            .client()
            .vault_put(RefKind::Secret, raw.as_bytes())
            .expect("deduplicate original field");
        assert_eq!(
            actual.pointer(path).and_then(serde_json::Value::as_str),
            Some(expected.as_str())
        );
    }
}

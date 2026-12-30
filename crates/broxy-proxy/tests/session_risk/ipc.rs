use super::http::{Harness, Result, Scope};
use broxy_proxy::domain::session_risk::{RiskSummary, Verdict};
use broxy_proxy::{
    ContourRpcOp, IpcRequest, IpcResponse, IpcServer, SessionId, SessionScope, mint_contour_token,
    send_contour_rpc, send_ipc_capabilities, send_ipc_request, send_scoped_ipc_request,
};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Duration;

pub(super) fn summary(scope: &Scope) -> Result<RiskSummary> {
    scope
        .session
        .session_risk_summary()?
        .ok_or("missing risk state".into())
}

pub(super) fn admit(server: &IpcServer, id: &SessionId, text: &str) -> Result<IpcResponse> {
    Ok(send_scoped_ipc_request(
        server.socket_path(),
        id,
        &IpcRequest::AdmitTurn { text: text.into() },
    )?)
}

fn denied(response: IpcResponse, expected: &str) {
    assert!(matches!(response, IpcResponse::Error { message, .. } if message == expected));
}

#[test]
fn only_live_scoped_bindings_admit_and_other_ipc_never_observes() -> Result {
    let harness = Harness::new(Default::default())?;
    let a = harness.bind("alpha")?;
    let dir = super::support::socket_dir()?;
    let server = IpcServer::bind(dir.path().join("risk"), a.session.clone())?;
    let socket = server.socket_path();
    assert!(send_ipc_capabilities(socket)?.supports_session_risk());
    let text = "фельдшер Москва миастения";
    let unscoped = IpcRequest::AdmitTurn { text: text.into() };
    assert!(send_ipc_request(socket, &unscoped).is_err());
    let mut stream = UnixStream::connect(server.socket_path())?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    writeln!(stream, "{}", serde_json::to_string(&unscoped)?)?;
    denied(
        serde_json::from_reader(stream)?,
        "protected session required",
    );
    let id = SessionId::parse("alpha")?;
    let other = SessionId::parse("other")?;
    denied(admit(&server, &other, text)?, "protected session required");
    let disabled = broxy_proxy::RuGuardActor::spawn(Default::default(), Default::default())?;
    a.session
        .with_scope(SessionScope::Scoped(other.clone()))
        .attach_ru_guard(disabled.client(), mint_contour_token()?)?;
    denied(admit(&server, &other, text)?, "protected session required");
    assert_eq!(
        a.session
            .with_scope(SessionScope::Scoped(other))
            .session_risk_summary()?,
        None
    );
    for request in [
        IpcRequest::Redact { text: text.into() },
        IpcRequest::CheckVaultLeaks { text: text.into() },
        IpcRequest::Stats,
    ] {
        let reply = send_scoped_ipc_request(socket, &id, &request)?;
        assert!(!matches!(reply, IpcResponse::Error { .. }));
    }
    assert_eq!(a.session.session_risk_summary()?, None);
    denied(admit(&server, &id, text)?, "[BLOCKED_SESSION_RISK]");
    assert!(matches!(
        send_scoped_ipc_request(
            socket,
            &id,
            &IpcRequest::Redact {
                text: "safe".into()
            }
        )?,
        IpcResponse::Text { .. }
    ));
    drop(a);
    denied(admit(&server, &id, text)?, "protected session required");
    Ok(())
}

#[test]
fn contour_authorizes_before_observing_and_observes_before_redaction() -> Result {
    let harness = Harness::new(Default::default())?;
    let scope = harness.bind("owner")?;
    let dir = super::support::socket_dir()?;
    let ipc = IpcServer::bind(dir.path().join("risk"), scope.session.clone())?;
    let socket = ipc.socket_path();
    let Some(token) = scope.proxy.contour_token() else {
        return Err("missing contour token".into());
    };
    let text = |body: &str| ContourRpcOp::RedactText { body: body.into() };
    let json = |body: &str| ContourRpcOp::RedactJson {
        body: serde_json::json!({"messages":[{"role":"user","content":body}]}).to_string(),
    };
    assert!(send_contour_rpc(socket, &mint_contour_token()?, text("миастения")).is_err());
    assert_eq!(scope.session.session_risk_summary()?, None);
    send_contour_rpc(socket, token, text("фельдшер"))?;
    assert_eq!(summary(&scope)?.cumulative_bits, 9);
    send_contour_rpc(socket, token, json("Москва"))?;
    assert_eq!(summary(&scope)?.cumulative_bits, 15);
    assert_eq!(
        admit(&ipc, &SessionId::parse("owner")?, "Москва")?,
        IpcResponse::Ok
    );
    assert_eq!(summary(&scope)?.unique_turns, 2);
    for op in [json("миастения"), text("request after block")] {
        assert!(matches!(
            send_contour_rpc(socket, token, op),
            Err(broxy_proxy::ProxyError::InvalidHttp(msg)) if msg == "[BLOCKED_SESSION_RISK]"
        ));
    }
    assert_eq!(summary(&scope)?.cumulative_bits, 25);
    send_contour_rpc(socket, token, ContourRpcOp::AuditJson)?;
    assert!(scope.post("text/plain", "safe")?);
    assert_eq!(harness.count(), 0);
    Ok(())
}

#[test]
fn ipc_overflow_latches_until_ttl_without_losing_binding() -> Result {
    let harness = Harness::new(broxy_vault::VaultConfig {
        ttl_ms: 500,
        ..Default::default()
    })?;
    let a = harness.bind("ttl")?;
    let dir = super::support::socket_dir()?;
    let ipc = IpcServer::bind(dir.path().join("risk"), a.session.clone())?;
    let id = SessionId::parse("ttl")?;
    let messages = (1..=64)
        .map(|age| super::message(&format!("{age} лет")))
        .collect::<Vec<_>>();
    assert!(!a.chat(&messages)?);
    assert_eq!(admit(&ipc, &id, "64 лет")?, IpcResponse::Ok);
    denied(admit(&ipc, &id, "65 лет")?, "[BLOCKED_SESSION_RISK]");
    assert_eq!(summary(&a)?.verdict, Verdict::Saturated);
    assert!(a.post("text/plain", "safe")?);
    std::thread::sleep(Duration::from_millis(550));
    assert_eq!(admit(&ipc, &id, "Москва")?, IpcResponse::Ok);
    assert_eq!(summary(&a)?.cumulative_bits, 6);
    Ok(())
}

#[test]
fn old_daemon_sees_only_capability_query() -> Result {
    let dir = super::support::socket_dir()?;
    let path = dir.path().join("legacy");
    let listener = UnixListener::bind(&path)?;
    let task = std::thread::spawn(move || -> Result {
        let (mut peer, _) = listener.accept()?;
        peer.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut query = String::new();
        BufReader::new(&peer).read_line(&mut query)?;
        assert_eq!(query.trim(), r#"{"query":"capabilities"}"#);
        writeln!(
            peer,
            "{}",
            serde_json::json!({
                "protocol_version":2,"server_version":"old","capabilities":["session_isolation"],
                "session_isolation":true,"mitm_supported":true,"tool_guard_supported":true
            })
        )?;
        assert_eq!(peer.read(&mut [0])?, 0);
        listener.set_nonblocking(true)?;
        assert!(matches!(listener.accept(), Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
        Ok(())
    });
    let response = send_scoped_ipc_request(
        &path,
        &SessionId::parse("owner")?,
        &IpcRequest::AdmitTurn {
            text: "private".into(),
        },
    );
    task.join().map_err(|_| "legacy mock failed")??;
    assert!(
        matches!(response, Err(broxy_proxy::ProxyError::IpcProtocol(msg)) if msg.contains("session_risk.v1"))
    );
    Ok(())
}

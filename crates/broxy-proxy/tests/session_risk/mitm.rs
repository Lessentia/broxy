//! The watched CONNECT path dials TCP before admission. Inspect every byte on that socket.
use super::http::{Harness, Result};
use super::ipc::{admit, summary};
use broxy_proxy::{
    CaAuthority, ContourToggle, IpcRequest, IpcResponse, IpcServer, ProxyConfig,
    ProxyRuntimeOptions, ProxyServer, RuGuardConfig, SessionId, WatchHostsPolicy,
    send_scoped_ipc_request,
};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::ServerName;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

fn post_connect(proxy: SocketAddr, target: SocketAddr, ca: &CaAuthority) -> Result<String> {
    let mut roots = RootCertStore::empty();
    roots.add(ca.certificate())?;
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut tcp = TcpStream::connect(proxy)?;
    tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
    write!(tcp, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n")?;
    let established = b"HTTP/1.1 200 Connection Established\r\n\r\n";
    let mut head = [0; 39];
    tcp.read_exact(&mut head)?;
    assert_eq!(&head, established);
    let conn = ClientConnection::new(Arc::new(config), ServerName::try_from("127.0.0.1")?)?;
    let mut tls = StreamOwned::new(conn, tcp);
    // Neither untrusted selector may transfer this observation to B.
    let body = serde_json::json!({"session_id":"beta","content":"миастения"}).to_string();
    write!(
        tls,
        "POST /v1/chat HTTP/1.1\r\nHost: {target}\r\nX-Broxy-Session-Id: beta\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )?;
    let mut reply = String::new();
    tls.read_to_string(&mut reply)?;
    Ok(reply)
}

#[test]
fn http_then_ipc_then_watched_connect_blocks_before_upstream_bytes() -> Result {
    let harness = Harness::new(Default::default())?;
    let a = harness.bind("alpha")?;
    let b = harness.bind("beta")?;
    let dir = super::support::socket_dir()?;
    let ipc = IpcServer::bind(dir.path().join("risk"), a.session.clone())?;
    let id = SessionId::parse("alpha")?;
    assert!(!a.post("text/plain", "фельдшер")?);
    assert_eq!(summary(&a)?.cumulative_bits, 9);
    for text in ["фельдшер", "Москва", "  Москва "] {
        assert_eq!(admit(&ipc, &id, text)?, IpcResponse::Ok);
    }
    assert_eq!(
        (summary(&a)?.unique_turns, summary(&a)?.cumulative_bits),
        (2, 15)
    );

    let ca = Arc::new(CaAuthority::generate()?);
    let proxy = ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        },
        ProxyRuntimeOptions {
            ca: Some(Arc::clone(&ca)),
            watch_hosts: WatchHostsPolicy {
                watch_hosts: vec!["127.0.0.1".into()],
                bypass_hosts: vec![],
            },
            allow_loopback_connect: true,
            ru_guard: RuGuardConfig {
                enabled: ContourToggle::On,
                ..Default::default()
            },
            ..Default::default()
        },
        a.session.clone(),
    )?;
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let reply = post_connect(proxy.local_addr(), upstream.local_addr()?, &ca)?;
    assert!(reply.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert!(reply.ends_with("\r\n\r\n[BLOCKED_SESSION_RISK]"));
    upstream.set_nonblocking(true)?;
    let (mut pinned, _) = upstream.accept()?;
    pinned.set_read_timeout(Some(Duration::from_secs(2)))?;
    assert_eq!(pinned.read(&mut [0])?, 0);
    assert_eq!(summary(&a)?.cumulative_bits, 25);
    assert_eq!(b.session.session_risk_summary()?, None);
    assert!(!b.post("text/plain", "миастения")?);
    assert_eq!(summary(&b)?.cumulative_bits, 10);
    assert_eq!(harness.count(), 2);
    assert!(matches!(
        send_scoped_ipc_request(ipc.socket_path(), &id, &IpcRequest::Burn)?,
        IpcResponse::Burned { .. }
    ));
    assert_eq!(a.session.session_risk_summary()?, None);
    assert_eq!(summary(&b)?.cumulative_bits, 10);
    assert_eq!(admit(&ipc, &id, "миастения")?, IpcResponse::Ok);
    Ok(())
}

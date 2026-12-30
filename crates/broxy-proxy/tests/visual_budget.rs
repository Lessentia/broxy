use broxy_proxy::domain::visual_proto::budget::{VisualBudget, VisualLimit};
use broxy_proxy::{MAX_VISUAL_INPUT_BYTES, MAX_VISUAL_OUTPUT_BYTES};
use std::time::Duration;

#[test]
fn exact_budgets_and_first_excess_are_distinct() {
    let timeout = Duration::from_millis(500);
    let mut budget = VisualBudget::new(timeout);
    let now = Duration::ZERO;
    assert_eq!(budget.admit_input(1, now), Ok(()));
    assert_eq!(budget.admit_input(MAX_VISUAL_INPUT_BYTES - 1, now), Ok(()));
    assert_eq!(budget.admit_input(1, now), Err(VisualLimit::InputBytes));
    assert_eq!(budget.admit_output(MAX_VISUAL_OUTPUT_BYTES, now), Ok(()));
    assert_eq!(budget.admit_output(1, now), Err(VisualLimit::OutputBytes));
    assert_eq!(
        budget.admit_input(usize::MAX, now),
        Err(VisualLimit::InputBytes)
    );
    let mut budget = VisualBudget::new(timeout);
    for _ in 0..16 {
        assert_eq!(budget.admit_input(1, now), Ok(()));
    }
    assert_eq!(budget.admit_input(1, now), Err(VisualLimit::Attachments));
    assert_eq!(
        budget.admit_output(1, timeout - Duration::from_nanos(1)),
        Ok(())
    );
    assert_eq!(budget.admit_output(1, timeout), Err(VisualLimit::Deadline));
    assert_eq!(budget.admit_input(1, timeout), Err(VisualLimit::Deadline));
}

mod support;

use broxy_proxy::{
    ContourToggle, FreeTextGuardMode, ProxyConfig, ProxyRuntimeOptions, ProxyServer, RuGuardConfig,
    SessionDaemon, VisualMediaKind, VisualRequest, VisualResponse, encode_base64,
};
use serde_json::{Value, json};
use std::fs::{self, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::thread;
use std::time::Instant;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";
const TIMEOUT: Duration = Duration::from_secs(20);

fn png(len: usize) -> Vec<u8> {
    let mut bytes = PNG.to_vec();
    bytes.resize(len, 1);
    bytes
}

fn image(size: usize) -> Value {
    json!({"image_url": format!("data:image/png;base64,{}", encode_base64(&png(size)))})
}

fn post(proxy: &ProxyServer, body: &str) -> Result<String> {
    let mut tcp = TcpStream::connect(proxy.local_addr())?;
    tcp.set_read_timeout(Some(TIMEOUT))?;
    tcp.set_write_timeout(Some(TIMEOUT))?;
    write!(
        tcp,
        "POST / HTTP/1.1\r\nHost: local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    let mut reply = String::new();
    tcp.read_to_string(&mut reply)?;
    Ok(reply)
}

fn bind_proxy(
    daemon: &SessionDaemon,
    upstream: &TcpListener,
    socket: Option<&Path>,
    timeout_ms: u64,
) -> Result<ProxyServer> {
    Ok(ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: format!("http://{}", upstream.local_addr()?),
            ..Default::default()
        },
        ProxyRuntimeOptions {
            ru_guard: RuGuardConfig {
                enabled: ContourToggle::On,
                free_text: FreeTextGuardMode::AllowAfterGate1Ack,
                visual_socket: socket.map(Path::to_owned),
                visual_timeout_ms: timeout_ms,
                ..Default::default()
            },
            ..Default::default()
        },
        daemon.client(),
    )?)
}

fn listen(path: &Path) -> Result<UnixListener> {
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok(listener)
}

enum Reply {
    Png(usize),
    Slow,
    Partial,
    Eof,
    Oom,
}

fn serve(peer: &mut UnixStream, mode: Reply) -> Result {
    peer.set_read_timeout(Some(TIMEOUT))?;
    peer.set_write_timeout(Some(TIMEOUT))?;
    let req: VisualRequest = serde_json::from_reader(std::io::BufReader::new(&mut *peer))?;
    let id = req.request_id;
    let reply = match mode {
        Reply::Png(len) => VisualResponse::sanitized(id, VisualMediaKind::Png, &png(len), vec![]),
        Reply::Slow => {
            thread::sleep(Duration::from_millis(375));
            VisualResponse::sanitized(id, VisualMediaKind::Png, PNG, vec![])
        }
        Reply::Partial => return Ok(peer.write_all(b"{\"protocol\":")?),
        Reply::Eof => return Ok(()),
        Reply::Oom => VisualResponse::fail_closed(id, "out of memory"),
    };
    let buf = serde_json::to_vec(&reply)?;
    match peer.write_all(&buf) {
        Err(e) if matches!(mode, Reply::Slow) && e.kind() == ErrorKind::BrokenPipe => Ok(()),
        other => Ok(other?),
    }
}

fn rejected(body: Value, timeout: u64, replies: Vec<Reply>) -> Result<Duration> {
    let dir = support::socket_dir()?;
    let path = dir.path().join("v");
    let socket = listen(&path)?;
    socket.set_nonblocking(true)?;
    let daemon = SessionDaemon::spawn_default()?;
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    upstream.set_nonblocking(true)?;
    let proxy = bind_proxy(&daemon, &upstream, Some(&path), timeout)?;
    let body = body.to_string();
    let (reply, elapsed) = thread::scope(|s| -> Result<_> {
        let http = s.spawn(|| -> Result<_> {
            let start = Instant::now();
            let response = post(&proxy, &body)?;
            Ok((response, start.elapsed()))
        });
        let mut expected = replies.into_iter();
        while !http.is_finished() {
            match socket.accept() {
                Ok((mut peer, _)) => {
                    serve(&mut peer, expected.next().ok_or("unexpected sidecar call")?)?;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1))
                }
                Err(e) => return Err(e.into()),
            }
        }
        assert_eq!(expected.len(), 0);
        http.join().map_err(|_| "HTTP worker failed")?
    })?;
    assert!(reply.starts_with("HTTP/1.1 415 Unsupported Media Type\r\n"));
    assert!(matches!(upstream.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock));
    Ok(elapsed)
}

#[test]
fn slow_siblings_share_one_deadline() -> Result {
    let elapsed = rejected(
        json!([image(8), image(8)]),
        500,
        vec![Reply::Slow, Reply::Slow],
    )?;
    assert!(elapsed < Duration::from_millis(730), "{elapsed:?}");
    Ok(())
}

#[test]
fn input_limit_plus_one_across_different_envelopes_stops_before_second_call() -> Result {
    let second = encode_base64(&png(9));
    let body = json!([image(MAX_VISUAL_INPUT_BYTES - 8),
        {"inlineData":{"mimeType":"image/png","data":second}}]);
    rejected(body, 15_000, vec![Reply::Png(8)])?;
    Ok(())
}

#[test]
fn output_limit_plus_one_stops_before_upstream() -> Result {
    rejected(
        json!([image(8), image(8)]),
        15_000,
        vec![Reply::Png(MAX_VISUAL_OUTPUT_BYTES - 8), Reply::Png(9)],
    )?;
    Ok(())
}

#[test]
fn seventeen_equal_attachments_still_count_separately() -> Result {
    let body = json!({"messages":vec![image(8);17]});
    rejected(body, 5000, (0..16).map(|_| Reply::Png(8)).collect())?;
    Ok(())
}

#[test]
fn partial_reply_eof_and_sidecar_memory_failure_do_not_forward() -> Result {
    for failure in [Reply::Partial, Reply::Eof, Reply::Oom] {
        rejected(image(8), 1000, vec![failure])?;
    }
    Ok(())
}

#[test]
fn full_connect_queue_expires_before_the_listener_accepts() -> Result {
    let dir = support::socket_dir()?;
    let path = dir.path().join("v");
    let socket = listen(&path)?;
    // SAFETY: this is a live listening socket. Linux permits one pending peer at backlog zero.
    assert_eq!(unsafe { libc::listen(socket.as_raw_fd(), 0) }, 0);
    let _queued = UnixStream::connect(&path)?;
    let daemon = SessionDaemon::spawn_default()?;
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    upstream.set_nonblocking(true)?;
    let proxy = bind_proxy(&daemon, &upstream, Some(&path), 500)?;
    let (tx, rx) = std::sync::mpsc::channel();
    let release = thread::spawn(move || {
        let completed = rx.recv_timeout(Duration::from_secs(2)).is_ok();
        drop(socket);
        completed
    });
    let start = Instant::now();
    let reply = post(&proxy, &image(8).to_string())?;
    let elapsed = start.elapsed();
    let _ = tx.send(());
    assert!(release.join().map_err(|_| "release failed")?);
    assert!(elapsed >= Duration::from_millis(480) && elapsed < Duration::from_millis(1500));
    assert!(reply.starts_with("HTTP/1.1 415 "));
    assert!(matches!(upstream.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock));
    Ok(())
}

#[test]
fn disabled_visual_never_contacts_socket_and_text_still_forwards() -> Result {
    let dir = support::socket_dir()?;
    let path = dir.path().join("v");
    let socket = listen(&path)?;
    socket.set_nonblocking(true)?;
    let daemon = SessionDaemon::spawn_default()?;
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    upstream.set_nonblocking(true)?;
    let proxy = bind_proxy(&daemon, &upstream, None, 500)?;
    assert!(post(&proxy, &image(8).to_string())?.starts_with("HTTP/1.1 415 "));
    assert!(matches!(upstream.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock));
    thread::scope(|s| -> Result {
        let http = s.spawn(|| post(&proxy, r#"{"content":"hello"}"#));
        while !http.is_finished() {
            match upstream.accept() {
                Ok((mut peer, _)) => {
                    peer.set_read_timeout(Some(Duration::from_secs(2)))?;
                    let mut buf = [0; 4096];
                    assert!(peer.read(&mut buf)? > 0);
                    peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}")?;
                    break;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1))
                }
                Err(e) => return Err(e.into()),
            }
        }
        assert!(
            http.join()
                .map_err(|_| "HTTP worker failed")??
                .starts_with("HTTP/1.1 200 ")
        );
        Ok(())
    })?;
    assert!(matches!(socket.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock));
    Ok(())
}

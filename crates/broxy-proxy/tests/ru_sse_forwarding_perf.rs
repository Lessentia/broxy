//! End-to-end equivalence, immediate TTFB streaming, and mid-stream fail-closed burn tests
//! for batched RU SSE forwarding in `broxy-proxy`.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use broxy_ops::AntiSpinConfig;
use broxy_proxy::{
    ChunkStep, ChunkedDecoder, ContourToggle, FreeTextGuardMode, IpcRequest, IpcResponse,
    ProxyConfig, ProxyError, ProxyRuntimeOptions, ProxyServer, RuEgressPolicy, RuGuardConfig,
    SessionDaemon, WireMicroTokens,
};
use broxy_ru_pii::RuEntityKind;
use broxy_scanner::{RehydratePolicy, ScanPolicy};
use broxy_vault::{RefHandle, RefKind, VaultConfig};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn start_ru_proxy(
    upstream_addr: SocketAddr,
    daemon: &SessionDaemon,
) -> Result<ProxyServer, broxy_proxy::ProxyError> {
    ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: format!("http://{upstream_addr}"),
            max_body_bytes: 4 * 1024 * 1024,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: ScanPolicy::default(),
        },
        ProxyRuntimeOptions {
            ru_egress: RuEgressPolicy::RuDeidentifiedCloud,
            wire_micro_tokens: WireMicroTokens::On,
            ru_guard: RuGuardConfig {
                enabled: ContourToggle::On,
                free_text: FreeTextGuardMode::AllowAfterGate1Ack,
                wire_micro_tokens: ContourToggle::On,
                dictionary_entities: vec![(
                    RuEntityKind::EmployeeName,
                    "Соколов Петр Сергеевич".into(),
                )],
                ..RuGuardConfig::default()
            },
            ..Default::default()
        },
        daemon.client(),
    )
}

fn post_json_request(body: &str) -> Result<Vec<u8>, ProxyError> {
    request_wire("POST", "/v1/chat/completions", body.as_bytes())
}

fn request_wire(method: &str, path: &str, body: &[u8]) -> Result<Vec<u8>, ProxyError> {
    let upstream = broxy_proxy::ParsedUpstream::parse("http://127.0.0.1")?;
    let headers = if body.is_empty() {
        Vec::new()
    } else {
        vec![("Content-Type".to_owned(), "application/json".to_owned())]
    };
    let request = broxy_proxy::HttpRequest {
        method: method.to_owned(),
        path: path.to_owned(),
        version: "HTTP/1.1".to_owned(),
        headers,
        body: Vec::new(),
    };
    Ok(request.build_upstream_wire(&upstream, body))
}

fn read_http_request(conn: &mut TcpStream) -> std::io::Result<String> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = conn.read(&mut tmp)?;
        if n == 0 {
            return Ok(String::from_utf8_lossy(&buf).into_owned());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_len = head
        .lines()
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| val.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = conn.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn decode_http_response_body(raw: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("missing HTTP header terminator")?;
    let head = std::str::from_utf8(&raw[..split])?;
    assert!(
        head.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK, got: {head}"
    );
    let body = &raw[split + 4..];
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        let mut decoder = ChunkedDecoder::new(16 * 1024 * 1024);
        decoder.push(body)?;
        let mut out = Vec::new();
        loop {
            match decoder.next_step()? {
                ChunkStep::Data(chunk) => out.extend_from_slice(&chunk),
                ChunkStep::Complete => return Ok(out),
                ChunkStep::NeedMore => return Err("incomplete chunked SSE body".into()),
            }
        }
    }
    Ok(body.to_vec())
}

fn send_raw_bytes(addr: SocketAddr, wire: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    s.write_all(wire)?;
    s.flush()?;
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out)?;
    Ok(out)
}

fn write_sse_in_chunks(
    conn: &mut TcpStream,
    body: &[u8],
    chunk_size: Option<usize>,
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    conn.write_all(head.as_bytes())?;
    match chunk_size {
        None => conn.write_all(body)?,
        Some(size) => {
            for piece in body.chunks(size) {
                conn.write_all(piece)?;
                conn.flush()?;
            }
        }
    }
    conn.flush()
}

#[path = "ru_sse_forwarding_perf/boundaries.rs"]
mod boundaries;
#[path = "ru_sse_forwarding_perf/delivery.rs"]
mod delivery;
#[path = "ru_sse_forwarding_perf/eof.rs"]
mod eof;
#[path = "ru_sse_forwarding_perf/overload.rs"]
mod overload;

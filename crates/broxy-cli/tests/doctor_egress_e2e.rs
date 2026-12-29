//! End-to-end tests separating `gate2_socket` readiness from `egress_route` policy checks
//! in `broxy doctor`, plus live proxy PII-masked round-trip verification against a local
//! sovereign HTTP upstream.

#[path = "doctor_egress_e2e/cloud.rs"]
mod cloud;
#[path = "doctor_egress_e2e/connections.rs"]
mod connections;
#[path = "doctor_egress_e2e/privacy.rs"]
mod privacy;
#[path = "doctor_egress_e2e/sovereign.rs"]
mod sovereign;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn broxy_cmd(tmp: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.current_dir(tmp)
        .env("BROXY_SESSION_MODE", "manual")
        .env("XDG_CONFIG_HOME", tmp)
        .env("HOME", tmp)
        .env_remove("BROXY_POLICY_PATH");
    cmd
}

#[derive(Clone, Copy)]
enum Gate2Mode {
    Safe,
    ProtocolMismatch,
    Stall,
}

struct MockGate2Server {
    socket: PathBuf,
    stop: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
    join: Option<JoinHandle<()>>,
}

impl MockGate2Server {
    fn spawn(socket: PathBuf, mode: Gate2Mode) -> Result<Self, std::io::Error> {
        let listener = UnixListener::bind(&socket)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let hit_counter = Arc::clone(&hits);
        let join = thread::spawn(move || {
            let mut held_stalled = Vec::new();
            while !stop_flag.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                if matches!(mode, Gate2Mode::Stall) {
                    hit_counter.fetch_add(1, Ordering::SeqCst);
                    held_stalled.push(stream);
                    continue;
                }
                let Ok(cloned) = stream.try_clone() else {
                    continue;
                };
                let mut line = String::new();
                if BufReader::new(cloned).read_line(&mut line).is_err() || line.trim().is_empty() {
                    continue;
                }
                let Ok(req) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
                    continue;
                };
                hit_counter.fetch_add(1, Ordering::SeqCst);
                let req_id = req["request_id"].as_str().unwrap_or("");
                let text = req["text"].as_str().unwrap_or("");
                let needle = "Иванов Иван Иванович";
                let reply = match mode {
                    Gate2Mode::Safe => {
                        if let Some(start_byte) = text.find(needle) {
                            serde_json::json!({
                                "protocol": "broxy.gate2.v1",
                                "request_id": req_id,
                                "verdict": "sensitive",
                                "spans": [{
                                    "start_byte": start_byte,
                                    "end_byte": start_byte + needle.len(),
                                    "text": needle,
                                    "kind": "person"
                                }]
                            })
                        } else {
                            serde_json::json!({
                                "protocol": "broxy.gate2.v1",
                                "request_id": req_id,
                                "verdict": "safe",
                                "spans": []
                            })
                        }
                    }
                    Gate2Mode::ProtocolMismatch => serde_json::json!({
                        "protocol": "broxy.gate2.invalid",
                        "request_id": "wrong-id",
                        "verdict": "safe",
                        "spans": []
                    }),
                    Gate2Mode::Stall => continue,
                };
                let _ = stream.write_all(reply.to_string().as_bytes());
                let _ = stream.flush();
            }
        });
        Ok(Self {
            socket,
            stop,
            hits,
            join: Some(join),
        })
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for MockGate2Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.socket);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

struct MockHttpUpstream {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    rx: mpsc::Receiver<String>,
    join: Option<JoinHandle<()>>,
}

impl MockHttpUpstream {
    fn spawn() -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let (tx, rx) = mpsc::channel();
        let join = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let body = read_http_body(&mut stream);
                let _ = tx.send(body.clone());
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            }
        });
        Ok(Self {
            addr,
            stop,
            rx,
            join: Some(join),
        })
    }
}

impl Drop for MockHttpUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

fn read_http_body(stream: &mut TcpStream) -> String {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;
    while let Ok(n) = stream.read(&mut chunk) {
        if n == 0 {
            break;
        }
        if let Some(slice) = chunk.get(..n) {
            raw.extend_from_slice(slice);
        }
        if header_end.is_none()
            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let head = String::from_utf8_lossy(raw.get(..pos).unwrap_or(&[]));
            for line in head.lines() {
                if let Some((name, val)) = line.split_once(':')
                    && name.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = val.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(end) = header_end
            && raw.len() >= end.saturating_add(content_len)
        {
            break;
        }
    }
    let body_bytes = header_end
        .and_then(|end| raw.get(end..end.saturating_add(content_len)))
        .unwrap_or(&[]);
    String::from_utf8_lossy(body_bytes).into_owned()
}

struct ProxyChild(Child);

impl Drop for ProxyChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn send_http_request(addr: SocketAddr, raw: &str) -> Result<String, std::io::Error> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(raw.as_bytes())?;
    stream.flush()?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    Ok(resp)
}

#[test]
fn test1_live_gate2_ready_with_refused_default_egress() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let sock = tmp.path().join("gate2.sock");
    let gate2 = MockGate2Server::spawn(sock.clone(), Gate2Mode::Safe)?;

    // Intentionally omit `[proxy] upstream` so config falls back to implicit `https://api.openai.com`.
    let cfg_path = tmp.path().join("broxy.toml");
    fs::write(
        &cfg_path,
        format!(
            "profile = \"strict\"\n[compliance.ru_152fz]\nenabled = true\ngate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;

    let out = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_path)
        .output()?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected fail-closed non-zero exit when default api.openai.com is refused under ru_sovereign"
    );
    assert!(
        gate2.hits() >= 1,
        "gate2_socket MUST still be probed live even when egress_route fails"
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains(&format!(
            "Gate 2 local verifier: READY (broxy.gate2.v1 verified on {})",
            sock.display()
        )),
        "missing Gate 2 READY line: {stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "Check gate2_socket: READY | protocol=broxy.gate2.v1 | socket={}",
            sock.display()
        )),
        "missing structured gate2_socket READY: {stdout}"
    );
    assert!(
        stdout.contains(
            "Check egress_route (Egress policy & upstream route): REFUSED | mode=ru_sovereign"
        ),
        "missing egress_route REFUSED: {stdout}"
    );
    assert!(
        stdout.contains("https://api.openai.com (default)"),
        "missing implicit default upstream marker: {stdout}"
    );
    assert!(
        stdout.contains("Remediation (egress_route):")
            && stdout.contains("http://127.0.0.1:8000")
            && stdout.contains("ru_deidentified_cloud"),
        "missing actionable remediation: {stdout}"
    );
    assert!(
        stderr.contains("egress_route=REFUSED") && stderr.contains("gate2_socket=READY"),
        "stderr must distinguish egress_route refusal from gate2 readiness: {stderr}"
    );
    Ok(())
}

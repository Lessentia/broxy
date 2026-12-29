use crate::shell::Outcome;
use broxy_proxy::DaemonCapabilities;
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub(super) fn caps_payload(extra: &[&str]) -> Outcome<String> {
    let policy = DaemonCapabilities::REPORT_POLICY;
    let mut all = vec!["present.v1", "diagnose.v2", policy];
    all.extend_from_slice(extra);
    let caps = serde_json::to_string(&all)?;
    Ok(format!(
        r#"{{"protocol_version":2,"server_version":"0.2.7","capabilities":{caps},"session_isolation":true,"mitm_supported":true,"tool_guard_supported":true,"command_ingest_supported":true}}"#
    ))
}

type CapsServer = JoinHandle<io::Result<()>>;

fn read_caps_line(stream: &mut UnixStream, deadline: Instant) -> io::Result<()> {
    let mut line = [0; 1024];
    let mut len = 0;
    while len < line.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(remaining))?;
        let chunk = &mut line[len..];
        let n = match stream.read(chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if let Some(end) = chunk[..n].iter().position(|&byte| byte == b'\n') {
            len += end;
            break;
        }
        len += n;
    }
    let request = std::str::from_utf8(&line[..len])
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    assert!(request.contains("capabilities"));
    Ok(())
}

pub(super) fn read_caps_request(
    listener: &UnixListener,
    deadline: Instant,
) -> io::Result<UnixStream> {
    while Instant::now() < deadline {
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_nonblocking(false)?;
                read_caps_line(&mut stream, deadline)?;
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                stream.set_write_timeout(Some(remaining))?;
                return Ok(stream);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "missing capabilities request",
    ))
}

pub(super) fn join_mock(server: CapsServer) -> Outcome {
    server
        .join()
        .map_err(|_| "capabilities server panicked")??;
    Ok(())
}

pub(super) fn spawn_caps_mock(
    sock: &Path,
    reply: String,
    expected_calls: usize,
) -> Outcome<(Arc<AtomicUsize>, CapsServer)> {
    // Bind a sibling socket and atomically rename while any old socket still exists so the
    // replacement is guaranteed to occupy a distinct kernel inode even on immediate recycling.
    let staged_path = sock.with_extension("next");
    let listener = UnixListener::bind(&staged_path)?;
    listener.set_nonblocking(true)?;
    fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o600))?;
    fs::rename(&staged_path, sock)?;
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_srv = Arc::clone(&calls);
    let handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        for _ in 0..expected_calls {
            let mut stream = read_caps_request(&listener, deadline)?;
            calls_srv.fetch_add(1, Ordering::SeqCst);
            writeln!(stream, "{reply}")?;
        }
        Ok(())
    });
    Ok((calls, handle))
}

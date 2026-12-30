//! Drive the real CLI and its guard against one private broxy.visual.v1 Unix socket.

use broxy_proxy::{
    VISUAL_PROTOCOL_VERSION, VisualMediaKind, VisualRequest, VisualResponse, decode_base64_bounded,
};
use std::{
    fs,
    io::{ErrorKind, Read},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::Path,
    process::{Command, Output, Stdio},
    time::Duration,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn doctor(root: &Path, enabled: bool, socket: &str) -> TestResult<Command> {
    let cfg = root.join("doctor.toml");
    fs::write(
        &cfg,
        format!(
            "[proxy]\nlisten = '127.0.0.1:0'\nupstream = 'http://127.0.0.1:8000'\n\
             ipc_socket = 'absent.sock'\n[compliance.ru_152fz]\nenabled = {enabled}\n\
             visual_socket = '{socket}'\nvisual_timeout_ms = 1000\naudit_log_path = 'audit.log'\n"
        ),
    )?;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.current_dir(root)
        .env_clear()
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root)
        .env("BROXY_SESSION_MODE", "manual")
        .env("PATH", "/bin:/usr/bin")
        .args(["doctor", "--config"])
        .arg(cfg)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Ok(cmd)
}

fn bind(root: &Path, mode: u32) -> TestResult<UnixListener> {
    let path = root.join("v");
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn check(out: &Output, status: &str) -> TestResult {
    let stdout = std::str::from_utf8(&out.stdout)?;
    let stderr = std::str::from_utf8(&out.stderr)?;
    let lines: Vec<_> = stdout
        .lines()
        .filter(|l| l.starts_with("Check visual_socket:"))
        .collect();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].starts_with(&format!("Check visual_socket: {status}")));
    if status == "READY" {
        assert!(out.status.success());
        assert!(lines[0].contains(VISUAL_PROTOCOL_VERSION));
    } else {
        assert_eq!(out.status.code(), Some(2));
        assert!(stderr.contains(&format!("visual_socket={status}")));
    }
    for forbidden in [
        "broxy-probe-metadata",
        "iVBORw0KGgo",
        "private-reason",
        "ocr_profile",
    ] {
        assert!(!stdout.contains(forbidden) && !stderr.contains(forbidden));
    }
    Ok(())
}

#[test]
fn disabled_visual_preserves_both_rollout_lines_and_makes_no_connection() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let listener = bind(tmp.path(), 0o600)?;
    for (enabled, socket, gate, mode) in [
        (false, "v", "reason=ru_152fz_disabled", "standard"),
        (
            true,
            "  ",
            "socket=<unset> | free_text=strict_drop",
            "ru_sovereign",
        ),
    ] {
        let out = doctor(tmp.path(), enabled, socket)?.output()?;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout)?;
        let checks: Vec<_> = stdout.lines().filter(|l| l.starts_with("Check ")).collect();
        assert_eq!(
            checks,
            [
                format!("Check gate2_socket: DISABLED | {gate}"),
                format!(
                    "Check egress_route (Egress policy & upstream route): ALLOWED | mode={mode} | upstreams=proxy.upstream=http://127.0.0.1:8000 (explicit)"
                ),
            ]
        );
        assert_eq!(
            listener
                .accept()
                .err()
                .ok_or("unexpected visual call")?
                .kind(),
            ErrorKind::WouldBlock
        );
    }
    Ok(())
}

#[test]
fn missing_visual_socket_is_unreachable() -> TestResult {
    let tmp = tempfile::tempdir()?;
    check(&doctor(tmp.path(), true, "v")?.output()?, "UNREACHABLE")
}

#[test]
fn private_socket_with_no_reply_is_not_ready() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let listener = bind(tmp.path(), 0o600)?;
    let output = doctor(tmp.path(), true, "v")?.output()?;
    check(&output, "PROBE_FAILED")?;
    assert!(listener.accept().is_ok());
    Ok(())
}

#[test]
fn insecure_visual_socket_is_rejected_before_connect() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let listener = bind(root, 0o644)?;
    std::os::unix::fs::symlink("v", root.join("link"))?;
    for (socket, mode) in [("v", 0o644), ("v", 0o777), ("link", 0o600)] {
        fs::set_permissions(root.join("v"), fs::Permissions::from_mode(mode))?;
        check(&doctor(root, true, socket)?.output()?, "UNSAFE_PERMISSIONS")?;
        assert_eq!(
            listener
                .accept()
                .err()
                .ok_or("unexpected visual call")?
                .kind(),
            ErrorKind::WouldBlock
        );
    }
    Ok(())
}

enum Reply {
    Sanitized,
    Echo,
    Denied,
    Truncated,
}

fn exchange(reply: Reply, expected: &str) -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let listener = bind(root, 0o600)?;
    let mut child = doctor(root, true, "v")?.spawn()?;
    // Do not block on accept if the CLI exits before issuing its probe.
    let mut stream = loop {
        match listener.accept() {
            Ok((peer, _)) => break peer,
            Err(e) if e.kind() == ErrorKind::WouldBlock && child.try_wait()?.is_none() => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e.into()),
        }
    };
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut wire = Vec::new();
    stream.read_to_end(&mut wire)?;
    let req: VisualRequest = serde_json::from_slice(&wire)?;
    assert_eq!(req.protocol, VISUAL_PROTOCOL_VERSION);
    assert_eq!(req.media, VisualMediaKind::Png);
    let mut png = decode_base64_bounded(&req.payload_b64, 4096).ok_or("invalid probe")?;
    let chunk = b"tEXtComment\0broxy-probe-metadata";
    let offset = png
        .windows(chunk.len())
        .position(|w| w == chunk)
        .ok_or("missing probe metadata")?;
    let response = match reply {
        Reply::Denied => VisualResponse::fail_closed(req.request_id, "private-reason"),
        Reply::Echo => VisualResponse::sanitized(req.request_id, req.media, &png, vec![]),
        Reply::Truncated => VisualResponse::sanitized(req.request_id, req.media, &png[..8], vec![]),
        Reply::Sanitized => {
            // Remove the entire PNG text chunk including length and CRC, preserving image data.
            png.drain(offset - 4..offset + chunk.len() + 4);
            VisualResponse::sanitized(req.request_id, req.media, &png, vec![])
        }
    };
    serde_json::to_writer(&mut stream, &response)?;
    drop(stream);
    let output = child.wait_with_output()?;
    check(&output, expected)?;
    assert!(!root.join("audit.log").exists());
    assert_eq!(
        listener.accept().err().ok_or("extra visual call")?.kind(),
        ErrorKind::WouldBlock
    );
    Ok(())
}

#[test]
fn ready_requires_a_sanitized_image_from_the_live_guard() -> TestResult {
    exchange(Reply::Sanitized, "READY")
}

#[test]
fn private_socket_denial_echo_and_truncated_output_fail_closed() -> TestResult {
    for reply in [Reply::Denied, Reply::Echo, Reply::Truncated] {
        exchange(reply, "PROBE_FAILED")?;
    }
    Ok(())
}

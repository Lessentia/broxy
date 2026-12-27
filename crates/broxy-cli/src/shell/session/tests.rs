use super::{Workspace, session_environment};
use crate::domain::efficiency::FailureReason;
use crate::shell::{Outcome, endpoint::Endpoint};
use broxy_proxy::{DaemonCapabilities, IpcRequest};
use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
};

fn isolated_temp_dir() -> Outcome<tempfile::TempDir> {
    let base = env::temp_dir();
    let parent = if base.is_absolute() && base.as_os_str().len() <= 36 {
        base
    } else {
        PathBuf::from("/tmp")
    };
    Ok(tempfile::tempdir_in(parent)?)
}

fn run_isolated_child(
    repo: &Path,
    rt: &Path,
    test_name: &str,
    child_env: &str,
    child_val: &str,
    chat_id: Option<&str>,
) -> Outcome {
    let mut cmd = Command::new(env::current_exe()?);
    cmd.args(["--exact", test_name])
        .current_dir(repo)
        .env_clear()
        .env("XDG_RUNTIME_DIR", rt)
        .env(child_env, child_val);
    if let Some(id) = chat_id {
        cmd.env("BROXY_CHAT_ID", id);
    }
    let out = cmd.output()?;
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    Ok(())
}

fn temp_repo_and_runtime() -> Outcome<(tempfile::TempDir, PathBuf, PathBuf)> {
    let tmp = isolated_temp_dir()?;
    let (repo, rt) = (tmp.path().join("repo"), tmp.path().join("rt"));
    fs::create_dir_all(repo.join(".git"))?;
    fs::create_dir(&rt)?;
    fs::set_permissions(&rt, fs::Permissions::from_mode(0o700))?;
    Ok((tmp, repo, rt))
}

fn caps_payload(extra: &[&str]) -> Outcome<String> {
    let policy = DaemonCapabilities::REPORT_POLICY;
    let mut all = vec!["present.v1", "diagnose.v2", policy];
    all.extend_from_slice(extra);
    let caps = serde_json::to_string(&all)?;
    Ok(format!(
        r#"{{"protocol_version":2,"server_version":"0.2.7","capabilities":{caps},"session_isolation":true,"mitm_supported":true,"tool_guard_supported":true,"command_ingest_supported":true}}"#
    ))
}

fn spawn_caps_mock(
    sock: &Path,
    reply: String,
    expected_calls: usize,
) -> Outcome<(Arc<AtomicUsize>, JoinHandle<()>)> {
    // Bind a sibling socket and atomically rename while any old socket still exists so the
    // replacement is guaranteed to occupy a distinct kernel inode even on immediate recycling.
    let mut staged = sock.as_os_str().to_os_string();
    staged.push(".next");
    let staged_path = PathBuf::from(staged);
    if staged_path.exists() {
        fs::remove_file(&staged_path)?;
    }
    let listener = UnixListener::bind(&staged_path)?;
    fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o600))?;
    fs::rename(&staged_path, sock)?;
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_srv = Arc::clone(&calls);
    let handle = thread::spawn(move || {
        for _ in 0..expected_calls {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut line = String::new();
            let _read = BufReader::new(&stream).read_line(&mut line);
            assert!(line.contains("capabilities"));
            calls_srv.fetch_add(1, Ordering::SeqCst);
            let _wrote = writeln!(stream, "{reply}");
        }
    });
    Ok((calls, handle))
}

#[test]
fn session_drops_call_metadata() {
    let mut child = Command::new("broxy");
    child
        .env("BROXY_FEEDBACK", "1")
        .env("BROXY_EFFICIENCY", "1")
        .env("BROXY_EFFICIENCY_ACTION", "check")
        .env("BROXY_EFFICIENCY_PURPOSE", "verify")
        .env("BROXY_EFFICIENCY_REASON", "planned")
        .env("BROXY_EFFICIENCY_SWITCH", "to_raw");
    session_environment(&mut child);
    assert!(child.get_envs().all(|(name, _)| {
        name != "BROXY_FEEDBACK" && !name.as_encoded_bytes().starts_with(b"BROXY_EFFICIENCY")
    }));
}

#[test]
fn workspace_endpoint_reuses_lease_capabilities() -> Outcome {
    const CHILD: &str = "BROXY_TEST_WS_CAPS_CHILD";
    if env::var_os(CHILD).is_none() {
        let (_tmp, repo, rt) = temp_repo_and_runtime()?;
        return run_isolated_child(
            &repo,
            &rt,
            "shell::session::tests::workspace_endpoint_reuses_lease_capabilities",
            CHILD,
            "1",
            None,
        );
    }
    let ws = Workspace::automatic()?.ok_or("expected workspace")?;
    let _dir = ws.directory()?;
    let full = caps_payload(&["vault_check.v1", "capture_window.v1", "log_grep_notice.v1"])?;
    let (calls, server) = spawn_caps_mock(&ws.socket(), full, 2)?;

    let ep_open = Endpoint::open(None).map_err(String::from)?;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let ep_run = Endpoint::for_run("", None, None).map_err(String::from)?;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(server.join().is_ok());

    for ep in [&ep_open, &ep_run] {
        assert!(ep.online().map_err(String::from)?);
        assert!(ep.supports_vault_check() && ep.supports_capture_window());
        assert!(ep.supports_log_grep_notice().map_err(String::from)?);
        ep.require_reports().map_err(String::from)?;
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // Same-inode dead socket: an IPC transport error invalidates cached_caps immediately.
    let err = ep_open.request(&IpcRequest::Stats);
    assert!(err.is_err());
    assert!(!ep_open.supports_vault_check());
    assert!(!ep_open.supports_capture_window());
    assert!(ep_open.supports_log_grep_notice().is_err());
    Ok(())
}

#[test]
fn daemon_restart_and_session_switch_never_return_stale_capabilities() -> Outcome {
    const CHILD: &str = "BROXY_TEST_WS_RESTART_CHILD";
    if env::var_os(CHILD).is_none() {
        let (_tmp, repo, rt) = temp_repo_and_runtime()?;
        for (chat, mode) in [("chat-a", "restart"), ("chat-b", "fresh")] {
            run_isolated_child(
                &repo,
                &rt,
                "shell::session::tests::daemon_restart_and_session_switch_never_return_stale_capabilities",
                CHILD,
                mode,
                Some(chat),
            )?;
        }
        return Ok(());
    }
    let ws = Workspace::automatic()?.ok_or("expected workspace")?;
    let _dir = ws.directory()?;
    let sock = ws.socket();
    let full = caps_payload(&["vault_check.v1", "capture_window.v1", "log_grep_notice.v1"])?;
    let minimal = caps_payload(&[])?;

    if env::var(CHILD).ok().as_deref() == Some("fresh") {
        // Distinct session namespace starts clean and observes full capabilities.
        let (calls, srv) = spawn_caps_mock(&sock, full, 1)?;
        let ep = Endpoint::open(None).map_err(String::from)?;
        assert!(srv.join().is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(ep.supports_vault_check() && ep.supports_capture_window());
        assert!(ep.supports_log_grep_notice().map_err(String::from)?);
        return Ok(());
    }

    // 1. Daemon v1 advertises full capabilities.
    let (calls1, srv1) = spawn_caps_mock(&sock, full, 1)?;
    let ep_old = Endpoint::open(None).map_err(String::from)?;
    assert!(srv1.join().is_ok());
    assert_eq!(calls1.load(Ordering::SeqCst), 1);
    assert!(ep_old.supports_vault_check() && ep_old.supports_capture_window());
    assert!(ep_old.supports_log_grep_notice().map_err(String::from)?);

    // 2. Daemon restarts on the SAME socket path (new inode) with reduced capabilities.
    let (calls2, srv2) = spawn_caps_mock(&sock, minimal, 5)?;
    // Existing Endpoint detects the new socket inode and refreshes instead of returning stale true.
    assert!(!ep_old.supports_vault_check());
    assert!(!ep_old.supports_capture_window());
    assert!(!ep_old.supports_log_grep_notice().map_err(String::from)?);
    // New Endpoints after daemon restart receive fresh capabilities from Workspace::lease.
    let ep_new_open = Endpoint::open(None).map_err(String::from)?;
    let ep_new_run = Endpoint::for_run("", None, None).map_err(String::from)?;
    assert!(srv2.join().is_ok());
    assert_eq!(calls2.load(Ordering::SeqCst), 5);
    for ep in [&ep_new_open, &ep_new_run] {
        assert!(!ep.supports_vault_check());
        assert!(!ep.supports_capture_window());
        assert!(!ep.supports_log_grep_notice().map_err(String::from)?);
        ep.require_reports().map_err(String::from)?;
    }

    // 3. Daemon restarts as an incompatible build (missing reports): existing Endpoint fails closed.
    let incompat = r#"{"protocol_version":2,"server_version":"0.1.0","capabilities":["present.v1"],"session_isolation":true,"mitm_supported":true,"tool_guard_supported":true,"command_ingest_supported":false}"#.to_owned();
    let (calls3, srv3) = spawn_caps_mock(&sock, incompat, 1)?;
    let report_err = ep_new_run.require_reports();
    assert!(srv3.join().is_ok());
    assert_eq!(calls3.load(Ordering::SeqCst), 1);
    assert!(matches!(
        report_err,
        Err(err) if err.reason == FailureReason::UnsupportedDaemon
    ));
    Ok(())
}

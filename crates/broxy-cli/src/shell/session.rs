//! A workspace owns one local RAM actor. Clients hold shared directory locks until
//! completion. Binding and idle shutdown both require an exclusive directory lock.
use super::{Outcome, effective_uid, runner};
use broxy_proxy::{DaemonCapabilities, IpcServer, shell::ipc_server::probe};
use std::{
    env,
    fs::{self, File, TryLockError},
    io,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub(super) enum Access {
    Read,
    Scan,
    Run(Option<PathBuf>),
}

pub(super) struct Workspace {
    dir: PathBuf,
    uid: u32,
    marker: PathBuf,
    identity: (u64, u64),
}

impl Workspace {
    pub(super) fn automatic() -> Outcome<Option<Self>> {
        match env::var("BROXY_SESSION_MODE") {
            Err(env::VarError::NotPresent) => Self::discover(),
            Ok(s) if s == "manual" => Ok(None),
            Ok(s) if s == "auto" => Self::discover(),
            Ok(_) | Err(env::VarError::NotUnicode(_)) => {
                Err("expected BROXY_SESSION_MODE=auto or manual".into())
            }
        }
    }

    fn discover() -> Outcome<Option<Self>> {
        let cwd = env::current_dir()?;
        for root in cwd.ancestors() {
            let marker = match fs::symlink_metadata(root.join(".git")) {
                Ok(meta) => meta,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if !marker.is_dir() && !marker.is_file() {
                return Err("invalid worktree marker".into());
            }
            let uid = effective_uid();
            let mut key = root.as_os_str().as_encoded_bytes().to_vec();
            key.extend(marker.dev().to_le_bytes());
            key.extend(marker.ino().to_le_bytes());
            // Never send new command output to an older workspace scanner.
            key.push(0);
            key.extend(broxy_proxy::DaemonCapabilities::REPORT_POLICY.as_bytes());
            key.push(0);
            // Worktree sessions are shared only within the same agent conversation.
            for name in ["BROXY_CHAT_ID", "CODEX_THREAD_ID"] {
                if let Some(id) = env::var_os(name).filter(|id| !id.is_empty()) {
                    key.extend(name.as_bytes());
                    key.extend(id.as_encoded_bytes());
                    break;
                }
            }
            let hash = broxy_ops::domain::compare::sha256_hex(&key);
            let name = format!("bx-{uid}-{:.24}", hash);
            let runtime = env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute() && !p.starts_with(root));
            let dir = runtime
                .map(|p| p.join(&name))
                .filter(|p| p.as_os_str().as_encoded_bytes().len() < 96)
                .unwrap_or_else(|| Path::new("/tmp").join(name));
            if dir.starts_with(root) {
                return Err("runtime path inside project".into());
            }
            return Ok(Some(Self {
                dir, uid, marker: root.join(".git"), identity: (marker.dev(), marker.ino()),
            }));
        }
        Ok(None)
    }

    pub(super) fn socket(&self) -> PathBuf {
        self.dir.join("ipc")
    }

    fn directory(&self) -> Outcome<File> {
        broxy_ops::shell::store::claim_runtime_directory(&self.dir, self.uid)?;
        let dir = File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&self.dir)?;
        let meta = dir.metadata()?;
        if meta.uid() != self.uid || meta.mode() & 0o777 != 0o700 {
            return Err("private session directory changed".into());
        }
        Ok(dir)
    }

    fn ready(&self) -> Outcome<Option<DaemonCapabilities>> {
        let socket = self.socket();
        match fs::symlink_metadata(&socket) {
            Ok(m)
                if m.file_type().is_socket()
                    && m.uid() == self.uid
                    && m.mode() & 0o777 == 0o600 =>
            {}
            Ok(_) => return Err("expected a private session socket".into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let Some(caps) = probe(&socket)? else { return Ok(None) };
        if caps.protocol_version != runner::PROTOCOL || !caps.supports_reports() {
            return Err("incompatible workspace session".into());
        }
        Ok(Some(caps))
    }

    /// Inspection never creates a directory or starts a replacement.
    pub(super) fn lease(&self, access: Access) -> Outcome<Option<(File, DaemonCapabilities)>> {
        let config = match access {
            Access::Read => {
                if !self.dir.try_exists()? { return Ok(None); }
                let dir = self.directory()?;
                wait_for(|| dir.try_lock_shared(), || Ok(Some(())))?;
                return Ok(self.ready()?.map(|caps| (dir, caps)));
            }
            Access::Scan => None,
            Access::Run(path) => path,
        };
        let dir = self.directory()?;
        let mut child: Option<Child> = None;
        let caps = wait_for(|| dir.try_lock_shared(), || {
            if let Some(caps) = self.ready()? { return Ok(Some(caps)); }
            dir.unlock()?;
            if let Some(process) = &mut child {
                if let Some(status) = process.try_wait()? {
                    return Err(format!("session exited during startup ({status})").into());
                }
            } else {
                child = Some(start(config.as_deref())?);
            }
            Ok(None)
        })?;
        Ok(Some((dir, caps)))
    }

    pub(super) fn serve(config: Option<&Path>) -> Outcome {
        let workspace = Self::discover()?.ok_or("workspace session requires a Git worktree")?;
        // A session can outlive the invocation which started it. Keep the strict
        // scanner floor even when subsequent callers use a different profile.
        let cfg = runner::load_config(config, Some(crate::domain::config::Profile::Strict))?;
        let idle = cfg.vault.ttl_seconds.min(1800) * 1000;
        let dir = workspace.directory()?;
        wait_for(|| dir.try_lock(), || Ok(Some(())))?;
        if workspace.ready()?.is_some() {
            return Ok(());
        }
        let daemon = runner::session_daemon(&cfg)?;
        let ipc = IpcServer::bind(workspace.socket(), daemon.client())?;
        dir.unlock()?;
        while let Some(age) = daemon.idle_ms() {
            thread::sleep(Duration::from_millis(250));
            if !ipc.is_bound() || !fs::symlink_metadata(&workspace.marker)
                .is_ok_and(|m| (m.dev(), m.ino()) == workspace.identity)
            {
                break;
            }
            if age < idle {
                continue;
            }
            match dir.try_lock() {
                Ok(()) if daemon.idle_ms().is_none_or(|ms| ms >= idle) => break,
                Ok(()) => dir.unlock()?,
                Err(TryLockError::WouldBlock) => (),
                Err(TryLockError::Error(e)) => return Err(e.into()),
            }
        }
        Ok(())
    }
}

/// A failed readiness check releases the lease before retrying. Lock contention
/// and helper startup share a single deadline.
fn wait_for<T>(
    mut lock: impl FnMut() -> Result<(), TryLockError>,
    mut ready: impl FnMut() -> Outcome<Option<T>>,
) -> Outcome<T> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match lock() {
            Ok(()) => {
                if let Some(value) = ready()? {
                    return Ok(value);
                }
            }
            Err(TryLockError::WouldBlock) => (),
            Err(TryLockError::Error(e)) => return Err(e.into()),
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for workspace session".into());
        }
        thread::sleep(Duration::from_millis(2));
    }
}

/// Only the long-lived helper must drop caller-owned pipes and locks.
#[expect(unsafe_code, reason = "pre_exec changes flags only in the forked helper")]
fn isolate(cmd: &mut Command) -> io::Result<()> {
    let mut inherited = Vec::new();
    let dir = if cfg!(target_os = "linux") { "/proc/self/fd" } else { "/dev/fd" };
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        if let Some(fd) = name.to_str().and_then(|s| s.parse::<libc::c_int>().ok())
            && fd > libc::STDERR_FILENO
        {
            inherited.push(fd);
        }
    }
    // SAFETY: snapshot before fork on the single-threaded CLI. Only async-signal-safe
    // fcntl and errno access in the child. The directory iterator itself is now closed.
    unsafe {
        cmd.pre_exec(move || {
            for &fd in &inherited {
                if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() != Some(libc::EBADF) { return Err(e); }
                }
            }
            Ok(())
        });
    }
    Ok(())
}

fn session_environment(cmd: &mut Command) {
    cmd.env_clear();
    for key in [
        "HOME",
        "XDG_RUNTIME_DIR",
        "XDG_CONFIG_HOME",
        "BROXY_POLICY_PATH",
        "BROXY_CHAT_ID",
        "CODEX_THREAD_ID",
    ] {
        if let Some(value) = env::var_os(key) {
            cmd.env(key, value);
        }
    }
}

fn start(config: Option<&Path>) -> Outcome<Child> {
    let mut cmd = Command::new(env::current_exe()?);
    isolate(&mut cmd)?;
    cmd.arg("session").process_group(0);
    session_environment(&mut cmd);
    if let Some(path) = config {
        cmd.arg("--config").arg(path);
    }
    Ok(cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?)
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
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
    const CHILD: &str = "BROXY_TEST_WS_CAPS_CHILD";
    if env::var_os(CHILD).is_none() {
        let base = env::temp_dir();
        let parent = if base.is_absolute() && base.as_os_str().len() <= 36 { base } else { PathBuf::from("/tmp") };
        let tmp = tempfile::tempdir_in(parent)?;
        let (repo, rt) = (tmp.path().join("repo"), tmp.path().join("rt"));
        fs::create_dir_all(repo.join(".git"))?;
        fs::create_dir(&rt)?;
        fs::set_permissions(&rt, fs::Permissions::from_mode(0o700))?;
        let out = Command::new(env::current_exe()?)
            .args(["--exact", "shell::session::workspace_endpoint_reuses_lease_capabilities"])
            .current_dir(&repo).env_clear().env("XDG_RUNTIME_DIR", &rt).env(CHILD, "1")
            .output()?;
        assert!(
            out.status.success(),
            "{}{}",
            String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr),
        );
        return Ok(());
    }
    let ws = Workspace::automatic()?.ok_or("expected workspace")?;
    let _dir = ws.directory()?;
    let sock = ws.socket();
    let listener = UnixListener::bind(&sock)?;
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;
    let policy = DaemonCapabilities::REPORT_POLICY;
    let caps_json = format!(r#"{{"protocol_version":2,"server_version":"0.2.7","capabilities":["present.v1","diagnose.v2","{policy}","vault_check.v1","capture_window.v1","log_grep_notice.v1"],"session_isolation":true,"mitm_supported":true,"tool_guard_supported":true,"command_ingest_supported":true}}"#);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_srv = Arc::clone(&calls);
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else { break };
            let mut line = String::new();
            let _read = BufReader::new(&stream).read_line(&mut line);
            assert!(line.contains("capabilities"));
            calls_srv.fetch_add(1, Ordering::SeqCst);
            let _wrote = writeln!(stream, "{caps_json}");
        }
    });
    let ep_open = super::endpoint::Endpoint::open(None).map_err(String::from)?;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let ep_run = super::endpoint::Endpoint::for_run("", None, None).map_err(String::from)?;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(server.join().is_ok());
    for ep in [&ep_open, &ep_run] {
        assert!(ep.online().map_err(String::from)?);
        assert!(ep.supports_vault_check() && ep.supports_capture_window());
        assert!(ep.supports_log_grep_notice().map_err(String::from)?);
        ep.require_reports().map_err(String::from)?;
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    Ok(())
}

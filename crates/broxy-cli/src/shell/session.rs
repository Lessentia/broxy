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

type SocketId = (u64, u64, i64, i64);

pub(super) struct CachedCaps {
    socket_id: SocketId,
    caps: DaemonCapabilities,
}

impl CachedCaps {
    pub(super) fn probe(socket: &Path) -> Option<Self> {
        let socket_id = socket_inode(socket)?;
        let caps = broxy_proxy::send_ipc_capabilities(socket).ok()?;
        (socket_inode(socket) == Some(socket_id)).then_some(Self { socket_id, caps })
    }

    pub(super) fn matches_socket(&self, socket: &Path) -> bool {
        socket_inode(socket) == Some(self.socket_id)
    }

    pub(super) const fn caps(&self) -> &DaemonCapabilities {
        &self.caps
    }
}

fn socket_inode(socket: &Path) -> Option<SocketId> {
    let meta = fs::symlink_metadata(socket).ok()?;
    meta.file_type()
        .is_socket()
        .then_some((meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()))
}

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

    fn socket_identity(&self, socket: &Path) -> Outcome<Option<SocketId>> {
        match fs::symlink_metadata(socket) {
            Ok(m)
                if m.file_type().is_socket()
                    && m.uid() == self.uid
                    && m.mode() & 0o777 == 0o600 =>
            {
                Ok(Some((m.dev(), m.ino(), m.ctime(), m.ctime_nsec())))
            }
            Ok(_) => Err("expected a private session socket".into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn ready(&self) -> Outcome<Option<CachedCaps>> {
        let socket = self.socket();
        let Some(socket_id) = self.socket_identity(&socket)? else { return Ok(None) };
        let Some(caps) = probe(&socket)? else { return Ok(None) };
        if self.socket_identity(&socket)? != Some(socket_id) {
            return Ok(None);
        }
        if caps.protocol_version != runner::PROTOCOL || !caps.supports_reports() {
            return Err("incompatible workspace session".into());
        }
        Ok(Some(CachedCaps { socket_id, caps }))
    }

    /// Inspection never creates a directory or starts a replacement.
    pub(super) fn lease(&self, access: Access) -> Outcome<Option<(File, CachedCaps)>> {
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
            if let Some(ready) = self.ready()? { return Ok(Some(ready)); }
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

#[cfg(test)]
mod tests;

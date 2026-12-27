use broxy_ops::AntiSpinConfig;
use broxy_proxy::{
    IpcErrorCode, IpcRequest, IpcResponse, IpcServer, SessionDaemon, send_ipc_capabilities,
    send_ipc_request,
};
use broxy_scanner::ScanPolicy;
use broxy_vault::VaultConfig;
use std::collections::BTreeSet;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEST_SERIAL: AtomicBool = AtomicBool::new(false);

struct SerialGuard;

impl SerialGuard {
    fn acquire() -> Self {
        while TEST_SERIAL
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            thread::sleep(Duration::from_millis(5));
        }
        Self
    }
}

impl Drop for SerialGuard {
    fn drop(&mut self) {
        TEST_SERIAL.store(false, Ordering::Release);
    }
}

struct RuntimeDir(PathBuf);

impl RuntimeDir {
    fn new() -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let env_tmp = std::env::temp_dir();
        let base = if env_tmp.as_os_str().len() > 64 && Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            env_tmp
        };
        loop {
            let seq = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("bx-pool-{}-{seq}", std::process::id()));
            match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
    }

    fn socket(&self) -> PathBuf {
        self.0.join("ipc.sock")
    }
}

impl Drop for RuntimeDir {
    fn drop(&mut self) {
        let _removed_sock = std::fs::remove_file(self.socket());
        let _removed_dir = std::fs::remove_dir(&self.0);
    }
}

fn ipc_worker_tids() -> Option<Vec<String>> {
    let entries = std::fs::read_dir("/proc/self/task").ok()?;
    let mut tids = Vec::new();
    for entry in entries.flatten() {
        let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) else {
            continue;
        };
        if comm.trim().starts_with("broxy-ipc-work") {
            tids.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    tids.sort();
    Some(tids)
}

fn wait_for_worker_count(expected: usize, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let Some(tids) = ipc_worker_tids() else {
            return true;
        };
        if tids.len() == expected {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn sequential_requests_reuse_pooled_workers_without_thread_growth() -> TestResult {
    let _serial = SerialGuard::acquire();
    assert!(wait_for_worker_count(0, Duration::from_secs(2)));
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let runtime = RuntimeDir::new()?;
    let socket = runtime.socket();
    let server = IpcServer::bind(socket.clone(), daemon.client())?;

    let first = send_ipc_request(&socket, &IpcRequest::Stats)?;
    assert!(matches!(first, IpcResponse::Stats { .. }));
    let initial_tids = ipc_worker_tids();
    if let Some(tids) = &initial_tids {
        assert_eq!(tids.len(), 1, "expected lazy pool to start 1 worker: {tids:?}");
    }

    let mut seen = BTreeSet::new();
    if let Some(tids) = &initial_tids {
        seen.extend(tids.iter().cloned());
    }
    for _ in 0..64 {
        let reply = send_ipc_request(&socket, &IpcRequest::Stats)?;
        assert!(matches!(reply, IpcResponse::Stats { .. }));
        if let Some(tids) = ipc_worker_tids() {
            seen.extend(tids);
        }
    }

    if let Some(live_after) = ipc_worker_tids() {
        assert!(
            (1..=4).contains(&seen.len()),
            "expected pooled worker reuse across 64 sequential requests, saw {} distinct workers: {seen:?}",
            seen.len()
        );
        assert_eq!(
            live_after.len(),
            seen.len(),
            "workers should remain pooled rather than exiting per request"
        );
        if let Some(initial) = initial_tids {
            for tid in initial {
                assert!(live_after.contains(&tid), "initial worker {tid} did not stay pooled");
            }
        }
    }

    server.shutdown();
    assert!(wait_for_worker_count(0, Duration::from_secs(2)));
    Ok(())
}

#[test]
fn overflow_beyond_max_workers_returns_busy_reply() -> TestResult {
    let _serial = SerialGuard::acquire();
    assert!(wait_for_worker_count(0, Duration::from_secs(2)));
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let runtime = RuntimeDir::new()?;
    let socket = runtime.socket();
    let server = IpcServer::bind(socket.clone(), daemon.client())?;

    let mut stalled = Vec::with_capacity(32);
    for _ in 0..32 {
        stalled.push(UnixStream::connect(&socket)?);
    }
    assert!(
        wait_for_worker_count(32, Duration::from_secs(2)),
        "expected all 32 worker slots to become active"
    );

    let overflow = send_ipc_request(&socket, &IpcRequest::Stats)?;
    assert!(
        matches!(
            &overflow,
            IpcResponse::Error {
                message,
                code: Some(IpcErrorCode::IpcError),
            } if message.contains("IPC server busy")
        ),
        "expected busy IPC error when all 32 workers are occupied"
    );
    if let Some(tids) = ipc_worker_tids() {
        assert_eq!(tids.len(), 32, "worker pool must never exceed MAX_IPC_WORKERS");
    }

    // Releasing one stalled client immediately frees its pooled slot for reuse.
    drop(stalled.pop());
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut recovered = false;
    while Instant::now() < deadline {
        if matches!(
            send_ipc_request(&socket, &IpcRequest::Stats)?,
            IpcResponse::Stats { .. }
        ) {
            recovered = true;
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(recovered, "expected freed worker slot to handle subsequent request");
    if let Some(tids) = ipc_worker_tids() {
        assert_eq!(tids.len(), 32, "reusing freed slot must not spawn a 33rd worker");
    }

    drop(stalled);
    server.shutdown();
    assert!(wait_for_worker_count(0, Duration::from_secs(2)));
    Ok(())
}

#[test]
fn shutdown_is_immediate_with_idle_workers_and_stalled_client() -> TestResult {
    let _serial = SerialGuard::acquire();
    assert!(wait_for_worker_count(0, Duration::from_secs(2)));
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let runtime = RuntimeDir::new()?;
    let socket = runtime.socket();
    let server = IpcServer::bind(socket.clone(), daemon.client())?;

    // Hold one stalled client open first, then serve a normal request so 1 stalled + 1 idle exist.
    let stalled = UnixStream::connect(&socket)?;
    assert!(wait_for_worker_count(1, Duration::from_secs(2)));
    let caps = send_ipc_capabilities(&socket)?;
    assert_eq!(caps.protocol_version, 2);
    assert!(wait_for_worker_count(2, Duration::from_secs(2)));

    let started = Instant::now();
    server.shutdown();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "IpcServer::shutdown blocked for {elapsed:?} instead of returning immediately"
    );
    assert!(!socket.exists(), "socket path should be removed on shutdown");

    drop(stalled);
    assert!(wait_for_worker_count(0, Duration::from_secs(2)));
    Ok(())
}

#[test]
fn concurrent_mixed_load_with_abrupt_client_eof_recovers_and_drops_cleanly() -> TestResult {
    use std::io::Write;
    let _serial = SerialGuard::acquire();
    assert!(wait_for_worker_count(0, Duration::from_secs(2)));
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let runtime = RuntimeDir::new()?;
    let socket = runtime.socket();
    let server = IpcServer::bind(socket.clone(), daemon.client())?;

    let valid_ok = AtomicUsize::new(0);
    let aborted_ok = AtomicUsize::new(0);
    thread::scope(|scope| {
        for worker_idx in 0..8usize {
            let sock_ref = &socket;
            let valid_ref = &valid_ok;
            let aborted_ref = &aborted_ok;
            scope.spawn(move || {
                for step in 0..24usize {
                    match (worker_idx + step) % 4 {
                        // Immediate EOF before sending any bytes.
                        0 => {
                            if let Ok(stream) = UnixStream::connect(sock_ref) {
                                drop(stream);
                                aborted_ref.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        // Partial unterminated JSON line followed by abrupt EOF.
                        2 => {
                            if let Ok(mut stream) = UnixStream::connect(sock_ref) {
                                let _wrote = stream.write_all(b"{\"op\":\"stats\"");
                                drop(stream);
                                aborted_ref.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        // Valid capabilities or stats roundtrip.
                        1 => {
                            if send_ipc_capabilities(sock_ref)
                                .is_ok_and(|caps| caps.protocol_version == 2)
                            {
                                valid_ref.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        _ => {
                            if matches!(
                                send_ipc_request(sock_ref, &IpcRequest::Stats),
                                Ok(IpcResponse::Stats { .. })
                            ) {
                                valid_ref.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            });
        }
    });

    assert_eq!(aborted_ok.load(Ordering::Relaxed), 96);
    assert_eq!(valid_ok.load(Ordering::Relaxed), 96);
    if let Some(tids) = ipc_worker_tids() {
        assert!(
            (1..=32).contains(&tids.len()),
            "worker count must stay bounded by MAX_IPC_WORKERS (32), got {}",
            tids.len()
        );
    }

    // Pool remains healthy after abrupt EOF storm.
    assert!(matches!(
        send_ipc_request(&socket, &IpcRequest::Stats)?,
        IpcResponse::Stats { .. }
    ));

    let started = Instant::now();
    drop(server);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "IpcServer::drop blocked for {elapsed:?} after concurrent abrupt-EOF load"
    );
    assert!(!socket.exists());
    assert!(wait_for_worker_count(0, Duration::from_secs(2)));
    Ok(())
}

#[test]
fn rapid_restart_on_same_socket_path_serves_cleanly_without_worker_leak() -> TestResult {
    let _serial = SerialGuard::acquire();
    assert!(wait_for_worker_count(0, Duration::from_secs(2)));
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let runtime = RuntimeDir::new()?;
    let socket = runtime.socket();

    for _ in 0..3 {
        let server = IpcServer::bind(socket.clone(), daemon.client())?;
        thread::scope(|scope| {
            for idx in 0..4usize {
                let sock_ref = &socket;
                scope.spawn(move || {
                    for _ in 0..4 {
                        if idx % 2 == 0 {
                            let _drop = UnixStream::connect(sock_ref);
                        } else {
                            let reply = send_ipc_request(sock_ref, &IpcRequest::Stats);
                            assert!(matches!(reply, Ok(IpcResponse::Stats { .. })));
                        }
                    }
                });
            }
        });
        let started = Instant::now();
        drop(server);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(!socket.exists());
        assert!(wait_for_worker_count(0, Duration::from_secs(2)));
    }
    Ok(())
}

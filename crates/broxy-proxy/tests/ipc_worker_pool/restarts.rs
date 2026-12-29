use super::*;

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

#[test]
fn four_clients_five_hundred_requests_and_burst_over_cap_preserve_exact_counter() -> TestResult {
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

    // 1. 4 concurrent clients x 125 unique mutating requests = 500 total (0 busy drops).
    let ok_count = AtomicUsize::new(0);
    thread::scope(|scope| {
        for client_id in 0..4usize {
            let sock_ref = &socket;
            let ok_ref = &ok_count;
            scope.spawn(move || {
                for seq in 0..125usize {
                    let req = IpcRequest::Seal {
                        tag: "sec".into(),
                        value: format!("four-client-secret-{client_id}-{seq}"),
                    };
                    let reply = send_ipc_request(sock_ref, &req);
                    if matches!(&reply, Ok(IpcResponse::Text { text }) if text.starts_with("{{ref:sec_"))
                    {
                        ok_ref.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }
    });
    assert_eq!(ok_count.load(Ordering::Relaxed), 500);
    let IpcResponse::Stats {
        live_entries,
        tainted_entries,
        ..
    } = send_ipc_request(&socket, &IpcRequest::Stats)?
    else {
        return Err("expected Stats response after 4-client 500-request burst".into());
    };
    assert_eq!(live_entries, 500);
    assert_eq!(tainted_entries, 500);

    // 2. Burst of 40 active clients (> MAX_IPC_WORKERS=32) uses bounded backpressure without drops.
    let burst_ok = AtomicUsize::new(0);
    thread::scope(|scope| {
        for client_id in 0..40usize {
            let sock_ref = &socket;
            let ok_ref = &burst_ok;
            scope.spawn(move || {
                for seq in 0..2usize {
                    let req = IpcRequest::Seal {
                        tag: "sec".into(),
                        value: format!("burst-secret-{client_id}-{seq}"),
                    };
                    let reply = send_ipc_request(sock_ref, &req);
                    if matches!(&reply, Ok(IpcResponse::Text { text }) if text.starts_with("{{ref:sec_"))
                    {
                        ok_ref.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }
    });
    assert_eq!(burst_ok.load(Ordering::Relaxed), 80);
    let IpcResponse::Stats {
        live_entries: final_live,
        tainted_entries: final_tainted,
        ..
    } = send_ipc_request(&socket, &IpcRequest::Stats)?
    else {
        return Err("expected Stats response after 40-client burst".into());
    };
    assert_eq!(final_live, 580);
    assert_eq!(final_tainted, 580);
    if let Some(tids) = ipc_worker_tids() {
        assert!(
            (1..=32).contains(&tids.len()),
            "worker pool must stay strictly within MAX_IPC_WORKERS (32), got {}",
            tids.len()
        );
    }

    server.shutdown();
    assert!(wait_for_worker_count(0, Duration::from_secs(2)));
    Ok(())
}

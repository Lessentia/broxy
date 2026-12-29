use super::*;

#[test]
fn file_coordinates_and_private_transactions() -> Result {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("checkout");
    let state = tmp.path().join("state");
    fs::create_dir(&dir)?;
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&dir)
            .status()?
            .success()
    );
    let invoke = |args: &[&str]| {
        cli(&dir)
            .env("XDG_RUNTIME_DIR", tmp.path())
            .env("XDG_STATE_HOME", &state)
            .args(args)
            .output()
    };
    let snapshot = invoke(&["run", "--snapshot", "file", "--", "true"])?;
    assert!(
        snapshot.status.success(),
        "{}",
        String::from_utf8_lossy(&snapshot.stderr)
    );
    assert!(String::from_utf8(snapshot.stderr)?.contains(&format!("tx_dir={}", state.display())));
    assert!(!dir.join(".broxy").exists());
    assert!(
        Command::new("git")
            .args(["status", "--porcelain"])
            .current_dir(&dir)
            .output()?
            .stdout
            .is_empty()
    );
    fs::write(dir.join("file"), "created")?;
    assert!(success(invoke(&["rollback"])?)?.contains("node=absent"));
    assert!(!dir.join("file").exists());
    assert_eq!(invoke(&["rollback", "--legacy"])?.status.code(), Some(2));
    assert!(!dir.join(".broxy").exists());
    success(invoke(&["snapshot", "file", "--tx-dir", ".broxy/tx"])?)?;
    fs::write(dir.join("file"), "new")?;
    assert!(success(invoke(&["rollback", "--legacy"])?)?.contains(".broxy/tx"));
    assert!(!dir.join("file").exists());
    symlink("missing target", dir.join("link"))?;
    success(invoke(&["snapshot", "link", "--tx-dir", "tx"])?)?;
    fs::remove_file(dir.join("link"))?;
    let link = success(invoke(&["rollback", "--tx-dir", "tx"])?)?;
    assert!(
        link.contains("node=symlink")
            && link.contains("missing target")
            && !link.contains("mode=0")
    );
    assert_eq!(
        fs::read_link(dir.join("link"))?,
        Path::new("missing target")
    );
    for (name, bytes) in [("a", [0xff, 0x00]), ("b", [0xff, 0x01])] {
        fs::write(dir.join(name), bytes)?;
    }
    assert!(success(invoke(&["diff", "a", "a"])?)?.contains("IDENTICAL"));
    let diff = invoke(&["diff", "a", "b"])?;
    assert_eq!(diff.status.code(), Some(1));
    assert!(String::from_utf8(diff.stdout)?.contains("byte_index=1 bit_in_byte=7 global_bit=15"));
    let eq = invoke(&["eq", "ab", "abc"])?;
    assert_eq!(eq.status.code(), Some(1));
    assert!(String::from_utf8(eq.stdout)?.contains("LengthOnly common_prefix_bytes=2"));
    fs::write(dir.join("a"), "a\nb\n")?;
    fs::write(dir.join("b"), "a\nnew\nb\n")?;
    assert!(String::from_utf8(invoke(&["diff", "a", "b"])?.stdout)?.contains("@@ -1,0 +2,1 @@"));
    Ok(())
}

#[test]
fn scoped_handles_burn_and_child_environment() -> Result {
    use broxy_proxy::{IpcServer, SessionDaemon};
    use broxy_vault::{RefKind, SessionId, SessionScope};
    let tmp = support::runtime()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("broxy.sock"), daemon.client())?;
    let namespace = |id| SessionScope::Scoped(SessionId::parse(id).expect("valid test namespace"));
    let handle = |id, bytes: &[u8]| {
        daemon
            .client()
            .with_scope(namespace(id))
            .vault_put(RefKind::Env, bytes)
    };
    let a = handle("alpha", b"literal ; | >\nvalue")?;
    let b = handle("beta", b"survives")?;
    let blocked = handle("alpha", b"broxy.toml")?;
    let invoke = |id: &str, args: &[&str]| cli(dir).env("BROXY_SESSION_ID", id).args(args).output();
    let literal = success(invoke("alpha", &["run", "--", "printf", "%s", a.as_str()])?)?;
    assert_eq!(literal, "literal ; | >\nvalue");
    fs::write(dir.join("broxy.toml"), "")?;
    assert_eq!(
        success(invoke(
            "alpha",
            &["ast", "check", "--", "rm", blocked.as_str()]
        )?)?,
        "ALLOW\n"
    );
    let guarded = invoke(
        "alpha",
        &[
            "run",
            "--snapshot",
            "a",
            "--tx-dir",
            "tx",
            "--",
            "rm",
            blocked.as_str(),
        ],
    )?;
    assert_eq!(guarded.status.code(), Some(2));
    assert!(dir.join("broxy.toml").is_file() && !dir.join("tx").exists());
    assert!(success(invoke("alpha", &["burn"])?)?.contains("BURNED"));
    assert_eq!(
        invoke("alpha", &["eq", a.as_str(), "anything"])?
            .status
            .code(),
        Some(2)
    );
    assert!(success(invoke("beta", &["eq", b.as_str(), "survives"])?)?.contains("EQUAL"));
    fs::write(dir.join("session"), "beta\n")?;
    fs::set_permissions(dir.join("session"), fs::Permissions::from_mode(0o600))?;
    for (key, value) in [
        ("BROXY_SESSION_ID", "beta"),
        ("BROXY_SESSION_FILE", "session"),
    ] {
        let child = success(
            cli(dir)
                .env(key, value)
                .env("BROXY_DEBUG_TOKEN", "fixture")
                .args(["run", "--exec", "--", "env"])
                .output()?,
        )?;
        assert!(!child.contains("BROXY_SESSION") && !child.contains("BROXY_DEBUG"));
    }
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn stale_daemon_is_reported_and_scoped_execution_stops_before_snapshot() -> Result {
    use std::{
        io::{BufRead, BufReader, Write},
        os::unix::net::UnixListener,
        thread,
        time::{Duration, Instant},
    };
    let tmp = support::runtime()?;
    let dir = tmp.path();
    let listener = UnixListener::bind(dir.join("broxy.sock"))?;
    listener.set_nonblocking(true)?;
    let server = thread::spawn(move || -> std::io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(12);
        let mut replies = 0;
        while replies < 3 && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line)?;
                    let response = if line.contains("stats") {
                        r#"{"status":"stats","live_entries":0,"tainted_entries":0,"mlocked_entries":0,"burned_total":0,"logs_stored":0}"#
                    } else {
                        r#"{"status":"error","message":"unknown operation"}"#
                    };
                    writeln!(stream, "{response}")?;
                    replies += 1;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    });
    let report = success(cli(dir).arg("doctor").output()?)?;
    assert!(
        report.contains(concat!("CLI ", env!("CARGO_PKG_VERSION"), " proto=2"))
            && report.contains("stale/incompatible daemon")
            && report.contains("stats=true")
    );
    let out = cli(dir)
        .env("BROXY_SESSION_ID", "fixture")
        .args([
            "run",
            "--snapshot",
            "marker",
            "--tx-dir",
            "tx",
            "--",
            "touch",
            "marker",
        ])
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8(out.stderr)?.contains("daemon does not advertise support"));
    assert!(!dir.join("tx").exists() && !dir.join("marker").exists());
    server.join().map_err(|_| "fake daemon panicked")??;
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    fn extra_operands_fail_before_file_io(
        base in prop::sample::select(vec![vec!["--version"], vec!["diff","a","a"],
            vec!["validate","json","a"], vec!["eq","x","x"], vec!["ca","init"], vec!["snapshot","a"],
            vec!["rollback", "id"], vec!["verify-file","a","hash"], vec!["log","grep","ref","pattern"]]),
        excess in prop::collection::vec("[a-z]{1,5}", 1..5),
    ) {
        let tmp = tempfile::tempdir()?;
        let out = cli(tmp.path()).args(&base).args(&excess).output()?;
        prop_assert_eq!(out.status.code(), Some(2));
        prop_assert!(String::from_utf8(out.stderr)?.contains("usage:"));
        prop_assert!(tmp.path().read_dir()?.next().is_none());
    }
}

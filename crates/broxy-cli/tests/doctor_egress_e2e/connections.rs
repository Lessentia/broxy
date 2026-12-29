use super::*;

#[test]
fn test7_stalled_gate2_socket_reports_probe_timeout_not_connect_failed() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let sock = tmp.path().join("stalled.sock");
    let stalled = MockGate2Server::spawn(sock.clone(), Gate2Mode::Stall)?;

    let cfg_path = tmp.path().join("stalled.toml");
    fs::write(
        &cfg_path,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"http://127.0.0.1:8000\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n\
             gate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;

    let out = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_path)
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stalled.hits() >= 1,
        "stalled server must have accepted the probe connection"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("Check gate2_socket: UNREACHABLE | reason=probe_timeout"),
        "expected probe_timeout classification, got: {stdout}"
    );
    assert!(
        !stdout.contains("connect_failed"),
        "stalled socket must NOT be misclassified as connect_failed: {stdout}"
    );
    assert!(
        stdout.contains("timed out"),
        "expected clear timeout message: {stdout}"
    );
    assert!(
        stdout.contains(
            "Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign"
        ),
        "egress_route must still report ALLOWED independently: {stdout}"
    );
    assert!(
        stderr.contains("gate2_socket=UNREACHABLE") && stderr.contains("egress_route=ALLOWED"),
        "{stderr}"
    );
    Ok(())
}

#[test]
fn test9_doctor_connect_enabled_under_ru_sovereign_distinguishes_mitm_and_keeps_egress_lock()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let ca_dir = tmp.path().join("ca");
    let ipc_mitm = tmp.path().join("mitm.ipc");
    let cfg_mitm = tmp.path().join("ru-mitm.toml");
    fs::write(
        &cfg_mitm,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"http://127.0.0.1:8000\"\n\
             [proxy.mitm]\n\
             ca_dir = \"{}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n",
            ca_dir.display()
        ),
    )?;

    // 1. Live RU sovereign proxy WITH MITM enabled -> doctor reports CONNECT_enabled=true & Level 2,
    //    while foreign CONNECT api.openai.com:443 is STILL blocked with 403 ru-sovereign.
    let mut mitm_proxy = ProxyChild(
        broxy_cmd(tmp.path())
            .args(["proxy", "--listen", "127.0.0.1:0", "--config"])
            .arg(&cfg_mitm)
            .arg("--socket")
            .arg(&ipc_mitm)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let mut announce = String::new();
    let stdout = mitm_proxy.0.stdout.take().ok_or("missing proxy stdout")?;
    BufReader::new(stdout).read_line(&mut announce)?;
    assert!(announce.contains("mitm=true"), "{announce}");
    let listen: SocketAddr = announce
        .split_whitespace()
        .find_map(|w| w.strip_prefix("listening="))
        .ok_or("missing listening addr")?
        .parse()?;

    let cfg_mitm_doc = tmp.path().join("ru-mitm-doc.toml");
    fs::write(
        &cfg_mitm_doc,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             listen = \"{listen}\"\n\
             upstream = \"http://127.0.0.1:8000\"\n\
             [proxy.mitm]\n\
             ca_dir = \"{}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n",
            ca_dir.display()
        ),
    )?;
    let doc_mitm = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_mitm_doc)
        .arg("--socket")
        .arg(&ipc_mitm)
        .output()?;
    assert!(
        doc_mitm.status.success(),
        "doctor failed against live RU MITM daemon: stderr={}",
        String::from_utf8_lossy(&doc_mitm.stderr)
    );
    let mitm_report = String::from_utf8_lossy(&doc_mitm.stdout);
    assert!(
        mitm_report.contains("stats=true")
            && mitm_report.contains("CONNECT_enabled=true")
            && mitm_report.contains("Level 2"),
        "expected CONNECT_enabled=true & Level 2 under ru_sovereign MITM: {mitm_report}"
    );
    let foreign_connect = send_http_request(
        listen,
        "CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n",
    )?;
    assert!(
        foreign_connect.starts_with("HTTP/1.1 403 Forbidden")
            && foreign_connect.contains("ru-sovereign"),
        "foreign CONNECT bypassed ru_sovereign enforcement: {foreign_connect}"
    );
    drop(mitm_proxy);

    // 2. Live RU sovereign proxy WITH MITM disabled -> doctor MUST report CONNECT_enabled=false & Level 1.
    let ipc_no_mitm = tmp.path().join("no-mitm.ipc");
    let cfg_no_mitm = tmp.path().join("ru-no-mitm.toml");
    fs::write(
        &cfg_no_mitm,
        format!(
            "profile = \"strict\"\n\
             [modules]\n\
             mitm_proxy = false\n\
             [proxy]\n\
             upstream = \"http://127.0.0.1:8000\"\n\
             [proxy.mitm]\n\
             ca_dir = \"{}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n",
            ca_dir.display()
        ),
    )?;
    let mut no_mitm_proxy = ProxyChild(
        broxy_cmd(tmp.path())
            .args(["proxy", "--listen", "127.0.0.1:0", "--config"])
            .arg(&cfg_no_mitm)
            .arg("--socket")
            .arg(&ipc_no_mitm)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let mut announce2 = String::new();
    let stdout2 = no_mitm_proxy
        .0
        .stdout
        .take()
        .ok_or("missing proxy stdout")?;
    BufReader::new(stdout2).read_line(&mut announce2)?;
    assert!(announce2.contains("mitm=false"), "{announce2}");
    let listen2: SocketAddr = announce2
        .split_whitespace()
        .find_map(|w| w.strip_prefix("listening="))
        .ok_or("missing listening addr")?
        .parse()?;

    let cfg_no_mitm_doc = tmp.path().join("ru-no-mitm-doc.toml");
    fs::write(
        &cfg_no_mitm_doc,
        format!(
            "profile = \"strict\"\n\
             [modules]\n\
             mitm_proxy = false\n\
             [proxy]\n\
             listen = \"{listen2}\"\n\
             upstream = \"http://127.0.0.1:8000\"\n\
             [proxy.mitm]\n\
             ca_dir = \"{}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n",
            ca_dir.display()
        ),
    )?;
    let doc_no_mitm = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_no_mitm_doc)
        .arg("--socket")
        .arg(&ipc_no_mitm)
        .output()?;
    assert!(
        doc_no_mitm.status.success(),
        "doctor failed against live RU no-MITM daemon: stderr={}",
        String::from_utf8_lossy(&doc_no_mitm.stderr)
    );
    let no_mitm_report = String::from_utf8_lossy(&doc_no_mitm.stdout);
    assert!(
        no_mitm_report.contains("stats=true")
            && no_mitm_report.contains("CONNECT_enabled=false")
            && no_mitm_report.contains("Level 1"),
        "expected CONNECT_enabled=false & Level 1 when mitm_proxy=false: {no_mitm_report}"
    );
    Ok(())
}

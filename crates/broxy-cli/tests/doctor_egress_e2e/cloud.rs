use super::*;

#[test]
fn test4_deidentified_cloud_allows_openai_and_routes_without_external_network() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let sock = tmp.path().join("gate2.sock");
    let _gate2 = MockGate2Server::spawn(sock.clone(), Gate2Mode::Safe)?;

    let cfg_path = tmp.path().join("cloud.toml");
    fs::write(
        &cfg_path,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"https://api.openai.com\"\n\
             [[proxy.routes]]\n\
             prefix = \"/anthropic\"\n\
             upstream = \"https://api.anthropic.com\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_deidentified_cloud\"\n\
             gate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;

    let started = Instant::now();
    let out = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_path)
        .output()?;
    let elapsed = started.elapsed();
    assert!(
        out.status.success(),
        "deidentified_cloud doctor failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Check gate2_socket: READY | protocol=broxy.gate2.v1"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_deidentified_cloud"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("proxy.upstream=https://api.openai.com (explicit)")
            && stdout.contains("route[prefix=/anthropic]=https://api.anthropic.com"),
        "{stdout}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "egress_route check must remain purely local without external network calls (took {elapsed:?})"
    );

    // Also verify `ru_deidentified_cloud` + `https://api.openai.com` when Gate 2 is disabled.
    let cfg_no_gate2 = tmp.path().join("cloud-no-gate2.toml");
    fs::write(
        &cfg_no_gate2,
        "profile = \"strict\"\n\
         [proxy]\n\
         upstream = \"https://api.openai.com\"\n\
         [compliance.ru_152fz]\n\
         enabled = true\n\
         egress = \"ru_deidentified_cloud\"\n",
    )?;
    let out_no_gate2 = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_no_gate2)
        .output()?;
    assert!(
        out_no_gate2.status.success(),
        "deidentified_cloud without gate2 failed: stderr={}",
        String::from_utf8_lossy(&out_no_gate2.stderr)
    );
    let stdout_no_gate2 = String::from_utf8_lossy(&out_no_gate2.stdout);
    assert!(
        stdout_no_gate2.contains("Check gate2_socket: DISABLED"),
        "{stdout_no_gate2}"
    );
    assert!(
        stdout_no_gate2.contains(
            "Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_deidentified_cloud"
        ),
        "{stdout_no_gate2}"
    );
    Ok(())
}

#[test]
fn test5_sovereign_refuses_foreign_proxy_route_even_with_local_primary_upstream() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("mixed-routes.toml");
    fs::write(
        &cfg_path,
        "profile = \"strict\"\n\
         [proxy]\n\
         upstream = \"http://127.0.0.1:8000\"\n\
         [[proxy.routes]]\n\
         prefix = \"/cloud\"\n\
         upstream = \"https://api.anthropic.com\"\n\
         [compliance.ru_152fz]\n\
         enabled = true\n\
         egress = \"ru_sovereign\"\n",
    )?;

    let out = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_path)
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Check gate2_socket: DISABLED"), "{stdout}");
    assert!(
        stdout.contains(
            "Check egress_route (Egress policy & upstream route): REFUSED | mode=ru_sovereign"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("route[prefix=/cloud]=https://api.anthropic.com")
            && stdout.contains("api.anthropic.com"),
        "{stdout}"
    );
    Ok(())
}

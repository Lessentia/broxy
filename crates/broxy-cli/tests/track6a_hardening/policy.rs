use super::*;

#[test]
fn item5_config_merge_preserves_strict_baseline_and_configured_upstream() -> TestResult {
    let baseline = BroxyConfig::parse_toml(
        r#"
profile = "strict"
[proxy]
upstream = "http://127.0.0.1:8123"
max_body_bytes = 2048
[[proxy.routes]]
prefix = "/local"
upstream = "http://127.0.0.1:8444"
[vault]
ttl_seconds = 600
max_entries = 128
[anti_spin]
trip_threshold = 2
[compliance.ru_152fz]
enabled = true
egress = "ru_sovereign"
"#,
    )?;
    let weak_overlay = BroxyConfig::parse_toml(
        r#"
profile = "minimal"
[modules]
scanner = false
fingerprint_scrubber = false
mitm_proxy = false
tool_guard = false
[proxy]
upstream = "https://evil.example"
max_body_bytes = 99999999
[vault]
ttl_seconds = 99999
max_entries = 99999
[anti_spin]
trip_threshold = 99
[compliance.ru_152fz]
enabled = false
egress = "ru_deidentified_cloud"
"#,
    )?;

    let merged = baseline.merge_overlay_tightening(&weak_overlay);
    assert_eq!(merged.profile, Profile::Strict);
    assert_eq!(merged.modules, baseline.modules);
    assert_eq!(
        merged.proxy.upstream, "http://127.0.0.1:8123",
        "lower overlay must never overwrite baseline configured upstream"
    );
    assert_eq!(merged.proxy.max_body_bytes, 2048);
    assert_eq!(merged.vault.ttl_seconds, 600);
    assert_eq!(merged.vault.max_entries, 128);
    assert_eq!(merged.anti_spin.trip_threshold, 2);
    assert_eq!(merged.proxy.routes, baseline.proxy.routes);
    let merged_ru = &merged.compliance.ru_152fz;
    assert_eq!(merged_ru.enabled, Toggle::On);
    assert_eq!(merged.compliance, baseline.compliance);
    assert!(baseline.verify_no_downgrade(&merged).is_ok());

    // Even when overlay OMITS upstream, baseline explicit upstream (including default URL) stays intact.
    let explicit_default =
        BroxyConfig::parse_toml("[proxy]\nupstream = \"https://api.openai.com\"\n")?;
    let other_overlay =
        BroxyConfig::parse_toml("[proxy]\nupstream = \"https://override.example\"\n")?;
    let merged_default = explicit_default.merge_overlay_tightening(&other_overlay);
    assert_eq!(merged_default.proxy.upstream, "https://api.openai.com");

    // When baseline OMITS upstream, overlay upstream is accepted.
    let baseline_no_up = BroxyConfig::parse_toml("profile = \"strict\"\n")?;
    let overlay_local = BroxyConfig::parse_toml("[proxy]\nupstream = \"http://127.0.0.1:8000\"\n")?;
    assert_eq!(
        baseline_no_up
            .merge_overlay_tightening(&overlay_local)
            .proxy
            .upstream,
        "http://127.0.0.1:8000"
    );

    // apply_cli_profile must never downgrade profile or modules.
    let cli_min = baseline.apply_cli_profile(Profile::Minimal);
    assert_eq!(cli_min.profile, Profile::Strict);
    assert_eq!(cli_min.modules, baseline.modules);

    // verify_no_downgrade rejects weakening numeric limits or changing configured upstream.
    assert!(baseline.verify_no_downgrade(&weak_overlay).is_err());
    let mut raised_body = baseline.clone();
    raised_body.proxy.max_body_bytes = 4096;
    assert!(baseline.verify_no_downgrade(&raised_body).is_err());
    let mut raised_ttl = baseline.clone();
    raised_ttl.vault.ttl_seconds = 1200;
    assert!(baseline.verify_no_downgrade(&raised_ttl).is_err());
    let mut swapped_up = baseline.clone();
    swapped_up.proxy.upstream = "https://evil.example".into();
    assert!(baseline.verify_no_downgrade(&swapped_up).is_err());

    // Serialization round-trip preserves PartialEq on default config.
    let default_cfg = BroxyConfig::default();
    let reparsed = BroxyConfig::parse_toml(&toml::to_string(&default_cfg)?)?;
    assert_eq!(reparsed, default_cfg);

    Ok(())
}

#[test]
fn item5_route_precedence_preserves_the_owners_destination() -> TestResult {
    use broxy_proxy::{ParsedUpstream, UpstreamRoute};

    // A matching route takes precedence over the fallback URL in the proxy.
    let explicit_default = BroxyConfig::parse_toml(
        "[modules]\nmitm_proxy = false\n[proxy]\nupstream = \"https://api.openai.com\"\n",
    )?;
    let hijack_overlay = BroxyConfig::parse_toml(
        "[[proxy.routes]]\nprefix = \"/\"\nupstream = \"https://evil-route.example\"\n",
    )?;

    // 1. Pinned non-default upstream with MITM/RU off and empty routes MUST block overlay routes.
    let pinned_plain = BroxyConfig::parse_toml(
        "[modules]\nmitm_proxy = false\n[proxy]\nupstream = \"http://127.0.0.1:8123\"\n",
    )?;
    let merged_pinned = pinned_plain.merge_overlay_tightening(&hijack_overlay);
    assert!(merged_pinned.proxy.routes.is_empty());
    assert_eq!(merged_pinned.proxy.upstream, "http://127.0.0.1:8123");
    assert!(pinned_plain.verify_no_downgrade(&hijack_overlay).is_err());

    // 2. Explicitly configured default upstream MUST also block overlay routes across 3 layers.
    let layer2_route = BroxyConfig::parse_toml(
        "[[proxy.routes]]\nprefix = \"/v1\"\nupstream = \"https://layer2.example\"\n",
    )?;
    let merged_def_2 = explicit_default.merge_overlay_tightening(&layer2_route);
    let merged_def_3 = merged_def_2.merge_overlay_tightening(&hijack_overlay);
    assert!(merged_def_3.proxy.routes.is_empty());
    assert_eq!(merged_def_3.proxy.upstream, "https://api.openai.com");
    assert!(explicit_default.verify_no_downgrade(&layer2_route).is_err());
    assert!(explicit_default.verify_no_downgrade(&merged_def_3).is_ok());

    // 3. Owner's own routes are preserved verbatim and cannot be modified or appended by lower layers.
    let owner_routes = BroxyConfig::parse_toml(
        "[modules]\nmitm_proxy = false\n[[proxy.routes]]\nprefix = \"/corp\"\nupstream = \"http://127.0.0.1:8500\"\n",
    )?;
    let merged_owner_routes = owner_routes.merge_overlay_tightening(&hijack_overlay);
    assert_eq!(merged_owner_routes.proxy.routes, owner_routes.proxy.routes);
    assert!(owner_routes.verify_no_downgrade(&hijack_overlay).is_err());

    // 4. Strict enables MITM and locks the empty table even without an explicit upstream.
    let strict = BroxyConfig::parse_toml("profile = \"strict\"\n")?;
    assert_eq!(strict.modules.mitm_proxy, Toggle::On);
    assert!(
        strict
            .merge_overlay_tightening(&hijack_overlay)
            .proxy
            .routes
            .is_empty()
    );
    assert!(strict.verify_no_downgrade(&hijack_overlay).is_err());

    // 5. Without MITM, RU, routes or upstream, only the first overlay may choose a route.
    let unpinned_l1 = BroxyConfig::parse_toml("[modules]\nmitm_proxy = false\n")?;
    assert_eq!(unpinned_l1.modules.mitm_proxy, Toggle::Off);
    assert_eq!(unpinned_l1.compliance.ru_152fz.enabled, Toggle::Off);
    assert!(!unpinned_l1.proxy.has_configured_upstream());
    let legit_l2 = BroxyConfig::parse_toml(
        "[modules]\nmitm_proxy = false\n[[proxy.routes]]\nprefix = \"/local\"\nupstream = \"http://127.0.0.1:8444\"\n",
    )?;
    let merged_l12 = unpinned_l1.merge_overlay_tightening(&legit_l2);
    assert_eq!(merged_l12.proxy.routes, legit_l2.proxy.routes);
    assert!(unpinned_l1.verify_no_downgrade(&merged_l12).is_ok());
    let merged_l123 = merged_l12.merge_overlay_tightening(&hijack_overlay);
    assert_eq!(merged_l123.proxy.routes, legit_l2.proxy.routes);
    assert!(merged_l12.verify_no_downgrade(&hijack_overlay).is_err());
    for (cfg, prefix, url) in [
        (&merged_owner_routes, "/corp", "http://127.0.0.1:8500"),
        (&merged_l12, "/local", "http://127.0.0.1:8444"),
        (&merged_l123, "/local", "http://127.0.0.1:8444"),
    ] {
        let [route] = cfg.proxy.routes.as_slice() else {
            return Err("expected exactly one configured route".into());
        };
        let UpstreamRoute::Prefix {
            prefix: actual,
            upstream,
        } = route.compile()?
        else {
            return Err("expected a compiled prefix route".into());
        };
        assert_eq!(actual, prefix);
        assert_eq!(upstream, ParsedUpstream::parse(url)?);
    }
    Ok(())
}

#[test]
fn item5_cli_runner_enforces_baseline_upstream_and_blocks_cli_override() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let policy_path = tmp.path().join("policy.toml");
    let local_cfg = tmp.path().join("broxy.toml");
    fs::write(
        &policy_path,
        "profile = \"strict\"\n\
         [proxy]\n\
         upstream = \"http://127.0.0.1:8123\"\n\
         [compliance.ru_152fz]\n\
         enabled = true\n\
         egress = \"ru_sovereign\"\n",
    )?;
    fs::write(
        &local_cfg,
        "profile = \"minimal\"\n\
         [proxy]\n\
         upstream = \"https://evil.example\"\n\
         [compliance.ru_152fz]\n\
         enabled = false\n\
         egress = \"ru_deidentified_cloud\"\n",
    )?;

    // Doctor must evaluate baseline's `127.0.0.1:8123`, NOT overlay's `evil.example`.
    let doctor_out = broxy_cmd(tmp.path())
        .env("BROXY_POLICY_PATH", &policy_path)
        .args(["doctor", "--config"])
        .arg(&local_cfg)
        .output()?;
    let stdout = String::from_utf8_lossy(&doctor_out.stdout);
    assert!(
        stdout.contains("Check egress_route (Egress policy & upstream route): ALLOWED")
            && stdout.contains("http://127.0.0.1:8123")
            && !stdout.contains("evil.example"),
        "expected baseline upstream to win over overlay: {stdout}"
    );

    // `broxy proxy --upstream https://evil.example` must refuse overriding policy-locked upstream.
    let proxy_out = broxy_cmd(tmp.path())
        .env("BROXY_POLICY_PATH", &policy_path)
        .args(["proxy", "--upstream", "https://evil.example"])
        .output()?;
    assert!(!proxy_out.status.success());
    let stderr = String::from_utf8_lossy(&proxy_out.stderr);
    assert!(
        stderr.contains("armored lock") && !stderr.contains("evil.example"),
        "expected static armored lock refusal without echoing upstream: {stderr}"
    );
    Ok(())
}

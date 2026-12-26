//! Track 6A regression tests for Items 5, 6, and 7 in `broxy-cli`:
//! - Item 5: CLI and proxy config merge does not weaken strict baseline and does not
//!   overwrite a configured upstream by lower layers.
//! - Item 6: `verify-file` fails fast on FIFO and symlink-to-FIFO with static stderr.
//! - Item 7: CLI/config/proxy errors are static without echoing inputs, lengths, or offsets.

#[path = "../src/domain"]
pub mod domain {
    pub mod args;
    pub mod config;
    pub mod counter_map;
    pub mod efficiency;
    pub mod feedback;
    pub mod handoff;
    pub mod impact;
    pub mod invocation;
    pub mod project;
    pub mod reconcile;
}

use domain::args::parse as parse_cli_args;
use domain::config::{BroxyConfig, Profile, Toggle};
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn Error>>;

fn broxy_cmd(tmp: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.current_dir(tmp)
        .env("BROXY_SESSION_MODE", "manual")
        .env("XDG_CONFIG_HOME", tmp)
        .env("HOME", tmp)
        .env_remove("BROXY_POLICY_PATH");
    cmd
}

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
    let explicit_default = BroxyConfig::parse_toml(
        "[proxy]\nupstream = \"https://api.openai.com\"\n",
    )?;
    let other_overlay = BroxyConfig::parse_toml(
        "[proxy]\nupstream = \"https://override.example\"\n",
    )?;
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
    assert!(strict.merge_overlay_tightening(&hijack_overlay).proxy.routes.is_empty());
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
        let UpstreamRoute::Prefix { prefix: actual, upstream } = route.compile()? else {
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

#[test]
fn item7_cli_and_config_errors_are_static_without_input_echo_or_offsets() -> TestResult {
    // 1. Config parse errors: no raw TOML, no line/column, no secret echo.
    let err_toml = BroxyConfig::parse_toml("upstream = \"CANARY_TOML_SECRET\n")
        .expect_err("bad toml")
        .to_string();
    assert!(
        !err_toml.contains("CANARY_TOML_SECRET")
            && !err_toml.contains("line")
            && !err_toml.contains("column"),
        "{err_toml}"
    );

    for (snippet, canary) in [
        ("[proxy]\nlisten = \"CANARY_LISTEN\"\n", "CANARY_LISTEN"),
        ("[proxy]\nsession_scope = \"CANARY SCOPE!\"\n", "CANARY"),
        (
            "[compliance.ru_152fz]\nauthorized_sinks = [\"CANARY SINK!\"]\n",
            "CANARY",
        ),
        (
            "[compliance.ru_152fz]\nsovereign_allow_hosts = [\"CANARY HOST\"]\n",
            "CANARY",
        ),
    ] {
        let err = BroxyConfig::parse_toml(snippet)
            .expect_err("invalid config")
            .to_string();
        assert!(!err.contains(canary), "leaked `{canary}` in `{err}`");
    }

    // 2. CLI argument parsing errors: no echoing forbidden options or user values.
    let parse_vec = |items: &[&str]| {
        let args: Vec<OsString> = items.iter().map(OsString::from).collect();
        parse_cli_args(args.into_iter())
    };
    let err_forbid = parse_vec(&["proxy", "--no-mitm"]).expect_err("forbidden");
    assert!(
        err_forbid.contains("armored lock") && !err_forbid.contains("--no-mitm"),
        "{err_forbid}"
    );
    let err_prof = parse_vec(&["proxy", "--profile", "CANARY_PROF"]).expect_err("bad profile");
    assert!(!err_prof.contains("CANARY_PROF"), "{err_prof}");
    let err_scope =
        parse_vec(&["proxy", "--session-scope", "CANARY SCOPE!"]).expect_err("bad scope");
    assert!(!err_scope.contains("CANARY"), "{err_scope}");
    let err_mode = parse_vec(&[
        "contour",
        "serve",
        "--upstream",
        "http://127.0.0.1:8000",
        "--mode",
        "CANARY_MODE",
    ])
    .expect_err("bad mode");
    assert!(!err_mode.contains("CANARY_MODE"), "{err_mode}");

    // 3. `broxy scan` on invalid UTF-8 must not echo byte offsets.
    let tmp = tempfile::tempdir()?;
    let mut child = broxy_cmd(tmp.path())
        .arg("scan")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&[b'a', b'b', 0xff, b'c'])?;
    }
    let out = child.wait_with_output()?;
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("index") && !stderr.contains("byte") && !stderr.contains('2'),
        "scan UTF-8 error echoed offset: {stderr}"
    );

    // 4. `broxy validate` on two different-length invalid files produces identical static output (no offset/echo).
    let bad_short = tmp.path().join("short.toml");
    let bad_long = tmp.path().join("long.toml");
    fs::write(&bad_short, concat!("sec", "ret = 'aaa' ???\n"))?;
    fs::write(
        &bad_long,
        concat!("sec", "ret = 'aaaaaaaaaaaaaaaaaaaaaa' ???\n"),
    )?;
    for agent_val in ["0", "1"] {
        let out_s = broxy_cmd(tmp.path())
            .env("BROXY_AGENT", agent_val)
            .args(["validate", "toml"])
            .arg(&bad_short)
            .output()?;
        let out_l = broxy_cmd(tmp.path())
            .env("BROXY_AGENT", agent_val)
            .args(["validate", "toml"])
            .arg(&bad_long)
            .output()?;
        assert_eq!(out_s.status.code(), Some(1));
        assert_eq!(out_l.status.code(), Some(1));
        assert_eq!(out_s.stdout, out_l.stdout, "validate stdout leaked length/offset (agent={agent_val})");
        let txt = String::from_utf8_lossy(&out_s.stdout);
        assert!(
            !txt.contains("line") && !txt.contains("column") && !txt.contains("aaa"),
            "validate output leaked location/content: {txt}"
        );
    }

    // 5. `broxy run` on non-UTF-8 child output must not leak exact byte offset in --raw or default
    //    mode, while preserving PR #16 3-axis refusal receipts and closed-prefix triage salvage.
    let run_s = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .args(["run", "--raw", "--shell", "--", "printf 'a\\377' >&2; exit 9"])
        .output()?;
    let run_l = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .args(["run", "--raw", "--shell", "--", "printf 'aaaaaaaaaaaa\\377' >&2; exit 9"])
        .output()?;
    assert_eq!(run_s.status.code(), Some(2));
    assert_eq!(run_l.status.code(), Some(2));
    assert_eq!(run_s.stderr, run_l.stderr, "run --raw non-UTF-8 stderr leaked byte offset");
    let run_err = String::from_utf8_lossy(&run_s.stderr);
    assert!(
        run_err.contains("non-UTF-8 child output")
            && !run_err.contains("offset")
            && run_err.contains("child=exit_nonzero(9)")
            && run_err.contains("status 9")
            && run_err.contains("protection=refused")
            && run_err.contains("stage=invalid_utf8")
            && run_err.contains("reason=invalid_utf8"),
        "unexpected run --raw non-UTF-8 stderr: {run_err}"
    );

    let def_s = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .args(["run", "--shell", "--", "printf 'a\\377'; exit 9"])
        .output()?;
    let def_l = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .args(["run", "--shell", "--", "printf 'aaaaaaaaaaaa\\377'; exit 9"])
        .output()?;
    assert_eq!(def_s.status.code(), Some(2));
    assert_eq!(def_l.status.code(), Some(2));
    assert!(def_s.stdout.is_empty() && def_l.stdout.is_empty());
    assert_eq!(def_s.stderr, def_l.stderr, "run default non-UTF-8 stderr leaked byte offset");
    let def_err = String::from_utf8_lossy(&def_s.stderr);
    assert!(
        def_err.contains("non-UTF-8 child output")
            && !def_err.contains("offset")
            && def_err.contains("child=exit_nonzero(9)")
            && def_err.contains("output=refused_none")
            && def_err.contains("safe_summary=none"),
        "unexpected run default non-UTF-8 stderr: {def_err}"
    );

    let fact = "src/lib.rs:42:13: error[E0308]: mismatched types\n";
    let salv_a = tmp.path().join("salv_short.bin");
    let salv_b = tmp.path().join("salv_long.bin");
    fs::write(&salv_a, [fact.as_bytes(), b"x\xff"].concat())?;
    fs::write(&salv_b, [fact.as_bytes(), b"xxxxxxxxxxxxxxxxxxxx\xff"].concat())?;
    let sa = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .env("BROXY_AGENT", "1")
        .args(["run", "--", "cat"])
        .arg(&salv_a)
        .output()?;
    let sb = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .env("BROXY_AGENT", "1")
        .args(["run", "--", "cat"])
        .arg(&salv_b)
        .output()?;
    assert_eq!(sa.status.code(), Some(2));
    assert_eq!(sb.status.code(), Some(2));
    assert!(sa.stdout.is_empty() && sb.stdout.is_empty());
    assert_eq!(sa.stderr, sb.stderr, "salvaged non-UTF-8 stderr leaked byte offset");
    let salv_err = String::from_utf8_lossy(&sa.stderr);
    assert!(
        salv_err.contains("non-UTF-8 child output")
            && !salv_err.contains("offset")
            && !salv_err.contains("safe_prefix_lines")
            && salv_err.contains("output=partial_safe_summary")
            && salv_err.contains("safe_summary=triage_prefix")
            && salv_err.contains("E0308"),
        "unexpected salvaged non-UTF-8 stderr: {salv_err}"
    );

    // Refusal line must stay invariant across different prefix line counts and different
    // --raw delivered byte counts while preserving safe_summary and real stream delivery.
    let salv_more = tmp.path().join("salv_more_lines.bin");
    fs::write(&salv_more, [fact.as_bytes(), b"ok1\nok2\nok3\nx\xff"].concat())?;
    let sc = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .env("BROXY_AGENT", "1")
        .args(["run", "--", "cat"])
        .arg(&salv_more)
        .output()?;
    assert_eq!(sc.status.code(), Some(2));
    assert!(sc.stdout.is_empty());
    let sc_err = String::from_utf8_lossy(&sc.stderr);
    assert_eq!(
        salv_err.lines().next(),
        sc_err.lines().next(),
        "triage refusal line varied with prefix line count"
    );
    assert!(
        sc_err.contains("broxy: safe_summary=") && sc_err.contains("E0308"),
        "expected safe_summary preserved: {sc_err}"
    );

    let raw_part_a = tmp.path().join("raw_part_a.txt");
    let raw_part_b = tmp.path().join("raw_part_b.txt");
    let bad_tail = concat!("INFO ok\n{\"tok", "en\": NaN}\n");
    fs::write(&raw_part_a, format!("{}{bad_tail}", "safe row\n".repeat(2_200)))?;
    fs::write(&raw_part_b, format!("{}{bad_tail}", "safe row\n".repeat(3_800)))?;
    let ra = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .args(["run", "--raw", "--", "cat"])
        .arg(&raw_part_a)
        .output()?;
    let rb = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .args(["run", "--raw", "--", "cat"])
        .arg(&raw_part_b)
        .output()?;
    assert_eq!(ra.status.code(), Some(2));
    assert_eq!(rb.status.code(), Some(2));
    assert!(!ra.stdout.is_empty() && rb.stdout.len() > ra.stdout.len());
    assert_eq!(
        ra.stderr, rb.stderr,
        "--raw partial_stream refusal stderr varied with delivered byte count"
    );
    let ra_err = String::from_utf8_lossy(&ra.stderr);
    assert!(
        ra_err.contains("output=partial_stream")
            && ra_err.contains("stream=stdout, safe_summary=none")
            && ra_err.contains("reason=malformed_json")
            && !ra_err.contains("emitted_bytes"),
        "unexpected --raw partial_stream refusal stderr: {ra_err}"
    );

    // 6. `broxy contour serve --sink <invalid>` must not echo raw sink input.
    let bad_sink = broxy_cmd(tmp.path())
        .args([
            "contour",
            "serve",
            "--upstream",
            "http://127.0.0.1:8000",
            "--sink",
            "CANARY_SINK_BAD!",
        ])
        .output()?;
    assert_eq!(bad_sink.status.code(), Some(2));
    let sink_err = String::from_utf8_lossy(&bad_sink.stderr);
    assert!(
        sink_err.contains("invalid sink identifier") && !sink_err.contains("CANARY_SINK_BAD"),
        "contour --sink error leaked input: {sink_err}"
    );

    // 7. `broxy validate <unknown_format>` must not echo raw format name.
    let bad_fmt = broxy_cmd(tmp.path())
        .args(["validate", "CANARY_FMT_XYZ"])
        .output()?;
    assert_eq!(bad_fmt.status.code(), Some(2));
    let fmt_err = String::from_utf8_lossy(&bad_fmt.stderr);
    assert!(
        fmt_err.contains("unknown validation format") && !fmt_err.contains("CANARY_FMT_XYZ"),
        "validate format error leaked input: {fmt_err}"
    );

    // 8. Missing `--config` and `BROXY_POLICY_PATH` emit identical static errors with zero path echo.
    let miss_cfg_a = tmp.path().join("canary_missing_cfg_alpha.toml");
    let miss_cfg_b = tmp.path().join("canary_missing_cfg_beta.toml");
    let cfg_err_a = broxy_cmd(tmp.path())
        .args(["proxy", "--config"])
        .arg(&miss_cfg_a)
        .output()?;
    let cfg_err_b = broxy_cmd(tmp.path())
        .args(["proxy", "--config"])
        .arg(&miss_cfg_b)
        .output()?;
    assert_eq!(cfg_err_a.status.code(), Some(2));
    assert_eq!(cfg_err_b.status.code(), Some(2));
    assert_eq!(
        cfg_err_a.stderr, cfg_err_b.stderr,
        "missing --config stderr differed across paths"
    );
    let cfg_err_text = String::from_utf8_lossy(&cfg_err_a.stderr);
    assert!(
        cfg_err_text.contains("file not found")
            && !cfg_err_text.contains("canary_missing_cfg_alpha")
            && !cfg_err_text.contains(&tmp.path().display().to_string()),
        "missing --config error leaked path: {cfg_err_text}"
    );

    let miss_pol_a = tmp.path().join("canary_missing_pol_alpha.toml");
    let miss_pol_b = tmp.path().join("canary_missing_pol_beta.toml");
    let pol_err_a = broxy_cmd(tmp.path())
        .env("BROXY_POLICY_PATH", &miss_pol_a)
        .args(["proxy"])
        .output()?;
    let pol_err_b = broxy_cmd(tmp.path())
        .env("BROXY_POLICY_PATH", &miss_pol_b)
        .args(["proxy"])
        .output()?;
    assert_eq!(pol_err_a.status.code(), Some(2));
    assert_eq!(pol_err_b.status.code(), Some(2));
    assert_eq!(
        pol_err_a.stderr, pol_err_b.stderr,
        "missing BROXY_POLICY_PATH stderr differed across paths"
    );
    let pol_err_text = String::from_utf8_lossy(&pol_err_a.stderr);
    assert!(
        pol_err_text.contains("file not found")
            && !pol_err_text.contains("canary_missing_pol_alpha")
            && !pol_err_text.contains(&tmp.path().display().to_string()),
        "missing BROXY_POLICY_PATH error leaked path: {pol_err_text}"
    );
    Ok(())
}

#[test]
fn item6_verify_file_fifo_and_symlink_fail_fast_with_static_stderr() -> TestResult {
    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const WRONG_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    let tmp = tempfile::tempdir()?;
    let regular = tmp.path().join("regular_payload.bin");
    fs::write(&regular, b"")?;
    let regular_link = tmp.path().join("regular_link.bin");
    symlink(&regular, &regular_link)?;

    // Regular file and symlink-to-regular preserve MATCH (rc=0) and MISMATCH (rc=1) contracts.
    for target in [&regular, &regular_link] {
        let ok = broxy_cmd(tmp.path())
            .args(["verify-file"])
            .arg(target)
            .arg(EMPTY_SHA256)
            .output()?;
        assert_eq!(ok.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&ok.stdout).starts_with("MATCH"));
        assert!(ok.stderr.is_empty());

        let mismatch = broxy_cmd(tmp.path())
            .args(["verify-file"])
            .arg(target)
            .arg(WRONG_SHA256)
            .output()?;
        assert_eq!(mismatch.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&mismatch.stdout).starts_with("MISMATCH"));
        assert!(mismatch.stderr.is_empty());
    }

    // Direct FIFO and symlink-to-FIFO fail fast (<2s) with rc=2, empty stdout, and static stderr.
    let fifo = tmp.path().join("canary_fifo_secret_99");
    let mkfifo_status = Command::new("mkfifo").arg(&fifo).status()?;
    assert!(mkfifo_status.success(), "mkfifo failed");
    let fifo_link = tmp.path().join("canary_link_secret_88");
    symlink(&fifo, &fifo_link)?;

    for target in [&fifo, &fifo_link] {
        let start = Instant::now();
        let mut child = broxy_cmd(tmp.path())
            .args(["verify-file"])
            .arg(target)
            .arg(EMPTY_SHA256)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let deadline = start + Duration::from_secs(2);
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("verify-file hung on FIFO target {}", target.display()).into());
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        if let Some(mut out) = child.stdout.take() {
            out.read_to_end(&mut stdout)?;
        }
        if let Some(mut err) = child.stderr.take() {
            err.read_to_end(&mut stderr)?;
        }
        assert_eq!(status.code(), Some(2), "expected rc=2 for FIFO target");
        assert!(
            stdout.is_empty(),
            "stdout must be empty on FIFO refusal: {:?}",
            String::from_utf8_lossy(&stdout)
        );
        let err_text = String::from_utf8(stderr)?;
        assert_eq!(
            err_text.trim(),
            "broxy: unsupported directory entry: FIFO",
            "stderr must be static without path, name, or numbers: {err_text:?}"
        );
    }
    Ok(())
}

use broxy_ops::AntiSpinConfig;
use broxy_proxy::{IpcServer, SessionDaemon, SessionId, SessionScope};
use broxy_scanner::ScanPolicy;
use broxy_vault::{RefKind, VaultConfig};
use std::fs;
use std::path::Path;
use std::process::Command;

fn broxy_bin() -> &'static str {
    env!("CARGO_BIN_EXE_broxy")
}

fn git(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .args(args)
        .output()
        .expect("run git")
}

fn init_repo(dir: &Path) {
    assert!(git(dir, &["init", "-q"]).status.success());
    assert!(git(dir, &["config", "user.email", "test@example.com"]).status.success());
    assert!(git(dir, &["config", "user.name", "Test"]).status.success());
}

#[test]
fn staged_git_check_blocks_leaks_preserves_zero_trace_and_supports_privacy_mode() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();
    init_repo(repo);

    // Commit a baseline file with clean Rust expressions and an already-committed legacy line + PEM header.
    let base = concat!(
        "const OLD: &str = \"ghp_1234567890abcdefghijklmnopqrstuvwx\";\n",
        "const SHA: &str = \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\";\n",
        "fn clean() { let token = op.map_or(\"\", |x| x); }\n",
    );
    fs::write(repo.join("lib.rs"), base).expect("write lib.rs");
    fs::write(repo.join("key.pem"), "-----BEGIN RSA PRIVATE KEY-----\n").expect("write pem");
    assert!(git(repo, &["add", "lib.rs", "key.pem"]).status.success());
    assert!(git(repo, &["commit", "-q", "-m", "init"]).status.success());

    // 1. Clean edit next to untouched historical secret must pass.
    fs::write(repo.join("lib.rs"), format!("{base}fn added() {{ let x = \"127.0.0.1\"; }}\n"))
        .expect("update lib.rs");
    assert!(git(repo, &["add", "lib.rs"]).status.success());
    let clean = Command::new(broxy_bin())
        .current_dir(repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("run broxy check");
    assert!(clean.status.success(), "clean diff failed: {}", String::from_utf8_lossy(&clean.stderr));
    let clean_json: serde_json::Value = serde_json::from_slice(&clean.stdout).expect("json");
    assert_eq!(clean_json["status"], "clean");

    // 2. Stage a real secret + a leaked Broxy handle + multiline PEM completion.
    let raw_secret = "sk-proj-RealSecretValue9876543210ABCDEF";
    let handle_leak = "{{ref:sec_a1b2c3d4}}";
    fs::write(
        repo.join("bad.rs"),
        format!("const K: &str = \"{raw_secret}\";\nconst H: &str = \"{handle_leak}\";\n"),
    )
    .expect("write bad.rs");
    fs::write(
        repo.join("key.pem"),
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAt1234567890abcdef\n-----END RSA PRIVATE KEY-----\n",
    )
    .expect("update key.pem");
    assert!(git(repo, &["add", "bad.rs", "key.pem"]).status.success());

    let blocked = Command::new(broxy_bin())
        .current_dir(repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("run broxy check");
    assert_eq!(blocked.status.code(), Some(1), "expected exit 1 on leaks");
    let stdout_s = String::from_utf8_lossy(&blocked.stdout);
    let stderr_s = String::from_utf8_lossy(&blocked.stderr);
    // Zero-Trace: zero bytes of raw secret or handle ID in stdout/stderr.
    assert!(!stdout_s.contains(raw_secret));
    assert!(!stderr_s.contains(raw_secret));
    assert!(!stdout_s.contains(handle_leak));
    assert!(!stderr_s.contains(handle_leak));

    let rep: serde_json::Value = serde_json::from_str(&stdout_s).expect("json");
    assert_eq!(rep["status"], "blocked");
    let kinds: Vec<&str> = rep["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter_map(|f| f["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"secret"), "missing secret: {rep}");
    assert!(kinds.contains(&"broxy_handle"), "missing broxy_handle: {rep}");
    assert!(kinds.contains(&"pem_private_key"), "missing pem: {rep}");

    // 3. Privacy mode (--privacy): off by default, flags local paths/IPs/ts.net when enabled.
    assert!(git(repo, &["reset", "-q"]).status.success());
    let _ = fs::remove_file(repo.join("bad.rs"));
    fs::write(
        repo.join("env.rs"),
        "const P: &str = \"/home/alice/.config/app.toml\";\nconst IP: &str = \"10.42.0.17:8080\";\nconst H: &str = \"db.tailnet.ts.net\";\n",
    )
    .expect("write env.rs");
    assert!(git(repo, &["add", "env.rs"]).status.success());

    let priv_off = Command::new(broxy_bin())
        .current_dir(repo)
        .args(["check", "--staged"])
        .output()
        .expect("broxy check default");
    assert!(priv_off.status.success(), "privacy must be OFF by default");

    let priv_on = Command::new(broxy_bin())
        .current_dir(repo)
        .args(["check", "--staged", "--privacy", "--json"])
        .output()
        .expect("broxy check --privacy");
    assert_eq!(priv_on.status.code(), Some(1));
    let priv_out = String::from_utf8_lossy(&priv_on.stdout);
    assert!(!priv_out.contains("/home/alice"));
    assert!(!priv_out.contains("10.42.0.17"));
    assert!(!priv_out.contains("db.tailnet.ts.net"));
    let priv_json: serde_json::Value = serde_json::from_str(&priv_out).expect("json");
    let p_kinds: Vec<&str> = priv_json["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|f| f["kind"].as_str())
        .collect();
    assert!(p_kinds.contains(&"privacy_path"));
    assert!(p_kinds.contains(&"privacy_ip"));
    assert!(p_kinds.contains(&"privacy_host"));
}

#[test]
fn staged_check_catches_custom_live_vault_secret_and_resists_prefix_probe() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    init_repo(&repo);
    fs::write(repo.join("a.txt"), "init\n").expect("write a.txt");
    assert!(git(&repo, &["add", "a.txt"]).status.success());
    assert!(git(&repo, &["commit", "-q", "-m", "init"]).status.success());

    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("daemon");
    let client = daemon.client();
    let custom_secret = "MyCorp-VaultOnly-Pass-9918!";
    let handle = client
        .vault_put(RefKind::Secret, custom_secret.as_bytes())
        .expect("vault put");
    let sock = tmp.path().join("broxy.sock");
    let _ipc = IpcServer::bind(sock.clone(), client).expect("ipc server");

    // Prefix probe must remain clean (anti-oracle).
    fs::write(repo.join("a.txt"), "init\nprobe = \"MyCorp-VaultOnly-Pass-9918\"\n")
        .expect("write probe");
    assert!(git(&repo, &["add", "a.txt"]).status.success());
    let probe = Command::new(broxy_bin())
        .current_dir(&repo)
        .args(["check", "--staged", "--socket"])
        .arg(&sock)
        .arg("--json")
        .output()
        .expect("broxy check probe");
    assert!(probe.status.success(), "prefix probe falsely blocked: {}", String::from_utf8_lossy(&probe.stdout));

    // Exact custom secret (not matched by any regex!) must be caught via vault.
    fs::write(repo.join("a.txt"), format!("init\nlet s = \"{custom_secret}\";\n"))
        .expect("write leak");
    assert!(git(&repo, &["add", "a.txt"]).status.success());
    let leak = Command::new(broxy_bin())
        .current_dir(&repo)
        .args(["check", "--staged", "--socket"])
        .arg(&sock)
        .arg("--json")
        .output()
        .expect("broxy check leak");
    assert_eq!(leak.status.code(), Some(1));
    let out = String::from_utf8_lossy(&leak.stdout);
    assert!(!out.contains(custom_secret));
    assert!(!out.contains(handle.as_str()));
    let json: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(json["vault_checked"], true);
    assert_eq!(json["findings"][0]["kind"], "vault_secret");
    assert_eq!(json["findings"][0]["line"], 2);
}

#[test]
fn hook_snippet_and_ast_check_cli_protect_git_hooks() {
    let snip = Command::new(broxy_bin())
        .args(["check", "--hook-snippet"])
        .output()
        .expect("hook snippet");
    assert!(snip.status.success());
    let text = String::from_utf8_lossy(&snip.stdout);
    assert!(text.contains("broxy check --staged"));
    assert!(text.contains("--privacy"));

    for cmd in [
        &["ast", "check", "git commit --no-verify -m x"][..],
        &["ast", "check", "--exec", "git", "commit", "-n", "-m", "x"][..],
        &["ast", "check", "git -c core.hooksPath=/dev/null commit -m x"][..],
        &["ast", "check", "rm .git/hooks/pre-commit"][..],
        &["ast", "check", "git add -f .env"][..],
    ] {
        let out = Command::new(broxy_bin()).args(cmd).output().expect("ast check");
        assert!(!out.status.success(), "expected block for {cmd:?}");
    }
}

#[test]
fn real_git_pre_commit_hook_blocks_secret_and_allows_clean_commit() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();
    init_repo(repo);

    let hook = repo.join(".git/hooks/pre-commit");
    fs::write(&hook, format!("#!/usr/bin/env sh\nexec \"{}\" check --staged\n", broxy_bin()))
        .expect("write hook");
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).expect("chmod hook");

    fs::write(repo.join("ok.rs"), "pub fn ok() -> u32 { 42 }\n").expect("write ok.rs");
    assert!(git(repo, &["add", "ok.rs"]).status.success());
    let ok_commit = git(repo, &["commit", "-m", "clean commit"]);
    assert!(
        ok_commit.status.success(),
        "clean commit rejected by hook: {}",
        String::from_utf8_lossy(&ok_commit.stderr)
    );

    let secret = "ghp_1234567890abcdefghijklmnopqrstuvwx";
    fs::write(repo.join("leak.rs"), format!("pub const T: &str = \"{secret}\";\n"))
        .expect("write leak.rs");
    assert!(git(repo, &["add", "leak.rs"]).status.success());
    let bad_commit = git(repo, &["commit", "-m", "leaked"]);
    assert!(!bad_commit.status.success(), "leaked commit must be blocked by pre-commit hook");
    let stderr = String::from_utf8_lossy(&bad_commit.stderr);
    assert!(stderr.contains("BROXY CHECK BLOCKED"));
    assert!(!stderr.contains(secret), "secret leaked in hook stderr");
}

#[test]
fn scoped_broxy_run_closes_hook_gap_for_both_direct_and_compound_git_commit() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    init_repo(&repo);
    fs::write(repo.join("a.txt"), "init\n").expect("write a.txt");
    assert!(git(&repo, &["add", "a.txt"]).status.success());
    assert!(git(&repo, &["commit", "-q", "-m", "init"]).status.success());

    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("daemon");
    let sid_str = "bxs_0123456789abcdef0123456789abcdef";
    let sid = SessionId::parse(sid_str).expect("sid");
    let scoped = daemon.client().with_scope(SessionScope::Scoped(sid));
    let secret = "MyCorp-ScopedOnly-Pass-9918!";
    let _ = scoped.vault_put(RefKind::Secret, secret.as_bytes()).expect("put");
    let sock = tmp.path().join("broxy.sock");
    let _ipc = IpcServer::bind(sock.clone(), daemon.client()).expect("bind");

    // 1. Direct `broxy run -- git commit` WITHOUT any pre-commit hook installed must block unquoted .env vault secret!
    fs::write(repo.join("prod.env"), format!("SECRET={secret}\n")).expect("write prod.env");
    assert!(git(&repo, &["add", "prod.env"]).status.success());
    let direct_run = Command::new(broxy_bin())
        .current_dir(&repo)
        .env("BROXY_SESSION_ID", sid_str)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .args(["run", "--socket"])
        .arg(&sock)
        .args(["--", "git", "commit", "-m", "should block"])
        .output()
        .expect("run git commit");
    assert!(!direct_run.status.success(), "scoped pre-exec check failed to block direct git commit");
    let err1 = String::from_utf8_lossy(&direct_run.stderr);
    assert!(err1.contains("vault_secret"), "expected vault_secret block: {err1}");
    assert!(!err1.contains(secret));

    // 2. Raw secret in `git commit -m` must be blocked before git executes!
    assert!(git(&repo, &["reset", "-q", "prod.env"]).status.success());
    let _ = fs::remove_file(repo.join("prod.env"));
    fs::write(repo.join("a.txt"), "init\nok\n").expect("write a.txt");
    assert!(git(&repo, &["add", "a.txt"]).status.success());
    let raw_msg = "sk-proj-CommitMsgSecretValue1234567890";
    let msg_run = Command::new(broxy_bin())
        .current_dir(&repo)
        .env("BROXY_SESSION_ID", sid_str)
        .args(["run", "--socket"])
        .arg(&sock)
        .args(["--", "git", "commit", "-m", &format!("fix using {raw_msg}")])
        .output()
        .expect("run git commit -m");
    assert!(!msg_run.status.success(), "raw secret in -m must be blocked");
    assert!(!String::from_utf8_lossy(&msg_run.stderr).contains(raw_msg));

    // 3. Compound `broxy run "git add late.env && git commit -m ok"` with pre-commit hook uses BROXY_CHECK_TOKEN
    //    while keeping BROXY_SESSION_ID stripped from child!
    let hook = repo.join(".git/hooks/pre-commit");
    fs::write(
        &hook,
        format!(
            "#!/usr/bin/env sh\n[ -z \"$BROXY_SESSION_ID\" ] || exit 99\nexec \"{}\" check --staged\n",
            broxy_bin()
        ),
    )
    .expect("write hook");
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(repo.join("late.env"), format!("API_PASS={secret}\n")).expect("write late.env");
    let compound = Command::new(broxy_bin())
        .current_dir(&repo)
        .env("BROXY_SESSION_ID", sid_str)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .args(["run", "--socket"])
        .arg(&sock)
        .arg("git add late.env && git commit -m ok")
        .output()
        .expect("compound run");
    assert!(
        !compound.status.success(),
        "compound git add && git commit must be blocked via check-only token"
    );
    assert_ne!(compound.status.code(), Some(99), "BROXY_SESSION_ID leaked into git hook!");
}

#[test]
fn gitattributes_binary_disguised_text_is_caught_while_real_binary_is_skipped() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();
    init_repo(repo);

    fs::write(repo.join(".gitattributes"), "*.env binary\nsecrets.txt -diff\n")
        .expect("write gitattributes");
    assert!(git(repo, &["add", ".gitattributes"]).status.success());
    assert!(git(repo, &["commit", "-q", "-m", "attrs"]).status.success());

    let secret = "sk-proj-DisguisedBinarySecret1234567890";
    fs::write(repo.join("prod.env"), format!("OPENAI_KEY={secret}\n")).expect("write env");
    fs::write(
        repo.join("image.png"),
        [0x89u8, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x01, 0x02],
    )
    .expect("write png");
    assert!(git(repo, &["add", "prod.env", "image.png"]).status.success());

    let out = Command::new(broxy_bin())
        .current_dir(repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check staged");
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains(secret));
    let json: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert_eq!(json["skipped_binaries"], 1, "real png should remain skipped: {json}");
    assert_eq!(json["findings"][0]["path"], "prod.env");
    assert_eq!(json["findings"][0]["kind"], "secret");

    // Verify --commit-msg CLI option and broxy doctor git hooks output.
    let msg_file = repo.join("COMMIT_EDITMSG");
    fs::write(&msg_file, format!("chore: test\n\nleak {secret}\n")).expect("write msg");
    let msg_check = Command::new(broxy_bin())
        .current_dir(repo)
        .args(["check", "--commit-msg"])
        .arg(&msg_file)
        .arg("--json")
        .output()
        .expect("check commit-msg");
    assert_eq!(msg_check.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&msg_check.stdout).contains(secret));
}

#[test]
fn review_regressions_oversized_vault_sibling_env_explicit_auth_and_space_and_path() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir");
    init_repo(&repo);
    fs::write(repo.join(".gitattributes"), "*.env binary\n").expect("write attrs");
    fs::write(repo.join("tracked.txt"), "clean\n").expect("write tracked");
    assert!(git(&repo, &["add", ".gitattributes", "tracked.txt"]).status.success());
    assert!(git(&repo, &["commit", "-q", "-m", "init"]).status.success());

    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("daemon");
    let sid_str = "bxs_11112222333344445555666677778888";
    let sid = SessionId::parse(sid_str).expect("sid");
    let scoped = daemon.client().with_scope(SessionScope::Scoped(sid));
    let fixture_val = concat!("Oversized-Line-Vault-", "Token-9918!");
    let _ = scoped.vault_put(RefKind::Secret, fixture_val.as_bytes()).expect("put");
    let sock = tmp.path().join("broxy.sock");
    let _ipc = IpcServer::bind(sock.clone(), daemon.client()).expect("bind");

    // 1. Oversized single line (> 1.5 MiB) with vaulted value (no static keyword) must NOT bypass.
    let big_file = tmp.path().join("big.txt");
    let mut big = "a".repeat(1_600_000);
    big.push_str(&format!(" note={fixture_val}\n"));
    fs::write(&big_file, big).expect("write big");
    let big_check = Command::new(broxy_bin())
        .env("BROXY_SESSION_ID", sid_str)
        .args(["check", "--socket"])
        .arg(&sock)
        .arg("--json")
        .arg(&big_file)
        .output()
        .expect("check big");
    assert_eq!(big_check.status.code(), Some(1), "oversized line bypassed vault!");
    let big_json: serde_json::Value = serde_json::from_slice(&big_check.stdout).expect("big json");
    assert_eq!(big_json["findings"][0]["kind"], "vault_secret");

    // 2. Non-git sibling command in `broxy run "git status && env"` gets NO BROXY_CHECK_TOKEN.
    let sib = Command::new(broxy_bin())
        .current_dir(&repo)
        .env("BROXY_SESSION_ID", sid_str)
        .args(["run", "--raw", "--socket"])
        .arg(&sock)
        .arg("git status -s && env")
        .output()
        .expect("run sibling");
    assert!(sib.status.success());
    let sib_out = String::from_utf8_lossy(&sib.stdout);
    assert!(!sib_out.contains("BROXY_CHECK_TOKEN"));
    assert!(!sib_out.contains("BROXY_SESSION_ID"));

    // 3. Missing explicit BROXY_SESSION_FILE fails closed (never silent offline clean).
    let bad_auth = Command::new(broxy_bin())
        .current_dir(&repo)
        .env("BROXY_SESSION_FILE", tmp.path().join("does-not-exist"))
        .args(["check", "--staged"])
        .output()
        .expect("check bad auth");
    assert_eq!(bad_auth.status.code(), Some(2));

    // 4. Filename containing ` and ` disguised by `.gitattributes binary` is caught via --numstat -z.
    fs::write(
        repo.join("a and b.env"),
        concat!("TOK", "EN=", "sk-", "proj-SpaceAndBinarySecret1234567890\n"),
    )
    .expect("write a and b.env");
    assert!(git(&repo, &["add", "a and b.env"]).status.success());
    let and_check = Command::new(broxy_bin())
        .current_dir(&repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check a and b");
    assert_eq!(and_check.status.code(), Some(1));
    let and_json: serde_json::Value = serde_json::from_slice(&and_check.stdout).expect("json");
    assert_eq!(and_json["findings"][0]["path"], "a and b.env");
    assert!(git(&repo, &["reset", "-q", "a and b.env"]).status.success());
    let _ = fs::remove_file(repo.join("a and b.env"));

    // 5. `broxy run -- git commit -am ok` checks tracked modified files BEFORE git commit -a runs!
    fs::write(repo.join("tracked.txt"), format!("note={fixture_val}\n")).expect("modify tracked");
    let commit_a = Command::new(broxy_bin())
        .current_dir(&repo)
        .env("BROXY_SESSION_ID", sid_str)
        .args(["run", "--socket"])
        .arg(&sock)
        .args(["--", "git", "commit", "-am", "leak via -a"])
        .output()
        .expect("run commit -a");
    assert!(!commit_a.status.success(), "commit -a bypassed pre-exec leak check");
}

fn png_payload_with(size: usize, fill: u8) -> Vec<u8> {
    let mut buf = vec![0x89u8, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d];
    if size > buf.len() {
        buf.resize(size, fill);
    }
    buf
}

fn png_payload(size: usize) -> Vec<u8> {
    png_payload_with(size, 0x5au8)
}

fn broxy_isolated(repo: &Path) -> Command {
    let mut cmd = Command::new(broxy_bin());
    cmd.current_dir(repo)
        .env_remove("BROXY_SESSION_ID")
        .env_remove("BROXY_SESSION_FILE")
        .env_remove("BROXY_CHECK_TOKEN")
        .env_remove("BROXY_CHECK_SOCKET");
    cmd
}

#[test]
fn batch_staged_binary_inspection_handles_60_pngs_disguised_secrets_and_oversized_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();
    init_repo(repo);

    fs::write(repo.join(".gitattributes"), "*.dat binary\n").expect("write gitattributes");
    assert!(git(repo, &["add", ".gitattributes"]).status.success());
    assert!(git(repo, &["commit", "-q", "-m", "init"]).status.success());

    // 0. Single staged 256 KiB PNG uses the direct single-path path cleanly (no batch overhead).
    let png_256k = png_payload(256 * 1024);
    fs::write(repo.join("single.png"), &png_256k).expect("write single png");
    assert!(git(repo, &["add", "single.png"]).status.success());
    let clean_1 = broxy_isolated(repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check 1 png");
    assert!(
        clean_1.status.success(),
        "single staged PNG failed: {}",
        String::from_utf8_lossy(&clean_1.stderr)
    );
    let json_1: serde_json::Value = serde_json::from_slice(&clean_1.stdout).expect("json 1");
    assert_eq!(json_1["status"], "clean");
    assert_eq!(json_1["skipped_binaries"], 1);
    assert_eq!(json_1["findings_count"], 0);
    assert!(git(repo, &["reset", "-q"]).status.success());

    // 1. 60 staged 256 KiB PNG binaries pass cleanly in one batch.
    let img_dir = repo.join("assets");
    fs::create_dir_all(&img_dir).expect("mkdir assets");
    for idx in 0..60 {
        fs::write(img_dir.join(format!("img_{idx:02}.png")), &png_256k).expect("write png");
    }
    assert!(git(repo, &["add", "assets"]).status.success());
    let clean_60 = broxy_isolated(repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check 60 pngs");
    assert!(
        clean_60.status.success(),
        "60 staged PNGs failed: {}",
        String::from_utf8_lossy(&clean_60.stderr)
    );
    let json_60: serde_json::Value = serde_json::from_slice(&clean_60.stdout).expect("json 60");
    assert_eq!(json_60["status"], "clean");
    assert_eq!(json_60["skipped_binaries"], 60);
    assert_eq!(json_60["findings_count"], 0);

    // 2. Disguised text (*.dat binary) with secret alongside 10 real binaries must BLOCK (Zero-Trace).
    assert!(git(repo, &["reset", "-q"]).status.success());
    let mix_dir = repo.join("mix");
    fs::create_dir_all(&mix_dir).expect("mkdir mix");
    for idx in 0..10 {
        fs::write(mix_dir.join(format!("real_{idx}.png")), png_payload(4096)).expect("write real");
    }
    let secret = concat!("ghp_", "BatchDisguisedSecret0123456789abcdef");
    fs::write(mix_dir.join("hidden.dat"), format!("val={secret}\n")).expect("write hidden.dat");
    assert!(git(repo, &["add", "mix"]).status.success());

    let blocked = broxy_isolated(repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check disguised mix");
    assert_eq!(blocked.status.code(), Some(1), "disguised secret must block");
    let out_s = String::from_utf8_lossy(&blocked.stdout);
    let err_s = String::from_utf8_lossy(&blocked.stderr);
    assert!(!out_s.contains(secret), "secret leaked in stdout");
    assert!(!err_s.contains(secret), "secret leaked in stderr");
    let json_mix: serde_json::Value = serde_json::from_str(&out_s).expect("json mix");
    assert_eq!(json_mix["status"], "blocked");
    assert_eq!(json_mix["skipped_binaries"], 10);
    assert_eq!(json_mix["findings"][0]["path"], "mix/hidden.dat");
    assert_eq!(json_mix["findings"][0]["kind"], "secret");

    // 3. Disguised text > 2 MiB fails closed (exit 2), even if a NUL byte is appended past 2 MiB.
    assert!(git(repo, &["reset", "-q"]).status.success());
    let mut oversized = vec![b'A'; 2 * 1024 * 1024 + 1];
    fs::write(repo.join("huge.dat"), &oversized).expect("write huge.dat");
    assert!(git(repo, &["add", "huge.dat"]).status.success());
    let fail_big = broxy_isolated(repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check oversized text");
    assert_eq!(fail_big.status.code(), Some(2), "oversized disguised text must fail closed");
    assert!(
        String::from_utf8_lossy(&fail_big.stderr).contains("exceeds 2 MiB check limit"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&fail_big.stderr)
    );

    oversized.push(0u8);
    fs::write(repo.join("huge.dat"), &oversized).expect("write huge.dat with trailing NUL");
    assert!(git(repo, &["add", "huge.dat"]).status.success());
    let fail_trailing_nul = broxy_isolated(repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check oversized trailing nul");
    assert_eq!(
        fail_trailing_nul.status.code(),
        Some(2),
        "trailing NUL past 2 MiB must not bypass check limit"
    );

    // 4. Staged binary > 2 MiB (4 MiB PNG with NUL bytes) fails closed (rc=2) in BOTH single
    //    and batched paths, matching main@40d33fc policy, while exact 2 MiB binaries pass.
    assert!(git(repo, &["reset", "-q"]).status.success());
    let png_4mb = png_payload(4 * 1024 * 1024);
    fs::write(repo.join("large_single.png"), &png_4mb).expect("write 4 MiB png");
    assert!(git(repo, &["add", "large_single.png"]).status.success());
    let fail_4mb_single = broxy_isolated(repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check 4 MiB single png");
    assert_eq!(
        fail_4mb_single.status.code(),
        Some(2),
        "single 4 MiB binary must fail closed with rc=2"
    );
    assert!(
        String::from_utf8_lossy(&fail_4mb_single.stderr).contains("exceeds 2 MiB check limit"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&fail_4mb_single.stderr)
    );

    fs::write(repo.join("small_peer.png"), png_payload(4096)).expect("write small peer png");
    assert!(git(repo, &["add", "small_peer.png"]).status.success());
    let fail_4mb_batch = broxy_isolated(repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check 4 MiB batched png");
    assert_eq!(
        fail_4mb_batch.status.code(),
        Some(2),
        "batched 4 MiB binary must fail closed with rc=2"
    );
    assert!(
        String::from_utf8_lossy(&fail_4mb_batch.stderr).contains("exceeds 2 MiB check limit"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&fail_4mb_batch.stderr)
    );

    assert!(git(repo, &["reset", "-q"]).status.success());
    fs::write(repo.join("exact_2mib.png"), png_payload(2 * 1024 * 1024)).expect("write 2 MiB png");
    assert!(git(repo, &["add", "exact_2mib.png", "small_peer.png"]).status.success());
    let ok_exact_2mib = broxy_isolated(repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check exact 2 MiB png");
    assert!(
        ok_exact_2mib.status.success(),
        "exact 2 MiB genuine PNG failed: {}",
        String::from_utf8_lossy(&ok_exact_2mib.stderr)
    );
    let json_exact: serde_json::Value = serde_json::from_slice(&ok_exact_2mib.stdout).expect("json");
    assert_eq!(json_exact["skipped_binaries"], 2);
}

#[test]
fn batch_staged_binary_inspection_edge_cases_delete_cyrillic_newline_empty_and_worktree() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    init_repo(&repo);

    fs::write(repo.join(".gitattributes"), "*.dat binary\n").expect("write attrs");
    fs::write(repo.join("to_delete.png"), png_payload(512)).expect("write delete target");
    fs::write(repo.join("tracked_big.png"), png_payload(256)).expect("write tracked png");
    fs::write(repo.join("tracked_text.dat"), "init\n").expect("write tracked dat");
    assert!(
        git(
            &repo,
            &[
                "add",
                ".gitattributes",
                "to_delete.png",
                "tracked_big.png",
                "tracked_text.dat",
            ],
        )
        .status
        .success()
    );
    assert!(git(&repo, &["commit", "-q", "-m", "baseline"]).status.success());

    // 1. Staged deletion of a binary + empty 0-byte binary-flagged file + unrelated fresh PNG.
    //    Use a distinct payload/size so Git >= 2.56 (diff.renames=true) records A + D rather than R050.
    assert!(git(&repo, &["config", "diff.renames", "true"]).status.success());
    assert!(git(&repo, &["rm", "-q", "to_delete.png"]).status.success());
    fs::write(repo.join("empty.dat"), b"").expect("write empty.dat");
    fs::write(repo.join("fresh.png"), png_payload_with(4096, b'Y')).expect("write fresh.png");
    assert!(git(&repo, &["add", "empty.dat", "fresh.png"]).status.success());
    let edge_clean = broxy_isolated(&repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check deletion + empty");
    assert!(
        edge_clean.status.success(),
        "deletion + empty failed: {}",
        String::from_utf8_lossy(&edge_clean.stderr)
    );
    let json_edge: serde_json::Value = serde_json::from_slice(&edge_clean.stdout).expect("json");
    assert_eq!(json_edge["status"], "clean");
    // to_delete.png (missing -> genuine) + fresh.png (genuine) = 2; empty.dat (0 bytes -> scanned text, 0 findings).
    assert_eq!(json_edge["skipped_binaries"], 2);

    // 1b. True staged binary rename (R100 under diff.renames=true) reports skipped_binaries == 1.
    assert!(git(&repo, &["reset", "-q", "HEAD"]).status.success());
    assert!(git(&repo, &["checkout", "-q", "--", "to_delete.png"]).status.success());
    assert!(git(&repo, &["mv", "to_delete.png", "renamed_binary.png"]).status.success());
    let rename_clean = broxy_isolated(&repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check renamed binary");
    assert!(
        rename_clean.status.success(),
        "renamed binary failed: {}",
        String::from_utf8_lossy(&rename_clean.stderr)
    );
    let json_rename: serde_json::Value =
        serde_json::from_slice(&rename_clean.stdout).expect("json rename");
    assert_eq!(json_rename["status"], "clean");
    assert_eq!(json_rename["skipped_binaries"], 1);
    assert!(git(&repo, &["reset", "-q", "HEAD"]).status.success());
    assert!(git(&repo, &["checkout", "-q", "--", "to_delete.png"]).status.success());
    let _removed = fs::remove_file(repo.join("renamed_binary.png"));

    // 2. Spaces and Cyrillic filenames (genuine binary + disguised secret).
    assert!(git(&repo, &["reset", "-q", "HEAD"]).status.success());
    let cyr_dir = repo.join("папка с пробелом");
    fs::create_dir_all(&cyr_dir).expect("mkdir cyr");
    let secret = concat!("ghp_", "CyrillicPathSecret0123456789abcdef12");
    fs::write(cyr_dir.join("картинка 1.png"), png_payload(1024)).expect("write cyr png");
    fs::write(cyr_dir.join("секрет файл.dat"), format!("val={secret}\n")).expect("write cyr dat");
    assert!(git(&repo, &["add", "папка с пробелом"]).status.success());
    let cyr_res = broxy_isolated(&repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check cyrillic");
    assert_eq!(cyr_res.status.code(), Some(1), "cyrillic disguised secret must block");
    let cyr_out = String::from_utf8_lossy(&cyr_res.stdout);
    assert!(!cyr_out.contains(secret));
    let cyr_json: serde_json::Value = serde_json::from_str(&cyr_out).expect("cyr json");
    assert_eq!(cyr_json["skipped_binaries"], 1);
    assert_eq!(cyr_json["findings"][0]["path"], "папка с пробелом/секрет файл.dat");

    // 3. Filename containing literal `\n` exercises single-path fallback alongside >=2 batched PNGs.
    assert!(git(&repo, &["reset", "-q", "HEAD"]).status.success());
    let nl_dat = "line1\nline2.dat";
    let nl_png = "line1\nbin.png";
    fs::write(repo.join(nl_dat), format!("val={secret}\n")).expect("write nl dat");
    fs::write(repo.join(nl_png), png_payload(512)).expect("write nl png");
    fs::write(repo.join("normal_batch_1.png"), png_payload(512)).expect("write normal png 1");
    fs::write(repo.join("normal_batch_2.png"), png_payload(512)).expect("write normal png 2");
    assert!(
        git(
            &repo,
            &["add", nl_dat, nl_png, "normal_batch_1.png", "normal_batch_2.png"],
        )
        .status
        .success()
    );
    let nl_res = broxy_isolated(&repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check newline path");
    assert_eq!(nl_res.status.code(), Some(1), "newline disguised secret must block");
    let nl_out = String::from_utf8_lossy(&nl_res.stdout);
    assert!(!nl_out.contains(secret));
    let nl_json: serde_json::Value = serde_json::from_str(&nl_out).expect("nl json");
    assert_eq!(nl_json["skipped_binaries"], 3);
    assert_eq!(nl_json["findings"][0]["path"], nl_dat);

    // 4. Genuine newline PNG alone passes cleanly via fallback.
    assert!(git(&repo, &["reset", "-q", "HEAD"]).status.success());
    assert!(git(&repo, &["add", nl_png]).status.success());
    let nl_clean = broxy_isolated(&repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check newline png");
    assert!(nl_clean.status.success());
    let nl_clean_json: serde_json::Value = serde_json::from_slice(&nl_clean.stdout).expect("json");
    assert_eq!(nl_clean_json["skipped_binaries"], 1);

    // 5. Worktree scope (`git commit -am` via `broxy run`) allows <=2 MiB genuine PNG and
    //    fails closed on >2 MiB binaries (4 MiB PNG) and >2 MiB disguised text.
    assert!(git(&repo, &["reset", "-q", "HEAD"]).status.success());
    assert!(git(&repo, &["checkout", "-q", "--", "to_delete.png"]).status.success());
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("daemon");
    let sid_str = "bxs_22223333444455556666777788889999";
    let sock = tmp.path().join("broxy.sock");
    let _ipc = IpcServer::bind(sock.clone(), daemon.client()).expect("bind");

    fs::write(repo.join("tracked_big.png"), png_payload(1024 * 1024))
        .expect("overwrite tracked png with 1 MiB");
    let commit_a_bin = broxy_isolated(&repo)
        .env("BROXY_SESSION_ID", sid_str)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .args(["run", "--socket"])
        .arg(&sock)
        .args(["--", "git", "commit", "-am", "update 1 MiB png"])
        .output()
        .expect("run commit -am 1 MiB png");
    assert!(
        commit_a_bin.status.success(),
        "1 MiB genuine PNG in worktree commit -a failed: {}",
        String::from_utf8_lossy(&commit_a_bin.stderr)
    );

    fs::write(repo.join("tracked_big.png"), png_payload(4 * 1024 * 1024))
        .expect("overwrite tracked png with 4 MiB");
    let commit_a_4mb_bin = broxy_isolated(&repo)
        .env("BROXY_SESSION_ID", sid_str)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .args(["run", "--socket"])
        .arg(&sock)
        .args(["--", "git", "commit", "-am", "oversized 4 MiB png"])
        .output()
        .expect("run commit -am 4 MiB png");
    assert_eq!(
        commit_a_4mb_bin.status.code(),
        Some(2),
        "4 MiB binary in worktree commit -a must fail closed with rc=2"
    );
    assert!(
        String::from_utf8_lossy(&commit_a_4mb_bin.stderr).contains("exceeds 2 MiB check limit"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&commit_a_4mb_bin.stderr)
    );
    assert!(git(&repo, &["checkout", "-q", "--", "tracked_big.png"]).status.success());

    fs::write(repo.join("tracked_text.dat"), vec![b'B'; 2 * 1024 * 1024 + 1])
        .expect("overwrite tracked dat with >2 MiB text");
    let commit_a_big_text = broxy_isolated(&repo)
        .env("BROXY_SESSION_ID", sid_str)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .args(["run", "--socket"])
        .arg(&sock)
        .args(["--", "git", "commit", "-am", "oversized disguised text"])
        .output()
        .expect("run commit -am oversized text");
    assert_eq!(
        commit_a_big_text.status.code(),
        Some(2),
        "oversized disguised text in worktree commit -a must fail closed with rc=2"
    );
    assert!(
        String::from_utf8_lossy(&commit_a_big_text.stderr).contains("exceeds 2 MiB check limit"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&commit_a_big_text.stderr)
    );
}

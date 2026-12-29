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
    assert!(
        git(dir, &["config", "user.email", "broxy-test"])
            .status
            .success()
    );
    assert!(git(dir, &["config", "user.name", "Test"]).status.success());
}

#[path = "check_batch/edges.rs"]
mod edges;

fn png_payload_with(size: usize, fill: u8) -> Vec<u8> {
    let mut buf = vec![
        0x89u8, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
    ];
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

    // 0. A single staged 256 KiB PNG is still checked.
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
    assert_eq!(
        blocked.status.code(),
        Some(1),
        "disguised secret must block"
    );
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
    assert_eq!(
        fail_big.status.code(),
        Some(2),
        "oversized disguised text must fail closed"
    );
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
    fs::write(repo.join("plus.png"), png_payload(2 * 1024 * 1024 + 1)).expect("limit plus one");
    assert!(git(repo, &["add", "plus.png"]).status.success());
    let plus = broxy_isolated(repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check limit plus one");
    assert_eq!(plus.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&plus.stderr).contains("exceeds 2 MiB check limit"));
    assert!(git(repo, &["reset", "-q", "HEAD"]).status.success());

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
    assert!(
        git(repo, &["add", "exact_2mib.png", "small_peer.png"])
            .status
            .success()
    );
    let ok_exact_2mib = broxy_isolated(repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check exact 2 MiB png");
    assert!(
        ok_exact_2mib.status.success(),
        "exact 2 MiB genuine PNG failed: {}",
        String::from_utf8_lossy(&ok_exact_2mib.stderr)
    );
    let json_exact: serde_json::Value =
        serde_json::from_slice(&ok_exact_2mib.stdout).expect("json");
    assert_eq!(json_exact["skipped_binaries"], 2);
}

#[test]
fn only_explicit_deletions_allow_an_absent_staged_object() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();
    init_repo(repo);
    fs::write(repo.join(".gitattributes"), "*.dat binary\n").expect("attributes");
    fs::write(repo.join("old.dat"), png_payload(100)).expect("old");
    assert!(git(repo, &["add", "."]).status.success());
    assert!(git(repo, &["commit", "-qm", "baseline"]).status.success());

    assert!(git(repo, &["rm", "-q", "old.dat"]).status.success());
    let check = || {
        broxy_isolated(repo)
            .args(["check", "--staged", "--json"])
            .output()
            .expect("check index")
    };
    let removed = check();
    assert!(removed.status.success());
    let report: serde_json::Value =
        serde_json::from_slice(&removed.stdout).expect("deletion report");
    assert_eq!(report["skipped_binaries"], 1);

    let width = git(repo, &["rev-parse", "HEAD"]).stdout.len() - 1;
    let missing = "a".repeat(width);
    for path in ["old.dat", "added.dat"] {
        assert!(git(repo, &["read-tree", "HEAD"]).status.success());
        assert!(
            git(
                repo,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    "100644",
                    &missing,
                    path
                ]
            )
            .status
            .success()
        );
        assert_eq!(check().status.code(), Some(2));
        fs::write(repo.join("another.dat"), png_payload(200)).expect("other");
        assert!(git(repo, &["add", "another.dat"]).status.success());
        assert_eq!(check().status.code(), Some(2));
    }
}

#[test]
fn final_tab_in_a_text_path_does_not_hide_following_binary_paths() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();
    init_repo(repo);
    fs::write(repo.join("first\t"), "safe\n").expect("text");
    fs::write(repo.join("next.png"), png_payload(80)).expect("png");
    fs::write(repo.join("third.png"), png_payload(100)).expect("png");
    assert!(git(repo, &["add", "."]).status.success());
    let out = broxy_isolated(repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check");
    assert!(out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("report");
    assert_eq!(report["skipped_binaries"], 2);
}

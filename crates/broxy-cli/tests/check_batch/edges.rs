use super::{broxy_isolated, git, init_repo, png_payload, png_payload_with};
use broxy_ops::AntiSpinConfig;
use broxy_proxy::{IpcServer, SessionDaemon};
use broxy_scanner::ScanPolicy;
use broxy_vault::VaultConfig;
use std::fs;

#[test]
fn batch_staged_binary_inspection_edge_cases_delete_cyrillic_newline_empty_and_worktree() {
    let tmp = tempfile::Builder::new()
        .prefix("b")
        .rand_bytes(3)
        .tempdir()
        .expect("tempdir");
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
    assert!(
        git(&repo, &["commit", "-q", "-m", "baseline"])
            .status
            .success()
    );

    // 1. Staged deletion of a binary + empty 0-byte binary-flagged file + unrelated fresh PNG.
    //    Use a distinct payload/size so Git >= 2.56 (diff.renames=true) records A + D rather than R050.
    assert!(
        git(&repo, &["config", "diff.renames", "true"])
            .status
            .success()
    );
    assert!(git(&repo, &["rm", "-q", "to_delete.png"]).status.success());
    fs::write(repo.join("empty.dat"), b"").expect("write empty.dat");
    fs::write(repo.join("fresh.png"), png_payload_with(4096, b'Y')).expect("write fresh.png");
    assert!(
        git(&repo, &["add", "empty.dat", "fresh.png"])
            .status
            .success()
    );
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
    // to_delete.png (explicit deletion) + fresh.png (genuine) = 2; empty.dat (0 bytes -> scanned text, 0 findings).
    assert_eq!(json_edge["skipped_binaries"], 2);

    // 1b. True staged binary rename (R100 under diff.renames=true) reports skipped_binaries == 1.
    assert!(git(&repo, &["reset", "-q", "HEAD"]).status.success());
    assert!(
        git(&repo, &["checkout", "-q", "--", "to_delete.png"])
            .status
            .success()
    );
    assert!(
        git(&repo, &["mv", "to_delete.png", "renamed_binary.png"])
            .status
            .success()
    );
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
    assert!(
        git(&repo, &["checkout", "-q", "--", "to_delete.png"])
            .status
            .success()
    );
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
    assert_eq!(
        cyr_res.status.code(),
        Some(1),
        "cyrillic disguised secret must block"
    );
    let cyr_out = String::from_utf8_lossy(&cyr_res.stdout);
    assert!(!cyr_out.contains(secret));
    let cyr_json: serde_json::Value = serde_json::from_str(&cyr_out).expect("cyr json");
    assert_eq!(cyr_json["skipped_binaries"], 1);
    assert_eq!(
        cyr_json["findings"][0]["path"],
        "папка с пробелом/секрет файл.dat"
    );

    // 3. Filename containing literal `\n` is not sent over the wire alongside >=2 batched PNGs.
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
            &[
                "add",
                nl_dat,
                nl_png,
                "normal_batch_1.png",
                "normal_batch_2.png"
            ],
        )
        .status
        .success()
    );
    let nl_res = broxy_isolated(&repo)
        .args(["check", "--staged", "--json"])
        .output()
        .expect("check newline path");
    assert_eq!(
        nl_res.status.code(),
        Some(1),
        "newline disguised secret must block"
    );
    let nl_out = String::from_utf8_lossy(&nl_res.stdout);
    assert!(!nl_out.contains(secret));
    let nl_json: serde_json::Value = serde_json::from_str(&nl_out).expect("nl json");
    assert_eq!(nl_json["skipped_binaries"], 3);
    assert_eq!(nl_json["findings"][0]["path"], nl_dat);

    // 4. Genuine newline PNG alone passes cleanly without path quoting.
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
    assert!(
        git(&repo, &["checkout", "-q", "--", "to_delete.png"])
            .status
            .success()
    );
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("daemon");
    let sid_str = "bxs_22223333444455556666777788889999";
    let sock = tmp.path().join("b.s");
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
    assert!(
        git(&repo, &["checkout", "-q", "--", "tracked_big.png"])
            .status
            .success()
    );

    fs::write(
        repo.join("tracked_text.dat"),
        vec![b'B'; 2 * 1024 * 1024 + 1],
    )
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

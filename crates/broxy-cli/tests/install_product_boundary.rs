//! Exercise the product boundary in a private home and a staged filesystem.

use std::{fs, path::Path, process::Command};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn run(root: &Path, args: &[&str]) -> TestResult<String> {
    let out = Command::new(env!("CARGO_BIN_EXE_broxy"))
        .current_dir(root)
        .env_clear()
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("PATH", "/bin:/usr/bin")
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(String::from_utf8(out.stderr)?.into());
    }
    Ok(String::from_utf8(out.stdout)?)
}

#[test]
fn user_preview_explains_what_to_run_and_writes_nothing() -> TestResult {
    let tmp = tempfile::tempdir()?;
    for args in [
        &["install", "--dry-run"][..],
        &["install", "--dry-run", "--root", "."],
    ] {
        let plan = run(tmp.path(), args)?;
        assert!(tmp.path().read_dir()?.next().is_none());
        for item in [
            "existing broxy core binary",
            "broxy.toml",
            "env.sh",
            "Git hooks",
            "broxy check --hook-snippet",
            "Gate 2 and the visual sidecar are opt-in",
            "never installs or starts them",
            "Launch them separately",
            "broxy doctor",
            "broxy uninstall",
        ] {
            assert!(plan.contains(item), "missing {item}");
        }
        assert!(!plan.contains("copy current executable"));
    }
    Ok(())
}

#[test]
fn hardened_preview_identifies_the_managed_binary_and_removal_command() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    fs::create_dir(root.join("etc"))?;
    fs::write(root.join("etc/os-release"), "ID=debian\n")?;
    let plan = run(root, &["install", "--hardened", "--dry-run", "--root", "."])?;
    assert!(plan.contains("core binary") && plan.contains("/usr/local/bin/broxy"));
    assert!(plan.contains("broxy uninstall --hardened"));
    assert!(plan.contains("Gate 2 and the visual sidecar are opt-in"));
    assert_eq!(root.read_dir()?.count(), 1);
    assert_eq!(root.join("etc").read_dir()?.count(), 1);
    assert_eq!(fs::read(root.join("etc/os-release"))?, b"ID=debian\n");
    Ok(())
}

#[test]
fn staged_reinstall_verifies_the_same_receipt_and_uninstall_cleans_up() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let config = root.join("home/broxy/.config/broxy");
    let install = ["install", "--root", "."];
    run(root, &install)?;
    let receipt = config.join("install-receipt.json");
    let first = fs::read(&receipt)?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&first)?["complete"],
        true
    );
    for path in ["broxy.toml", "env.sh", "trust-bundle.pem", "ca/root.pem"] {
        assert!(config.join(path).is_file(), "missing {path}");
    }
    assert!(!root.join("usr").exists());
    assert!(run(root, &install)?.contains("Existing installation verified."));
    assert_eq!(fs::read(&receipt)?, first);
    run(root, &["uninstall", "--root", "."])?;
    assert!(root.read_dir()?.next().is_none());
    Ok(())
}

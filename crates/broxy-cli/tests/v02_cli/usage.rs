use super::*;

#[test]
fn help_and_usage_errors_do_not_start_work() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    for &verb in COMMANDS {
        for help in ["--help", "-h"] {
            let out = cli(dir)
                .args([verb, help])
                .env("BROXY_POLICY_PATH", "missing")
                .output()?;
            let usage = success(out)?;
            assert!(usage.contains(verb), "{verb} {help}");
            if verb == "validate" {
                for scope in [
                    "syntax",
                    "JSON",
                    "YAML 1.2",
                    "duplicate keys",
                    "TOML",
                    "SQLite",
                    "PostgreSQL",
                    "without executing SQL",
                    "checking live database schemas or constraints",
                ] {
                    assert!(usage.contains(scope), "missing {scope:?} in {usage}");
                }
            }
        }
    }
    for args in [
        &["--version", "extra"][..],
        &["diff", "a", "a", "extra"],
        &["validate", "json", "a", "extra"],
        &["eq", "a", "a", "extra"],
        &["verify-file", "a", "digest", "extra"],
        &["log", "slice", "h", "1..2", "extra"],
        &["snapshot", "a", "extra"],
        &["rollback", "id", "extra"],
        &["ca", "init", "extra"],
        &["run", "--snapshot", "new", "--tx-dir", "tx"],
        &[
            "run",
            "--snapshot",
            "new",
            "--tx-dir",
            "tx",
            "--unknown",
            "--",
            "true",
        ],
        &[
            "run",
            "--snapshot",
            "new",
            "--tx-dir",
            "tx",
            "--shell",
            "--exec",
            "--",
            "true",
        ],
        &["proxy", "--upstream", "bogus"],
        &["proxy", "--listen", "bad-port"],
        &[
            "run",
            "--snapshot",
            "first",
            "--snapshot",
            ".",
            "--tx-dir",
            "tx",
            "--",
            "true",
        ],
        &[
            "run",
            "--shell",
            "--snapshot",
            "first",
            "--tx-dir",
            "tx",
            "--",
            "one",
            "two",
        ],
    ] {
        let out = cli(dir).args(args).output()?;
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(dir.read_dir()?.next().is_none(), "{args:?} created files");
    }
    Ok(())
}

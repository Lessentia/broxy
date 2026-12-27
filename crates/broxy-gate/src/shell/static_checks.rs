use super::{
    metrics, oracles,
    process::{Result, cargo_with_target, checked},
    standalone,
};
use crate::domain::{cli::StandaloneMode, report::Status};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    path::{Path, PathBuf},
    process::Command,
};

pub(super) fn fplint_bin() -> PathBuf {
    if let Some(home) = env::var_os("HOME") {
        let fallback = PathBuf::from(home).join(".cargo/bin/fplint");
        if fallback.is_file() {
            return fallback;
        }
    }
    PathBuf::from("fplint")
}

fn lint(root: &Path, target_dir: &Path, scope: Option<&BTreeSet<String>>) -> Result<()> {
    if scope.is_some_and(BTreeSet::is_empty) {
        return Ok(());
    }
    let mut cmd = Command::new(fplint_bin());
    cmd.current_dir(root)
        .env("CARGO_TARGET_DIR", target_dir)
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env_remove("CARGO_BUILD_TARGET_DIR")
        .env_remove("CARGO_BUILD_OUT_DIR")
        .env("CARGO_NET_OFFLINE", "true")
        .env("RUSTC_WRAPPER", "")
        .arg("--");
    match scope {
        None => {
            cmd.arg("--workspace");
        }
        Some(pkgs) => {
            for pkg in pkgs {
                cmd.args(["-p", pkg]);
            }
        }
    }
    cmd.args(["--offline", "--locked"]);
    checked(&mut cmd)?;
    Ok(())
}

fn clippy(
    root: &Path,
    target_dir: &Path,
    scope: Option<&BTreeSet<String>>,
    linker_flag: Option<&str>,
) -> Result<()> {
    if scope.is_some_and(BTreeSet::is_empty) {
        return Ok(());
    }
    let mut cmd = cargo_with_target(root, target_dir, "clippy", linker_flag);
    match scope {
        None => {
            cmd.arg("--workspace");
        }
        Some(pkgs) => {
            for pkg in pkgs {
                cmd.args(["-p", pkg]);
            }
        }
    }
    cmd.args(["--all-targets", "--all-features", "--", "-D", "warnings"]);
    checked(&mut cmd)?;
    Ok(())
}

fn record(result: Result<()>) -> Value {
    match result {
        Ok(()) => json!({"status": "pass"}),
        Err(e) => json!({"status": "fail", "error": e.to_string()}),
    }
}

pub fn run(
    root: &Path,
    target_dir: &Path,
    scope: Option<&BTreeSet<String>>,
    linker_flag: Option<&str>,
) -> Result<(Status, Value)> {
    let mut data: BTreeMap<&'static str, Value> = BTreeMap::new();
    let run_oracles = scope.is_none_or(|s| s.contains("broxy-cli"));
    let cli_path = target_dir.join("debug/broxy");
    let reused_cli = run_oracles && cli_path.is_file();

    let (ratchet_res, fplint_res, clippy_res, cli_res, oracle_map) = std::thread::scope(|s| {
        let ratchet_handle = s.spawn(|| metrics::scratch(root));
        let oracle_handle = if reused_cli {
            Some(s.spawn(|| -> Result<BTreeMap<&'static str, Value>> {
                let oracle_dir = oracles::OracleDir::new(root)?;
                let map = oracles::run_all(target_dir, oracle_dir.path());
                oracle_dir.clean()?;
                Ok(map)
            }))
        } else {
            None
        };

        let fp = lint(root, target_dir, scope);
        let cl = clippy(root, target_dir, scope, linker_flag);
        let cli_build_res = if !run_oracles {
            None
        } else if reused_cli {
            Some(Ok(true))
        } else {
            Some(
                checked(
                    cargo_with_target(root, target_dir, "build", linker_flag).args([
                        "-p",
                        "broxy-cli",
                        "--bin",
                        "broxy",
                    ]),
                )
                .map(|_| false),
            )
        };

        let oracles_out = match oracle_handle {
            Some(h) => h
                .join()
                .unwrap_or_else(|_| Err("oracle thread panic".into())),
            None if run_oracles => (|| -> Result<BTreeMap<&'static str, Value>> {
                let oracle_dir = oracles::OracleDir::new(root)?;
                let map = oracles::run_all(target_dir, oracle_dir.path());
                oracle_dir.clean()?;
                Ok(map)
            })(),
            None => Ok(BTreeMap::new()),
        };

        let rat = ratchet_handle
            .join()
            .unwrap_or_else(|_| Err("ratchet thread panic".into()));
        (rat, fp, cl, cli_build_res, oracles_out)
    });

    data.insert("fplint", record(fplint_res));
    data.insert("clippy", record(clippy_res));
    if let Some(build) = cli_res {
        data.insert(
            "cli_build",
            match build {
                Ok(reused) => json!({"status": "pass", "reused": reused}),
                Err(e) => json!({"status": "fail", "error": e.to_string()}),
            },
        );
    }
    match oracle_map {
        Ok(map) => {
            for (k, v) in map {
                data.insert(k, v);
            }
        }
        Err(e) => {
            data.insert("oracles", json!({"status": "fail", "error": e.to_string()}));
        }
    }

    let (_, standalone_val) =
        standalone::verify_standalone_manifests(root, StandaloneMode::StaticOnly);
    data.insert("standalone", standalone_val);

    let failed = data
        .values()
        .any(|v| v.get("status").is_some_and(|s| s == "fail"));
    let ratchet = ratchet_res?;
    let crates = ratchet
        .get("crates")
        .and_then(Value::as_object)
        .ok_or("missing crate metrics")?;
    let valid = !crates.is_empty()
        && crates.values().all(|entry| {
            entry
                .get("max_src_file_loc")
                .and_then(Value::as_u64)
                .is_some_and(|n| n <= 350)
                && entry.get("fplint_allow_count").and_then(Value::as_u64) == Some(0)
                && entry.get("unsafe_in_domain_count").and_then(Value::as_u64) == Some(0)
        });
    data.insert("ratchet", ratchet);
    Ok((
        if failed || !valid {
            Status::Fail
        } else {
            Status::Pass
        },
        json!(data),
    ))
}

mod attributes;
pub(super) use attributes::count_rust_allow_attrs;

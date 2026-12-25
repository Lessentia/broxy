//! Single-pass unified Clippy + fplint compiler-lint execution via `RUSTC_WORKSPACE_WRAPPER`.
//!
//! Runs `cargo check --all-targets --all-features` once with `clippy-driver`:
//! - Every workspace target (production and test) compiles under `-D warnings`.
//! - Non-test workspace targets (`lib`, `bin`, etc.) additionally enforce all 24 `fplint`
//!   Clippy rules (P1–P7) in the same pass, eliminating dual-pass fingerprint thrashing.

use super::process::{Result, cargo_with_target, checked};
use std::{
    collections::BTreeSet,
    env,
    ffi::OsString,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

pub const CLIPPY_DRIVER_ENV: &str = "BROXY_GATE_CLIPPY_DRIVER";

/// Exact Clippy lint set enforced by `fplint` on production targets.
const FPLINT_CLIPPY_LINTS: &[&str] = &[
    "clippy::todo",
    "clippy::unimplemented",
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
    "clippy::unreachable",
    "clippy::indexing_slicing",
    "clippy::unwrap_in_result",
    "clippy::let_underscore_must_use",
    "clippy::disallowed_methods",
    "clippy::wildcard_enum_match_arm",
    "clippy::struct_excessive_bools",
    "clippy::fn_params_excessive_bools",
    "clippy::as_conversions",
    "clippy::float_cmp",
    "clippy::lossy_float_literal",
    "unsafe_code",
    "clippy::clone_on_ref_ptr",
    "clippy::disallowed_types",
    "clippy::too_many_lines",
    "clippy::too_many_arguments",
    "clippy::cognitive_complexity",
    "clippy::needless_late_init",
    "clippy::allow_attributes_without_reason",
];

fn crate_name_arg(args: &[OsString]) -> Option<&str> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--crate-name" {
            return iter.next().and_then(|v| v.to_str());
        }
    }
    None
}

fn is_rustc_probe(args: &[OsString]) -> bool {
    crate_name_arg(args).is_none()
        || args
            .iter()
            .any(|arg| arg == "-vV" || arg == "--version" || arg == "--print")
}

fn is_production_src_input(args: &[OsString]) -> bool {
    args.iter().any(|arg| {
        let Some(text) = arg.to_str() else {
            return false;
        };
        text.ends_with(".rs") && (text.starts_with("src/") || text.contains("/src/"))
    })
}

fn should_apply_fplint_lints(args: &[OsString]) -> bool {
    if is_rustc_probe(args) || args.iter().any(|arg| arg == "--test") {
        return false;
    }
    if crate_name_arg(args) == Some("build_script_build") {
        return false;
    }
    is_production_src_input(args)
}

pub fn exec_wrapper(driver: OsString) -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let mut cmd = Command::new(driver);
    cmd.env_remove(CLIPPY_DRIVER_ENV).args(&args);
    if !is_rustc_probe(&args) {
        cmd.args(["-D", "warnings"]);
        if should_apply_fplint_lints(&args) {
            for &lint in FPLINT_CLIPPY_LINTS {
                cmd.args(["-W", lint]);
            }
        }
    }
    match cmd.status() {
        Ok(status) => match status.code() {
            Some(0) => ExitCode::SUCCESS,
            Some(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
            None => ExitCode::FAILURE,
        },
        Err(_) => ExitCode::from(2),
    }
}

fn resolve_clippy_driver(root: &Path) -> Result<PathBuf> {
    if let Ok(out) = checked(Command::new("rustc").current_dir(root).args(["--print", "sysroot"])) {
        let sysroot = String::from_utf8(out.stdout)?;
        let candidate = Path::new(sysroot.trim()).join("bin/clippy-driver");
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    if let Some(home) = env::var_os("HOME") {
        let fallback = PathBuf::from(home).join(".cargo/bin/clippy-driver");
        if fallback.is_file() {
            return Ok(fallback);
        }
    }
    Ok(PathBuf::from("clippy-driver"))
}

pub fn run_unified_clippy(
    root: &Path,
    target_dir: &Path,
    scope: Option<&BTreeSet<String>>,
    linker_flag: Option<&str>,
) -> Result<()> {
    if scope.is_some_and(BTreeSet::is_empty) {
        return Ok(());
    }
    let wrapper = env::current_exe()?;
    let driver = resolve_clippy_driver(root)?;
    let mut cmd = cargo_with_target(root, target_dir, "check", linker_flag);
    cmd.env("RUSTC_WORKSPACE_WRAPPER", wrapper)
        .env(CLIPPY_DRIVER_ENV, driver);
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
    cmd.args(["--all-targets", "--all-features"]);
    checked(&mut cmd)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn probe_and_test_targets_skip_fplint_production_lints() {
        assert!(is_rustc_probe(&os(&["rustc", "-vV"])));
        assert!(is_rustc_probe(&os(&["rustc", "--print", "cfg"])));
        assert!(!should_apply_fplint_lints(&os(&["rustc", "-vV"])));
        assert!(!should_apply_fplint_lints(&os(&[
            "rustc",
            "--crate-name",
            "build_script_build",
            "build.rs",
        ])));
        assert!(!should_apply_fplint_lints(&os(&[
            "rustc",
            "--crate-name",
            "proxy_e2e",
            "--test",
            "tests/proxy_e2e.rs",
        ])));
        assert!(!should_apply_fplint_lints(&os(&[
            "rustc",
            "--crate-name",
            "export_arms",
            "--crate-type",
            "bin",
            "crates/broxy-wire-opt/examples/export_arms.rs",
        ])));
        assert!(should_apply_fplint_lints(&os(&[
            "rustc",
            "--crate-name",
            "broxy_proxy",
            "--crate-type",
            "lib",
            "crates/broxy-proxy/src/lib.rs",
        ])));
        assert!(should_apply_fplint_lints(&os(&[
            "rustc",
            "--crate-name",
            "broxy",
            "--crate-type",
            "bin",
            "src/main.rs",
        ])));
    }
}

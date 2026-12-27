use crate::domain::{cli::LinkerMode, job_budget::JobBudget};
use std::{
    env, io,
    path::Path,
    process::{Command, Output},
};
pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

pub const MOLD_PATH: &str = "/usr/bin/mold";
const MOLD_FLAG: &str = "-C link-arg=-fuse-ld=mold";

pub fn checked(cmd: &mut Command) -> Result<Output> {
    let result = cmd.output()?;
    if !result.status.success() {
        return Err(format!("{cmd:?}: {}", diagnostic(&result)).into());
    }
    Ok(result)
}
pub fn diagnostic(output: &Output) -> String {
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    combined
        .lines()
        .rev()
        .take(18)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n")
}
pub fn git(root: &Path, args: &[&str]) -> Result<String> {
    Ok(String::from_utf8(
        checked(Command::new("git").current_dir(root).args(args))?.stdout,
    )?)
}
pub fn detect_mold(mode: LinkerMode) -> Result<Option<&'static str>> {
    match mode {
        LinkerMode::Default | LinkerMode::Auto => Ok(None),
        LinkerMode::Mold => {
            if Path::new(MOLD_PATH).is_file() {
                Ok(Some(MOLD_FLAG))
            } else {
                Err(format!("requested mold linker not found at {MOLD_PATH}").into())
            }
        }
    }
}
const ENCODED_SEP: char = '\x1f';

#[derive(Clone, Debug, PartialEq, Eq)]
enum RustflagsEnv {
    Encoded(String),
    Plain(String),
    Unset,
}

fn fuse_ld_value(token: &str) -> Option<&str> {
    token
        .strip_prefix("link-arg=-fuse-ld=")
        .or_else(|| token.strip_prefix("-Clink-arg=-fuse-ld="))
        .or_else(|| token.strip_prefix("-fuse-ld="))
}

fn linker_value(token: &str) -> Option<&str> {
    token
        .strip_prefix("linker=")
        .or_else(|| token.strip_prefix("-Clinker="))
}

fn basename(val: &str) -> Option<&str> {
    Path::new(val).file_name().and_then(std::ffi::OsStr::to_str)
}

fn is_compiler_driver(name: &str) -> bool {
    let core = name
        .rsplit('-')
        .find(|p| !p.is_empty() && !p.chars().all(|c| c.is_ascii_digit() || c == '.'));
    matches!(core, Some("cc" | "c++" | "gcc" | "g++" | "clang" | "clang++"))
}

fn is_non_driver_linker(val: &str) -> bool {
    basename(val).is_none_or(|name| !is_compiler_driver(name))
}

fn strip_conflicting_linker_tokens<'a>(tokens: &[&'a str]) -> Vec<&'a str> {
    let mut kept = Vec::with_capacity(tokens.len());
    let mut idx = 0usize;
    while let Some(&token) = tokens.get(idx) {
        if token == "-C"
            && let Some(&next) = tokens.get(idx.saturating_add(1))
            && (fuse_ld_value(next).is_some()
                || linker_value(next).is_some_and(is_non_driver_linker))
        {
            idx = idx.saturating_add(2);
            continue;
        }
        if fuse_ld_value(token).is_some() || linker_value(token).is_some_and(is_non_driver_linker) {
            idx = idx.saturating_add(1);
            continue;
        }
        kept.push(token);
        idx = idx.saturating_add(1);
    }
    kept
}

fn resolve_rustflags_env(
    encoded: Option<&str>,
    plain: Option<&str>,
    extra: Option<&str>,
) -> RustflagsEnv {
    let extra_tokens: Vec<&str> = extra
        .map(|flag| flag.split_whitespace().collect())
        .unwrap_or_default();
    if let Some(raw) = encoded {
        if extra_tokens.is_empty() {
            return RustflagsEnv::Encoded(raw.to_owned());
        }
        let existing: Vec<&str> = if raw.is_empty() { Vec::new() } else { raw.split(ENCODED_SEP).collect() };
        let mut kept = strip_conflicting_linker_tokens(&existing);
        kept.extend(extra_tokens);
        return RustflagsEnv::Encoded(kept.join(&ENCODED_SEP.to_string()));
    }
    let raw = plain.unwrap_or_default();
    if extra_tokens.is_empty() {
        return if raw.trim().is_empty() { RustflagsEnv::Unset } else { RustflagsEnv::Plain(raw.to_owned()) };
    }
    let existing: Vec<&str> = raw.split_whitespace().collect();
    let mut kept = strip_conflicting_linker_tokens(&existing);
    kept.extend(extra_tokens);
    RustflagsEnv::Plain(kept.join(" "))
}

fn current_rustflags(extra: Option<&str>) -> RustflagsEnv {
    let encoded = env::var_os("CARGO_ENCODED_RUSTFLAGS").and_then(|v| v.into_string().ok());
    let plain = env::var_os("RUSTFLAGS").and_then(|v| v.into_string().ok());
    resolve_rustflags_env(encoded.as_deref(), plain.as_deref(), extra)
}

fn linker_name_from_tokens(tokens: &[&str]) -> &'static str {
    let (mut fuse_ld, mut direct) = (None, None);
    let mut idx = 0usize;
    while let Some(&token) = tokens.get(idx) {
        if token == "-C"
            && let Some(&next) = tokens.get(idx.saturating_add(1))
        {
            if let Some(val) = fuse_ld_value(next) {
                fuse_ld = Some(val);
            } else if let Some(val) = linker_value(next) {
                direct = Some(val);
            }
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(val) = fuse_ld_value(token) {
            fuse_ld = Some(val);
        } else if let Some(val) = linker_value(token) {
            direct = Some(val);
        }
        idx = idx.saturating_add(1);
    }
    match direct.and_then(basename) {
        Some("mold" | "ld.mold") => return "mold",
        Some("lld" | "ld.lld") => return "lld",
        None => {}
        Some(name) if is_compiler_driver(name) => {}
        Some(_) => return "default",
    }
    match fuse_ld.and_then(basename) {
        Some("mold" | "ld.mold") => "mold",
        Some("lld" | "ld.lld") => "lld",
        _ => "default",
    }
}

fn linker_name_from_env(env: &RustflagsEnv) -> &'static str {
    let tokens: Vec<&str> = match env {
        RustflagsEnv::Encoded(raw) if !raw.is_empty() => raw.split(ENCODED_SEP).collect(),
        RustflagsEnv::Plain(raw) => raw.split_whitespace().collect(),
        RustflagsEnv::Encoded(_) | RustflagsEnv::Unset => return "default",
    };
    linker_name_from_tokens(&tokens)
}

pub fn reported_linker(extra: Option<&str>) -> &'static str {
    linker_name_from_env(&current_rustflags(extra))
}
/// Constructs a `cargo` command honoring PATH (including any arena shim; never forces bypass flags)
/// and keeping `RUSTC_WRAPPER=""` safe by default.
pub fn cargo_with_target(
    root: &Path,
    target_dir: &Path,
    verb: &str,
    linker_flag: Option<&str>,
) -> Command {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .args([verb, "--offline", "--locked"])
        .env("CARGO_TARGET_DIR", target_dir)
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env_remove("CARGO_BUILD_TARGET_DIR")
        .env_remove("CARGO_BUILD_OUT_DIR")
        .env("RUSTC_WRAPPER", "");
    match current_rustflags(linker_flag) {
        RustflagsEnv::Encoded(flags) => {
            cmd.env("CARGO_ENCODED_RUSTFLAGS", flags);
        }
        RustflagsEnv::Plain(flags) => {
            cmd.env("RUSTFLAGS", flags);
        }
        RustflagsEnv::Unset => {}
    }
    cmd
}
pub fn cargo(root: &Path, target_dir: &Path, verb: &str) -> Command {
    cargo_with_target(root, target_dir, verb, None)
}
pub fn job_budget(requested: Option<usize>) -> Result<JobBudget> {
    let limit = match env::var("CARGO_BUILD_JOBS") {
        Ok(value) => Some(value),
        Err(env::VarError::NotPresent) => None,
        Err(env::VarError::NotUnicode(_)) => return Err("invalid CARGO_BUILD_JOBS encoding".into()),
    };
    let available = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4);
    Ok(JobBudget::new(requested, available, limit.as_deref())?)
}
/// Runs owned items across `workers` threads using lock-free `AtomicUsize` work-stealing
/// (zero `Mutex`, zero shared mutable output; each worker owns its local result vector).
pub fn run_parallel<T, R, F>(items: Vec<T>, workers: usize, work: F) -> Result<Vec<R>>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    use std::sync::atomic::{AtomicUsize, Ordering};
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let count = workers.clamp(1, items.len());
    if count == 1 {
        return Ok(items.iter().map(&work).collect());
    }
    let cursor = AtomicUsize::new(0);
    let slice = items.as_slice();
    let cursor_ref = &cursor;
    let work_ref = &work;
    let joined: Vec<std::thread::Result<Vec<R>>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..count)
            .map(|_| {
                s.spawn(move || {
                    let mut local = Vec::new();
                    loop {
                        let idx = cursor_ref.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = slice.get(idx) else {
                            break;
                        };
                        local.push(work_ref(item));
                    }
                    local
                })
            })
            .collect();
        handles
            .into_iter()
            .map(std::thread::ScopedJoinHandle::join)
            .collect()
    });
    let mut out = Vec::with_capacity(items.len());
    for res in joined {
        let part = res.map_err(|_| "worker thread panicked")?;
        out.extend(part);
    }
    Ok(out)
}
pub fn output_file(repo: &Path, path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let absolute = std::path::absolute(path)?;
    let parent = absolute
        .parent()
        .ok_or("missing output parent")?
        .canonicalize()?;
    if parent.starts_with(repo) {
        return Err("output must be outside the repository".into());
    }
    let name = absolute.file_name().ok_or("missing output filename")?;
    let mut file = std::fs::File::create_new(parent.join(name))?;
    file.write_all(bytes)?;
    file.flush().map_err(io::Error::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_mold_keeps_explicit_mold_and_avoids_auto_divergence() -> Result<()> {
        assert_eq!(detect_mold(LinkerMode::Default)?, None);
        assert_eq!(detect_mold(LinkerMode::Auto)?, None);
        if Path::new(MOLD_PATH).is_file() {
            assert_eq!(detect_mold(LinkerMode::Mold)?, Some(MOLD_FLAG));
        } else {
            assert!(detect_mold(LinkerMode::Mold).is_err());
        }
        Ok(())
    }

    #[test]
    fn explicit_mold_overrides_existing_fuse_ld_and_reports_exact_linker() {
        let override_lld = resolve_rustflags_env(None, Some("-C link-arg=-fuse-ld=lld"), Some(MOLD_FLAG));
        assert_eq!(override_lld, RustflagsEnv::Plain(MOLD_FLAG.to_owned()));
        assert_eq!(linker_name_from_env(&override_lld), "mold");

        let compact = resolve_rustflags_env(None, Some("-C debuginfo=1 -Clink-arg=-fuse-ld=lld"), Some(MOLD_FLAG));
        assert_eq!(compact, RustflagsEnv::Plain("-C debuginfo=1 -C link-arg=-fuse-ld=mold".to_owned()));
        assert_eq!(linker_name_from_env(&compact), "mold");

        let encoded = resolve_rustflags_env(Some("-Clink-arg=-fuse-ld=lld"), Some("-C link-arg=-fuse-ld=mold"), None);
        assert_eq!(linker_name_from_env(&encoded), "lld");

        let encoded_override = resolve_rustflags_env(Some("-C\x1fdebuginfo=1\x1f-Clink-arg=-fuse-ld=lld"), None, Some(MOLD_FLAG));
        assert_eq!(encoded_override, RustflagsEnv::Encoded("-C\x1fdebuginfo=1\x1f-C\x1flink-arg=-fuse-ld=mold".to_owned()));
        assert_eq!(linker_name_from_env(&encoded_override), "mold");

        let driver_with_fuse = resolve_rustflags_env(None, Some("-C link-arg=-fuse-ld=mold -C linker=cc"), None);
        assert_eq!(linker_name_from_env(&driver_with_fuse), "mold");
        let ver_driver = resolve_rustflags_env(None, Some("-C linker=clang-18 -C link-arg=-fuse-ld=mold"), None);
        assert_eq!(linker_name_from_env(&ver_driver), "mold");
        let triple_gcc = resolve_rustflags_env(None, Some("-C linker=x86_64-linux-gnu-gcc -C link-arg=-fuse-ld=mold"), None);
        assert_eq!(linker_name_from_env(&triple_gcc), "mold");
        let direct_lld = resolve_rustflags_env(None, Some("-C linker=ld.lld"), Some(MOLD_FLAG));
        assert_eq!(direct_lld, RustflagsEnv::Plain(MOLD_FLAG.to_owned()));
        assert_eq!(linker_name_from_env(&direct_lld), "mold");
        let keep_driver = resolve_rustflags_env(None, Some("-C linker=clang-18 -C link-arg=-fuse-ld=lld"), Some(MOLD_FLAG));
        assert_eq!(keep_driver, RustflagsEnv::Plain("-C linker=clang-18 -C link-arg=-fuse-ld=mold".to_owned()));
        let direct_lld_auto = resolve_rustflags_env(None, Some("-C linker=ld.lld"), None);
        assert_eq!(linker_name_from_env(&direct_lld_auto), "lld");

        let cache_path = resolve_rustflags_env(None, Some("-L native=/tmp/mold-cache"), None);
        assert_eq!(linker_name_from_env(&cache_path), "default");
    }
}

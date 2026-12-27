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

fn strip_fuse_ld_tokens(existing: &str) -> Vec<&str> {
    let tokens: Vec<&str> = existing.split_whitespace().collect();
    let mut kept = Vec::with_capacity(tokens.len());
    let mut idx = 0usize;
    while let Some(&token) = tokens.get(idx) {
        if token == "-C"
            && tokens
                .get(idx.saturating_add(1))
                .and_then(|next| next.strip_prefix("link-arg=-fuse-ld="))
                .is_some()
        {
            idx = idx.saturating_add(2);
            continue;
        }
        if fuse_ld_value(token).is_some() {
            idx = idx.saturating_add(1);
            continue;
        }
        kept.push(token);
        idx = idx.saturating_add(1);
    }
    kept
}

fn merge_rustflags_value(existing: &str, extra: Option<&str>) -> Option<String> {
    let Some(flag) = extra else {
        return (!existing.trim().is_empty()).then(|| existing.to_owned());
    };
    let kept = strip_fuse_ld_tokens(existing);
    if kept.is_empty() {
        Some(flag.to_owned())
    } else {
        Some(format!("{} {flag}", kept.join(" ")))
    }
}

pub fn merged_rustflags(extra: Option<&str>) -> Option<String> {
    let existing = env::var_os("RUSTFLAGS")
        .and_then(|val| val.into_string().ok())
        .unwrap_or_default();
    merge_rustflags_value(&existing, extra)
}

fn linker_name_from_flags(flags: Option<&str>) -> &'static str {
    let Some(raw) = flags else {
        return "default";
    };
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    let mut selected: Option<&str> = None;
    let mut idx = 0usize;
    while let Some(&token) = tokens.get(idx) {
        if token == "-C" {
            if let Some(&next) = tokens.get(idx.saturating_add(1)) {
                if let Some(val) = fuse_ld_value(next).or_else(|| linker_value(next)) {
                    selected = Some(val);
                }
                idx = idx.saturating_add(2);
                continue;
            }
        } else if let Some(val) = fuse_ld_value(token).or_else(|| linker_value(token)) {
            selected = Some(val);
        }
        idx = idx.saturating_add(1);
    }
    let Some(name) = selected.and_then(|val| Path::new(val).file_name()?.to_str()) else {
        return "default";
    };
    match name {
        "mold" => "mold",
        "lld" | "ld.lld" => "lld",
        _ => "default",
    }
}

pub fn reported_linker(extra: Option<&str>) -> &'static str {
    let effective = merged_rustflags(extra);
    linker_name_from_flags(effective.as_deref())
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
    if let Some(flags) = merged_rustflags(linker_flag) {
        cmd.env("RUSTFLAGS", flags);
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
        let override_lld = merge_rustflags_value("-C link-arg=-fuse-ld=lld", Some(MOLD_FLAG));
        assert_eq!(override_lld.as_deref(), Some(MOLD_FLAG));
        assert_eq!(linker_name_from_flags(override_lld.as_deref()), "mold");

        let compact = merge_rustflags_value("-C debuginfo=1 -Clink-arg=-fuse-ld=lld", Some(MOLD_FLAG));
        assert_eq!(compact.as_deref(), Some("-C debuginfo=1 -C link-arg=-fuse-ld=mold"));
        assert_eq!(linker_name_from_flags(compact.as_deref()), "mold");

        let cache_path = merge_rustflags_value("-L native=/tmp/mold-cache", None);
        assert_eq!(cache_path.as_deref(), Some("-L native=/tmp/mold-cache"));
        assert_eq!(linker_name_from_flags(cache_path.as_deref()), "default");

        let inherited = merge_rustflags_value("-C link-arg=-fuse-ld=mold", None);
        assert_eq!(linker_name_from_flags(inherited.as_deref()), "mold");
        assert_eq!(linker_name_from_flags(Some("-C link-arg=-fuse-ld=lld")), "lld");
    }
}

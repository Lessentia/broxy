//! Sanitized Git subprocess helpers for `broxy check` and `broxy doctor`.
//! Uses NUL-delimited `--numstat -z`, batched `git cat-file --batch`, and bounded
//! streaming NUL detection so special filenames and oversized disguised blobs never escape.

mod batch;
mod batch_proto;

use super::super::guarded::sanitize_child_env;
use broxy_ast::CommitIndexScope;
use broxy_ops::read_bounded;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub(super) const MAX_CHECK_INPUT_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MAX_BINARY_BLOB_INSPECT_BYTES: usize = 2 * 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 8 * 1024;

pub(super) enum BlobInspection {
    GenuineBinary,
    DisguisedText(Vec<u8>),
}

fn git_cmd(repo_dir: Option<&Path>) -> Command {
    let mut cmd = Command::new("git");
    sanitize_child_env(&mut cmd);
    if let Some(dir) = repo_dir {
        cmd.current_dir(dir);
    }
    cmd
}

/// Reads the unified diff for the requested commit scope with strict byte bounds.
pub(super) fn read_git_diff(
    repo_dir: Option<&Path>,
    scope: &CommitIndexScope,
) -> Result<Vec<u8>, String> {
    let args = diff_args(repo_dir, scope);
    let mut child = git_cmd(repo_dir)
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to run git diff: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "git diff stdout unavailable".to_owned())?;
    let data = read_bounded(stdout, MAX_CHECK_INPUT_BYTES + 1)
        .map_err(|e| format!("failed to read git diff: {e}"))?;
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for git diff: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let msg = stderr.trim();
        return Err(if msg.is_empty() {
            "git diff failed".into()
        } else {
            format!("git diff failed: {msg}")
        });
    }
    if data.len() > MAX_CHECK_INPUT_BYTES {
        return Err("git diff exceeds maximum check size (16 MiB)".into());
    }
    Ok(data)
}

/// Uses NUL-delimited `git diff --numstat -z` to list exact binary destination paths
/// without Git quoting, octal escapes, or `" and "` ambiguity.
pub(super) fn list_binary_paths(
    repo_dir: Option<&Path>,
    scope: &CommitIndexScope,
) -> Result<Vec<String>, String> {
    let mut args = numstat_args(repo_dir, scope);
    args.push("--numstat".into());
    args.push("-z".into());
    let output = git_cmd(repo_dir)
        .args(&args)
        .output()
        .map_err(|e| format!("failed to run git diff --numstat -z: {e}"))?;
    if !output.status.success() {
        return Err("git diff --numstat -z failed".into());
    }
    Ok(parse_numstat_z_binary_paths(&output.stdout))
}

/// Inspects staged or worktree binary-flagged paths with batched Git I/O (>= 2 staged
/// paths) and bounded streaming NUL detection. Fails closed if any blob exceeds 2 MiB.
pub(super) fn inspect_binary_paths(
    repo_dir: Option<&Path>,
    scope: &CommitIndexScope,
    paths: &[String],
) -> Result<Vec<BlobInspection>, String> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let inspections = match scope {
        CommitIndexScope::StagedOnly | CommitIndexScope::PrecededByStaging => {
            batch::inspect_staged_paths(repo_dir, paths)?
        }
        CommitIndexScope::AllTracked | CommitIndexScope::Paths(_) => {
            let mut out = Vec::with_capacity(paths.len());
            for path in paths {
                out.push(inspect_worktree_path(repo_dir, path)?);
            }
            out
        }
    };
    if inspections.len() != paths.len() {
        return Err("binary path inspection count mismatch".into());
    }
    Ok(inspections)
}

fn inspect_worktree_path(repo_dir: Option<&Path>, path: &str) -> Result<BlobInspection, String> {
    let full = repo_dir.map_or_else(|| PathBuf::from(path), |d| d.join(path));
    let file = match fs::File::open(&full) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(BlobInspection::GenuineBinary);
        }
        Err(e) => return Err(format!("failed to read binary-flagged path {path}: {e}")),
    };
    let limit = u64::try_from(MAX_BINARY_BLOB_INSPECT_BYTES)
        .map_err(|_| "blob inspection limit overflow".to_owned())?;
    if let Ok(meta) = file.metadata()
        && meta.is_file()
        && meta.len() > limit
    {
        return Err(oversized_blob_err(path));
    }
    inspect_reader_bounded(file, path)
}

fn inspect_reader_bounded<R: Read>(
    mut reader: R,
    path: &str,
) -> Result<BlobInspection, String> {
    let mut text = Vec::new();
    let mut total_read = 0usize;
    let mut saw_nul = false;
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    loop {
        let limit = MAX_BINARY_BLOB_INSPECT_BYTES;
        if total_read == limit {
            if has_more_bytes(&mut reader, path)? {
                return Err(oversized_blob_err(path));
            }
            return Ok(if saw_nul {
                BlobInspection::GenuineBinary
            } else {
                BlobInspection::DisguisedText(text)
            });
        }
        let max_read = buf.len().min(limit.saturating_sub(total_read));
        let Some(dst) = buf.get_mut(..max_read) else {
            return Err(format!("invalid inspection buffer slice for `{path}`"));
        };
        let n = read_retry_eintr(&mut reader, dst, path)?;
        if n == 0 {
            return Ok(if saw_nul {
                BlobInspection::GenuineBinary
            } else {
                BlobInspection::DisguisedText(text)
            });
        }
        total_read = total_read.saturating_add(n);
        if !saw_nul {
            let Some(slice) = buf.get(..n) else {
                return Err(format!("invalid read length for `{path}`"));
            };
            if slice.contains(&0u8) {
                saw_nul = true;
                text.clear();
            } else {
                text.extend_from_slice(slice);
            }
        }
    }
}

fn has_more_bytes<R: Read>(reader: &mut R, path: &str) -> Result<bool, String> {
    let mut one = [0u8; 1];
    Ok(read_retry_eintr(reader, &mut one, path)? > 0)
}

fn read_retry_eintr<R: Read>(
    reader: &mut R,
    dst: &mut [u8],
    path: &str,
) -> Result<usize, String> {
    loop {
        match reader.read(dst) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("failed to read binary-flagged path {path}: {e}")),
        }
    }
}

fn oversized_blob_err(path: &str) -> String {
    format!("binary-flagged text blob `{path}` exceeds 2 MiB check limit")
}

/// Resolves Git's effective hook directory (supporting linked worktrees and `core.hooksPath`).
pub(crate) fn effective_hooks_dir(repo_dir: Option<&Path>) -> Option<PathBuf> {
    let output = git_cmd(repo_dir)
        .args(["rev-parse", "--git-path", "hooks"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if raw.is_empty() {
        return None;
    }
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        Some(path)
    } else {
        Some(repo_dir.map_or(path.clone(), |d| d.join(&path)))
    }
}

/// Returns true when the named hook in Git's effective hook directory is executable and
/// contains a non-comment invocation of `broxy` + `check`.
pub(crate) fn has_broxy_hook(hooks_dir: &Path, name: &str) -> bool {
    let path = hooks_dir.join(name);
    let is_exec = fs::metadata(&path).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0);
    if !is_exec {
        return false;
    }
    let Ok(body) = fs::read_to_string(&path) else {
        return false;
    };
    body.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && trimmed.contains("check")
            && (trimmed.contains("broxy") || trimmed.contains("--staged") || trimmed.contains("--commit-msg"))
    })
}

fn has_head_commit(repo_dir: Option<&Path>) -> bool {
    git_cmd(repo_dir)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn diff_args(repo_dir: Option<&Path>, scope: &CommitIndexScope) -> Vec<String> {
    let mut args = numstat_args(repo_dir, scope);
    args.push("--no-color".into());
    args.push("--unified=3".into());
    if let CommitIndexScope::Paths(paths) = scope {
        args.push("--".into());
        args.extend(paths.iter().cloned());
    }
    args
}

fn numstat_args(repo_dir: Option<&Path>, scope: &CommitIndexScope) -> Vec<String> {
    let mut args = vec!["diff".to_owned()];
    match scope {
        CommitIndexScope::StagedOnly | CommitIndexScope::PrecededByStaging => {
            args.push("--cached".into());
        }
        CommitIndexScope::AllTracked | CommitIndexScope::Paths(_) => {
            if has_head_commit(repo_dir) {
                args.push("HEAD".into());
            } else {
                args.push("--cached".into());
            }
        }
    }
    args
}

fn parse_numstat_z_binary_paths(raw: &[u8]) -> Vec<String> {
    let mut paths = Vec::new();
    let mut parts = raw.split(|&b| b == 0u8);
    while let Some(record) = parts.next() {
        if record.is_empty() {
            continue;
        }
        let Some(rest) = record.strip_prefix(b"-\t-\t") else {
            // Non-binary entry; still skip rename target record if path field was empty.
            if record.ends_with(b"\t") {
                let _old = parts.next();
                let _new = parts.next();
            }
            continue;
        };
        if rest.is_empty() {
            let _old = parts.next();
            if let Some(new_path) = parts.next()
                && !new_path.is_empty()
            {
                paths.push(String::from_utf8_lossy(new_path).into_owned());
            }
        } else {
            paths.push(String::from_utf8_lossy(rest).into_owned());
        }
    }
    paths
}

//! Subprocess orchestration for batched `git cat-file --batch` inspection with
//! deadlock-free concurrent stdin/stdout I/O and single-path fallback for paths
//! containing newlines or carriage returns.

use super::batch_proto::{is_batch_safe_path, read_batch_responses, staged_index_spec};
use super::{BlobInspection, git_cmd, inspect_reader_bounded};
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Stdio};

const BATCH_READER_CAPACITY: usize = 64 * 1024;

pub(super) fn inspect_staged_paths(
    repo_dir: Option<&Path>,
    paths: &[String],
) -> Result<Vec<BlobInspection>, String> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let mut batch_eligible = Vec::with_capacity(paths.len());
    for path in paths {
        if is_batch_safe_path(path) {
            batch_eligible.push(path.as_str());
        }
    }
    if batch_eligible.len() < 2 {
        let mut out = Vec::with_capacity(paths.len());
        for path in paths {
            out.push(inspect_staged_single(repo_dir, path)?);
        }
        return Ok(out);
    }
    let mut batch_iter = inspect_staged_batch(repo_dir, &batch_eligible)?.into_iter();
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        if is_batch_safe_path(path) {
            let item = batch_iter
                .next()
                .ok_or_else(|| format!("missing batch inspection result for `{path}`"))?;
            out.push(item);
        } else {
            out.push(inspect_staged_single(repo_dir, path)?);
        }
    }
    if batch_iter.next().is_some() {
        return Err("extra batch inspection result from git cat-file --batch".into());
    }
    Ok(out)
}

fn inspect_staged_batch(
    repo_dir: Option<&Path>,
    paths: &[&str],
) -> Result<Vec<BlobInspection>, String> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let mut child = git_cmd(repo_dir)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to run git cat-file --batch: {e}"))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| "git cat-file --batch stdin unavailable".to_owned())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "git cat-file --batch stdout unavailable".to_owned())?;

    let (read_res, write_res) = std::thread::scope(|scope| {
        let writer = scope.spawn(move || write_batch_specs(stdin, paths));
        let reader = BufReader::with_capacity(BATCH_READER_CAPACITY, stdout);
        let read_res = read_batch_responses(reader, paths);
        if read_res.is_err() {
            let _killed = child.kill();
        }
        let write_res = match writer.join() {
            Ok(res) => res,
            Err(_panic) => Err("git cat-file --batch writer thread panicked".to_owned()),
        };
        (read_res, write_res)
    });

    let results = match read_res {
        Ok(items) => items,
        Err(err) => {
            let _reaped = child.wait();
            return Err(err);
        }
    };
    if let Err(err) = write_res {
        kill_and_reap(&mut child);
        return Err(err);
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for git cat-file --batch: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let msg = stderr.trim();
        return Err(if msg.is_empty() {
            "git cat-file --batch failed".into()
        } else {
            format!("git cat-file --batch failed: {msg}")
        });
    }
    Ok(results)
}

fn write_batch_specs(stdin: ChildStdin, paths: &[&str]) -> Result<(), String> {
    let mut writer = BufWriter::new(stdin);
    for path in paths {
        writeln!(writer, ":0:{path}")
            .map_err(|e| format!("failed writing `{path}` to git cat-file --batch: {e}"))?;
    }
    writer
        .flush()
        .map_err(|e| format!("failed flushing git cat-file --batch stdin: {e}"))
}

fn inspect_staged_single(repo_dir: Option<&Path>, path: &str) -> Result<BlobInspection, String> {
    let spec = staged_index_spec(path);
    let check_exists = git_cmd(repo_dir)
        .args(["cat-file", "-e", &spec])
        .output()
        .map_err(|e| format!("failed to inspect staged blob `{path}`: {e}"))?;
    if !check_exists.status.success() {
        return Ok(BlobInspection::GenuineBinary);
    }
    let mut child = git_cmd(repo_dir)
        .args(["cat-file", "blob", &spec])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to read staged blob `{path}`: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "git cat-file stdout unavailable".to_owned())?;
    let inspection = inspect_reader_bounded(stdout, path);
    match inspection {
        Ok(result) => {
            let status = child
                .wait()
                .map_err(|e| format!("failed waiting for git cat-file: {e}"))?;
            if !status.success() {
                return Err(format!("git cat-file blob failed for `{path}`"));
            }
            Ok(result)
        }
        Err(err) => {
            kill_and_reap(&mut child);
            Err(err)
        }
    }
}

fn kill_and_reap(child: &mut Child) {
    let _killed = child.kill();
    let _reaped = child.wait();
}

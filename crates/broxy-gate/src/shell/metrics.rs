use super::process::{Error, Result, git};
use crate::domain::ratchet::{Metrics, Table, add};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    path::Path,
    process::{ChildStderr, ChildStdin, Command, ExitStatus, Stdio},
};

fn parse_batch_header(raw_header: &str, commit: &str, path: &str) -> Result<usize> {
    let line = raw_header.strip_suffix('\n').ok_or_else(|| {
        format!("unterminated git cat-file --batch header for {commit}:{path}: {raw_header:?}")
    })?;
    if line.ends_with(" missing") {
        return Err(
            format!("missing git object in cat-file --batch for {commit}:{path}: {line}").into(),
        );
    }
    let mut parts = line.split(' ');
    let (Some(oid), Some(kind), Some(size_str), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(
            format!("invalid git cat-file --batch header for {commit}:{path}: {line}").into(),
        );
    };
    if oid.is_empty() || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid object id in git cat-file --batch header for {commit}:{path}: {line}"
        )
        .into());
    }
    if kind != "blob" {
        return Err(format!(
            "expected blob in git cat-file --batch for {commit}:{path}, got {kind} ({line})"
        )
        .into());
    }
    let size = size_str.parse::<usize>().map_err(|err| {
        format!(
            "invalid blob size in git cat-file --batch header for {commit}:{path} ({line}): {err}"
        )
    })?;
    Ok(size)
}

fn read_batch_blob<R: BufRead>(
    reader: &mut R,
    commit: &str,
    path: &str,
    header_buf: &mut String,
) -> Result<String> {
    header_buf.clear();
    let header_len = reader.read_line(header_buf)?;
    if header_len == 0 {
        return Err(format!("unexpected EOF from git cat-file --batch for {commit}:{path}").into());
    }
    let size = parse_batch_header(header_buf, commit, path)?;
    let mut content = vec![0u8; size];
    reader.read_exact(&mut content)?;
    let mut trailer = [0u8; 1];
    reader.read_exact(&mut trailer)?;
    let [byte] = trailer;
    if byte != b'\n' {
        return Err(format!(
            "missing trailing newline after git cat-file --batch blob for {commit}:{path} (got 0x{byte:02x})"
        )
        .into());
    }
    Ok(String::from_utf8(content)?)
}

fn read_batch_blobs<R: BufRead>(
    reader: &mut R,
    commit: &str,
    paths: &[&str],
    totals: &mut Table,
) -> Result<()> {
    let mut header_buf = String::new();
    for path in paths {
        let content = read_batch_blob(reader, commit, path, &mut header_buf)?;
        add(totals, path, &content)?;
    }
    let mut extra = Vec::new();
    reader.by_ref().take(1).read_to_end(&mut extra)?;
    if !extra.is_empty() {
        return Err("unexpected trailing bytes from git cat-file --batch".into());
    }
    Ok(())
}

fn write_batch_queries(stdin: ChildStdin, commit: &str, paths: &[&str]) -> io::Result<()> {
    let mut writer = BufWriter::new(stdin);
    for path in paths {
        writeln!(writer, "{commit}:{path}")?;
    }
    writer.flush()
}

fn read_stderr(mut stderr: ChildStderr) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    stderr.read_to_end(&mut buf)?;
    Ok(buf)
}

fn with_stderr(err: Error, stderr_text: &str) -> Error {
    if stderr_text.is_empty() {
        err
    } else {
        format!("{err} (git stderr: {stderr_text})").into()
    }
}

fn flatten_io<T>(result: std::result::Result<io::Result<T>, io::Error>) -> io::Result<T> {
    match result {
        Ok(inner) => inner,
        Err(err) => Err(err),
    }
}

fn finish_batch(
    status: ExitStatus,
    read_result: Result<()>,
    write_result: std::result::Result<io::Result<()>, io::Error>,
    stderr_result: std::result::Result<io::Result<Vec<u8>>, io::Error>,
) -> Result<()> {
    let (stderr_text, stderr_err) = match flatten_io(stderr_result) {
        Ok(bytes) => (String::from_utf8_lossy(&bytes).trim().to_owned(), None),
        Err(err) => (String::new(), Some(err)),
    };
    if let Err(err) = read_result {
        return Err(with_stderr(err, &stderr_text));
    }
    if let Err(err) = flatten_io(write_result) {
        return Err(with_stderr(err.into(), &stderr_text));
    }
    if let Some(err) = stderr_err {
        return Err(format!("failed reading git cat-file stderr: {err}").into());
    }
    if !status.success() {
        return Err(format!("git cat-file --batch failed ({status}): {stderr_text}").into());
    }
    Ok(())
}

fn add_batch_blobs(repo: &Path, commit: &str, paths: &[&str], totals: &mut Table) -> Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    let mut cmd = Command::new("git");
    cmd.args(["cat-file", "--batch"]).current_dir(repo);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let stdin = child
        .stdin
        .take()
        .ok_or("missing git cat-file stdin pipe")?;
    let stdout = child
        .stdout
        .take()
        .ok_or("missing git cat-file stdout pipe")?;
    let stderr = child
        .stderr
        .take()
        .ok_or("missing git cat-file stderr pipe")?;

    let (read_result, write_result, stderr_result) = std::thread::scope(|scope| {
        let writer = scope.spawn(move || write_batch_queries(stdin, commit, paths));
        let stderr_reader = scope.spawn(move || read_stderr(stderr));
        let mut reader = BufReader::new(stdout);
        let read_res = read_batch_blobs(&mut reader, commit, paths, totals);
        drop(reader);
        if read_res.is_err() {
            let _ = child.kill();
        }
        let write_res = writer
            .join()
            .map_err(|_| io::Error::other("git cat-file writer thread panicked"));
        let stderr_res = stderr_reader
            .join()
            .map_err(|_| io::Error::other("git cat-file stderr thread panicked"));
        (read_res, write_res, stderr_res)
    });

    let status = child.wait()?;
    finish_batch(status, read_result, write_result, stderr_result)
}

fn revision_inventory(repo: &Path, commit: &str) -> Result<Table> {
    let paths = git(
        repo,
        &["ls-tree", "-rz", "--name-only", commit, "--", "crates"],
    )?;
    let commit_batchable = !commit.contains(['\n', '\r']);
    let mut batch_paths = Vec::new();
    let mut fallback_paths = Vec::new();
    for path in paths.split_terminator('\0').filter(|p| p.ends_with(".rs")) {
        if commit_batchable && !path.contains(['\n', '\r']) {
            batch_paths.push(path);
        } else {
            fallback_paths.push(path);
        }
    }
    let mut totals = Table::new();
    add_batch_blobs(repo, commit, &batch_paths, &mut totals)?;
    for path in fallback_paths {
        let content = git(repo, &["show", &format!("{commit}:{path}")])?;
        add(&mut totals, path, &content)?;
    }
    Ok(totals)
}

fn worktree_inventory(repo: &Path) -> Result<Table> {
    let paths = git(
        repo,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--deduplicate",
            "--",
            "crates",
        ],
    )?;
    let mut totals = Table::new();
    for path in paths.split_terminator('\0').filter(|p| p.ends_with(".rs")) {
        let file = repo.join(path);
        if file.try_exists()? {
            add(&mut totals, path, &fs::read_to_string(file)?)?;
        }
    }
    Ok(totals)
}

fn inventory(repo: &Path, revision: Option<&str>) -> Result<Table> {
    match revision {
        Some(commit) => revision_inventory(repo, commit),
        None => worktree_inventory(repo),
    }
}
pub fn measure(repo: &Path, baseline: Option<&str>) -> Result<Value> {
    let table = inventory(repo, None)?;
    let report = json!({"crates":table});
    if let Some(name) = baseline {
        let commit = git(
            repo,
            &[
                "rev-parse",
                "--verify",
                "--end-of-options",
                &format!("{name}^{{commit}}"),
            ],
        )?;
        let old = inventory(repo, Some(commit.trim()))?;
        let zero = Metrics::default();
        let mut changes = Table::new();
        for key in table.keys().chain(old.keys()).collect::<BTreeSet<_>>() {
            changes.insert(
                key.clone(),
                table
                    .get(key)
                    .unwrap_or(&zero)
                    .delta(old.get(key).unwrap_or(&zero)),
            );
        }
        return Ok(json!({"crates": table, "baseline":commit.trim(),"delta":changes}));
    }
    Ok(report)
}

pub(super) fn source_files(dir: &Path, files: &mut Vec<std::path::PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = entry.path();
        if kind.is_dir() {
            source_files(&path, files)?;
        } else if kind.is_file() && path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
    Ok(())
}
pub fn scratch(root: &Path) -> Result<Value> {
    let mut files = Vec::new();
    source_files(&root.join("crates"), &mut files)?;
    let mut table = Table::new();
    for path in files {
        let name = path
            .strip_prefix(root)?
            .to_str()
            .ok_or("non-UTF8 source path")?;
        add(&mut table, name, &fs::read_to_string(&path)?)?;
    }
    Ok(json!({"crates":table}))
}

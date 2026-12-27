use crate::domain::ratchet::{Table, add};
use crate::shell::process::{Error, Result, git};
use std::{
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    path::Path,
    process::{Child, ChildStderr, ChildStdin, Command, ExitStatus, Stdio},
    thread::{self, Builder},
};

struct Blob {
    oid: String,
    path: String,
}

fn fields(line: &str) -> Result<(&str, &str, &str)> {
    let mut parts = line.split(' ');
    let (Some(first), Some(kind), Some(last), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(format!("invalid Git object header: {line:?}").into());
    };
    Ok((first, kind, last))
}

fn parse_tree(listing: &str) -> Result<Vec<Blob>> {
    if !listing.is_empty() && !listing.ends_with('\0') {
        return Err("unterminated git ls-tree record".into());
    }
    let mut blobs = Vec::new();
    for record in listing.split_terminator('\0') {
        let (meta, path) = record
            .split_once('\t')
            .ok_or("invalid git ls-tree record")?;
        if !path.ends_with(".rs") {
            continue;
        }
        let (mode, kind, oid) = fields(meta)?;
        if kind != "blob" || mode == "160000" {
            return Err(format!("expected blob for {path:?}, got {mode} {kind}").into());
        }
        if mode.len() != 6 || !mode.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return Err(format!("invalid git ls-tree mode for {path:?}: {mode:?}").into());
        }
        if !matches!(oid.len(), 40 | 64) || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid object id in git ls-tree for {path:?}: {oid:?}").into());
        }
        blobs.push(Blob {
            oid: oid.to_owned(),
            path: path.to_owned(),
        });
    }
    Ok(blobs)
}

fn parse_header(header: &str, blob: &Blob) -> Result<usize> {
    let Blob { oid, path } = blob;
    let line = header
        .strip_suffix('\n')
        .ok_or_else(|| format!("unterminated git cat-file --batch header for {path:?}"))?;
    if line.ends_with(" missing") {
        return Err(format!("missing git object for {path:?}: {line}").into());
    }
    let (returned, kind, size) = fields(line)?;
    // Equality also enforces the full hex encoding checked in parse_tree.
    if returned != oid.as_str() {
        return Err(
            format!("object id mismatch for {path:?}: expected {oid}, got {returned}").into(),
        );
    }
    if kind != "blob" {
        return Err(format!("expected blob for {path:?}, got {kind}").into());
    }
    if !size.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid blob size for {path:?}: {size:?}").into());
    }
    size.parse::<usize>()
        .map_err(|err| format!("invalid blob size for {path:?}: {err}").into())
}

fn read_body(reader: &mut impl BufRead, size: usize, path: &str) -> Result<String> {
    let mut content = Vec::new();
    content
        .try_reserve_exact(size)
        .map_err(|err| format!("cannot reserve {size} bytes for {path:?}: {err}"))?;
    let read = reader
        .by_ref()
        .take(u64::try_from(size)?)
        .read_to_end(&mut content)?;
    if read != size {
        return Err(
            format!("truncated blob for {path:?}: expected {size} bytes, got {read}").into(),
        );
    }
    let mut trailer = [0u8; 1];
    reader.read_exact(&mut trailer)?;
    if trailer != [b'\n'] {
        return Err(format!("missing trailing newline after blob for {path:?}").into());
    }
    Ok(String::from_utf8(content)?)
}

fn read_blobs(mut reader: impl BufRead, blobs: &[Blob]) -> Result<Table> {
    // A SHA-256, type and decimal byte count fit even with a 64-bit size.
    const HEADER_LIMIT: u64 = 128;
    let mut header = String::new();
    let mut totals = Table::new();
    for blob in blobs {
        header.clear();
        reader.by_ref().take(HEADER_LIMIT).read_line(&mut header)?;
        let size = parse_header(&header, blob)?;
        let content = read_body(&mut reader, size, &blob.path)?;
        add(&mut totals, &blob.path, &content)?;
    }
    if !reader.fill_buf()?.is_empty() {
        return Err("unexpected trailing bytes from git cat-file --batch".into());
    }
    Ok(totals)
}

fn write_queries(stdin: ChildStdin, blobs: &[Blob]) -> io::Result<()> {
    let mut writer = BufWriter::new(stdin);
    for blob in blobs {
        writeln!(writer, "{}", blob.oid)?;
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

fn finish_batch(
    status: ExitStatus,
    read: Result<Table>,
    written: io::Result<()>,
    stderr: io::Result<Vec<u8>>,
) -> Result<Table> {
    let (text, stderr_err) = match stderr {
        Ok(bytes) => (String::from_utf8_lossy(&bytes).trim().to_owned(), None),
        Err(err) => (String::new(), Some(err)),
    };
    let totals = read.map_err(|err| with_stderr(err, &text))?;
    written.map_err(|err| with_stderr(err.into(), &text))?;
    if let Some(err) = stderr_err {
        return Err(format!("failed reading git cat-file stderr: {err}").into());
    }
    if !status.success() {
        return Err(format!("git cat-file --batch failed ({status}): {text}").into());
    }
    Ok(totals)
}

struct BatchChild(Child);

impl Drop for BatchChild {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn start_batch(repo: &Path) -> Result<BatchChild> {
    let mut cmd = Command::new("git");
    cmd.args(["cat-file", "--batch"]).current_dir(repo);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Ok(BatchChild(cmd.spawn()?))
}

pub(super) fn revision_inventory(repo: &Path, commit: &str) -> Result<Table> {
    let blobs = parse_tree(&git(repo, &["ls-tree", "-rz", commit, "--", "crates"])?)?;
    if blobs.is_empty() {
        return Ok(Table::new());
    }
    thread::scope(|scope| {
        // Drop the child before the scope joins a blocked worker if either spawn fails.
        let mut child = start_batch(repo)?;
        let stdin = child.0.stdin.take().ok_or("missing git cat-file stdin")?;
        let stdout = child.0.stdout.take().ok_or("missing git cat-file stdout")?;
        let stderr = child.0.stderr.take().ok_or("missing git cat-file stderr")?;
        let writer = Builder::new().spawn_scoped(scope, || write_queries(stdin, &blobs))?;
        let errors = Builder::new().spawn_scoped(scope, move || read_stderr(stderr))?;
        let read = read_blobs(BufReader::new(stdout), &blobs);
        if read.is_err() {
            let _ = child.0.kill();
        }
        let written = writer
            .join()
            .map_err(|_| io::Error::other("git cat-file writer thread panicked"))
            .flatten();
        let stderr = errors
            .join()
            .map_err(|_| io::Error::other("git cat-file stderr thread panicked"))
            .flatten();
        finish_batch(child.0.wait()?, read, written, stderr)
    })
}

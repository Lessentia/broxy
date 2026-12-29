use crate::domain::ratchet::{Table, add};
use crate::shell::process::{Result, git};
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, ChildStdin, Command, Stdio},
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
    if trailer != *b"\n" {
        return Err(format!("missing trailing newline after blob for {path:?}").into());
    }
    Ok(String::from_utf8(content)?)
}

fn request_blob(stdin: &mut ChildStdin, blob: &Blob) -> Result<()> {
    let Blob { oid, path } = blob;
    writeln!(stdin, "{oid}")
        .and_then(|()| stdin.flush())
        .map_err(|err| {
            let kind = err.kind();
            format!("git cat-file request for {path:?} ({kind:?}): {err}").into()
        })
}

fn exchange_blobs(
    mut stdin: ChildStdin,
    mut reader: impl BufRead,
    blobs: &[Blob],
) -> Result<Table> {
    // A SHA-256, type and decimal byte count fit even with a 64-bit size.
    const HEADER_LIMIT: u64 = 128;
    let mut header = String::new();
    let mut totals = Table::new();
    for blob in blobs {
        // Only one OID is in flight. A failed write must stop us before the next read.
        request_blob(&mut stdin, blob)?;
        header.clear();
        reader.by_ref().take(HEADER_LIMIT).read_line(&mut header)?;
        let size = parse_header(&header, blob)?;
        let content = read_body(&mut reader, size, &blob.path)?;
        add(&mut totals, &blob.path, &content)?;
    }
    drop(stdin);
    if !reader.fill_buf()?.is_empty() {
        return Err("unexpected trailing bytes from git cat-file --batch".into());
    }
    Ok(totals)
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            // Always reap the child, even if it exited between try_wait and kill.
            let stopped = self.0.kill();
            let reaped = self.0.wait();
            if let Err(error) = stopped.and(reaped) {
                // Drop cannot return an error. Keep the original failure even if stderr is closed.
                let _diagnostic =
                    writeln!(std::io::stderr(), "git cat-file cleanup failed: {error}");
            }
        }
    }
}

fn start_batch(repo: &Path) -> Result<ChildGuard> {
    let mut cmd = Command::new("git");
    cmd.args(["cat-file", "--batch"]).current_dir(repo);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    Ok(ChildGuard(cmd.spawn()?))
}

pub(super) fn revision_inventory(repo: &Path, commit: &str) -> Result<Table> {
    let blobs = parse_tree(&git(repo, &["ls-tree", "-rz", commit, "--", "crates"])?)?;
    if blobs.is_empty() {
        return Ok(Table::new());
    }
    let mut child = start_batch(repo)?;
    let stdin = child.0.stdin.take().ok_or("missing git cat-file stdin")?;
    let stdout = child.0.stdout.take().ok_or("missing git cat-file stdout")?;
    let totals = exchange_blobs(stdin, BufReader::new(stdout), &blobs)?;
    let status = child.0.wait()?;
    if !status.success() {
        return Err(format!("git cat-file --batch failed ({status})").into());
    }
    Ok(totals)
}

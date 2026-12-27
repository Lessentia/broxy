//! Pure `BufRead` protocol decoder and streaming early-NUL inspector for
//! `git cat-file --batch` responses. Fails closed on EOF, protocol desync,
//! non-blob objects, and any binary-flagged blob exceeding 2 MiB.

use super::{
    BlobInspection, MAX_BINARY_BLOB_INSPECT_BYTES, oversized_blob_err, read_retry_eintr,
};
use std::io::{self, BufRead, Read};

const INSPECT_CHUNK_BYTES: usize = 8 * 1024;
const MAX_HEADER_EXTRA_BYTES: usize = 128;

enum BatchHeader {
    Missing,
    Submodule,
    Blob(u64),
}

pub(super) fn is_batch_safe_path(path: &str) -> bool {
    !path.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0))
}

pub(super) fn staged_index_spec(path: &str) -> String {
    format!(":0:{path}")
}

pub(super) fn read_batch_responses<R: BufRead>(
    mut reader: R,
    paths: &[&str],
) -> Result<Vec<BlobInspection>, String> {
    let mut out = Vec::with_capacity(paths.len());
    for &path in paths {
        let spec = staged_index_spec(path);
        let max_header = spec.len().saturating_add(MAX_HEADER_EXTRA_BYTES);
        let Some(header_line) = read_line_bounded(&mut reader, max_header)? else {
            return Err(format!(
                "unexpected EOF from git cat-file --batch for `{path}`"
            ));
        };
        match parse_batch_header(&header_line, &spec, path)? {
            BatchHeader::Missing | BatchHeader::Submodule => {
                out.push(BlobInspection::GenuineBinary);
            }
            BatchHeader::Blob(size) => {
                out.push(inspect_batch_blob(&mut reader, size, path)?);
            }
        }
    }
    if read_line_bounded(&mut reader, MAX_HEADER_EXTRA_BYTES)?.is_some() {
        return Err("unexpected trailing output from git cat-file --batch".into());
    }
    Ok(out)
}

fn parse_batch_header(
    header: &[u8],
    spec: &str,
    path: &str,
) -> Result<BatchHeader, String> {
    if header.strip_suffix(b" missing") == Some(spec.as_bytes()) {
        return Ok(BatchHeader::Missing);
    }
    let line = std::str::from_utf8(header)
        .map_err(|_| format!("non-UTF-8 git cat-file --batch header for `{path}`"))?;
    let mut parts = line.split(' ');
    let (Some(oid), Some(kind)) = (parts.next(), parts.next()) else {
        return Err(format!("unexpected git cat-file --batch header for `{path}`"));
    };
    if !is_git_oid(oid) {
        return Err(format!("invalid oid in git cat-file --batch header for `{path}`"));
    }
    let third = parts.next();
    if parts.next().is_some() {
        return Err(format!("unexpected git cat-file --batch header for `{path}`"));
    }
    match third {
        None => {
            if kind == "submodule" {
                Ok(BatchHeader::Submodule)
            } else {
                Err(format!("unexpected git cat-file --batch header for `{path}`"))
            }
        }
        Some(size_str) => {
            if kind != "blob" {
                return Err(format!(
                    "git cat-file --batch returned non-blob `{kind}` for `{path}`"
                ));
            }
            let size = size_str
                .parse::<u64>()
                .map_err(|_| format!("invalid blob size in git cat-file --batch for `{path}`"))?;
            Ok(BatchHeader::Blob(size))
        }
    }
}

fn is_git_oid(raw: &str) -> bool {
    (raw.len() == 40 || raw.len() == 64) && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn inspect_batch_blob<R: Read>(
    reader: &mut R,
    size: u64,
    path: &str,
) -> Result<BlobInspection, String> {
    let max_bytes = u64::try_from(MAX_BINARY_BLOB_INSPECT_BYTES)
        .map_err(|_| "blob inspection limit overflow".to_owned())?;
    if size > max_bytes {
        return Err(oversized_blob_err(path));
    }
    let mut remaining = size;
    let mut text = Vec::new();
    let mut buf = [0u8; INSPECT_CHUNK_BYTES];
    while remaining > 0 {
        let cap = u64::try_from(buf.len())
            .map_err(|_| "chunk size conversion overflow".to_owned())?;
        let to_read = usize::try_from(remaining.min(cap))
            .map_err(|_| "read length conversion overflow".to_owned())?;
        let Some(dst) = buf.get_mut(..to_read) else {
            return Err(format!("invalid batch inspection slice for `{path}`"));
        };
        let n = read_retry_eintr(reader, dst, path)?;
        if n == 0 {
            return Err(format!("unexpected EOF reading staged blob `{path}`"));
        }
        let Some(slice) = buf.get(..n) else {
            return Err(format!("invalid read length for `{path}`"));
        };
        let read_u64 = u64::try_from(n).map_err(|_| "read count conversion overflow".to_owned())?;
        remaining = remaining.saturating_sub(read_u64);
        if slice.contains(&0u8) {
            discard_exact(reader, remaining, path)?;
            consume_batch_newline(reader, path)?;
            return Ok(BlobInspection::GenuineBinary);
        }
        text.extend_from_slice(slice);
    }
    consume_batch_newline(reader, path)?;
    Ok(BlobInspection::DisguisedText(text))
}

fn discard_exact<R: Read>(reader: &mut R, remaining: u64, path: &str) -> Result<(), String> {
    if remaining == 0 {
        return Ok(());
    }
    let copied = io::copy(&mut reader.by_ref().take(remaining), &mut io::sink())
        .map_err(|e| format!("failed draining binary blob `{path}`: {e}"))?;
    if copied != remaining {
        return Err(format!("unexpected EOF draining binary blob `{path}`"));
    }
    Ok(())
}

fn consume_batch_newline<R: Read>(reader: &mut R, path: &str) -> Result<(), String> {
    let mut nl = [0u8; 1];
    reader
        .read_exact(&mut nl)
        .map_err(|e| format!("missing trailing newline after staged blob `{path}`: {e}"))?;
    let [byte] = nl;
    if byte != b'\n' {
        return Err(format!(
            "protocol desync: expected newline after staged blob `{path}`"
        ));
    }
    Ok(())
}

fn read_line_bounded<R: BufRead>(reader: &mut R, max_len: usize) -> Result<Option<Vec<u8>>, String> {
    let limit = u64::try_from(max_len)
        .map_err(|_| "batch header limit overflow".to_owned())?
        .saturating_add(1);
    let mut buf = Vec::new();
    let n = reader
        .by_ref()
        .take(limit)
        .read_until(b'\n', &mut buf)
        .map_err(|e| format!("failed reading git cat-file --batch header: {e}"))?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() != Some(&b'\n') {
        return Err("git cat-file --batch header truncated or exceeded limit".into());
    }
    buf.pop();
    Ok(Some(buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const OID40: &str = "0123456789abcdef0123456789abcdef01234567";
    const OID64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn batch_protocol_parses_blobs_missing_submodules_empty_and_sha256() -> Result<(), String> {
        let mut wire = Vec::new();
        wire.extend_from_slice(format!("{OID40} blob 5\nhello\n").as_bytes());
        wire.extend_from_slice(format!("{OID64} blob 4\nab\x00c\n").as_bytes());
        wire.extend_from_slice(b":0:deleted missing missing\n");
        wire.extend_from_slice(format!("{OID40} submodule\n").as_bytes());
        wire.extend_from_slice(format!("{OID40} blob 0\n\n").as_bytes());

        let paths = ["a.dat", "b.png", "deleted missing", "sub", "empty.dat"];
        let res = read_batch_responses(Cursor::new(wire), &paths)?;
        assert_eq!(res.len(), 5);
        assert!(matches!(
            res.first(),
            Some(BlobInspection::DisguisedText(b)) if b.as_slice() == b"hello".as_slice()
        ));
        assert!(matches!(res.get(1), Some(BlobInspection::GenuineBinary)));
        assert!(matches!(res.get(2), Some(BlobInspection::GenuineBinary)));
        assert!(matches!(res.get(3), Some(BlobInspection::GenuineBinary)));
        assert!(matches!(res.get(4), Some(BlobInspection::DisguisedText(b)) if b.is_empty()));
        Ok(())
    }

    #[test]
    fn batch_protocol_fails_closed_on_eof_desync_non_blob_and_oversized() {
        let truncated_blob = format!("{OID40} blob 10\nshort");
        assert!(read_batch_responses(Cursor::new(truncated_blob), &["x"]).is_err());

        let bad_nl = format!("{OID40} blob 3\nabcX");
        assert!(read_batch_responses(Cursor::new(bad_nl), &["x"]).is_err());

        let extra_out = format!("{OID40} blob 1\na\n{OID40} blob 1\nb\n");
        assert!(read_batch_responses(Cursor::new(extra_out), &["x"]).is_err());

        let tree_obj = format!("{OID40} tree 0\n\n");
        assert!(read_batch_responses(Cursor::new(tree_obj), &["x"]).is_err());

        let missing_eof: &[u8] = b"";
        assert!(read_batch_responses(Cursor::new(missing_eof), &["x"]).is_err());

        let oversized_4mb_header = format!("{OID40} blob {}\n", 4 * 1024 * 1024);
        let err_4mb = read_batch_responses(Cursor::new(oversized_4mb_header), &["big.png"]);
        assert!(matches!(
            err_4mb.as_ref(),
            Err(msg) if msg.contains("exceeds 2 MiB check limit")
        ));

        let oversized_plus_one = format!("{OID40} blob {}\n", MAX_BINARY_BLOB_INSPECT_BYTES + 1);
        assert!(read_batch_responses(Cursor::new(oversized_plus_one), &["big.dat"]).is_err());

        let mut exact = format!("{OID40} blob {}\n", MAX_BINARY_BLOB_INSPECT_BYTES).into_bytes();
        let exact_prefix = exact.len();
        exact.resize(exact_prefix + MAX_BINARY_BLOB_INSPECT_BYTES, b'a');
        exact.push(b'\n');
        let ok = read_batch_responses(Cursor::new(exact), &["exact.dat"]);
        assert!(matches!(
            ok.as_deref(),
            Ok([BlobInspection::DisguisedText(b)]) if b.len() == MAX_BINARY_BLOB_INSPECT_BYTES
        ));

        let mut exact_bin =
            format!("{OID40} blob {}\n", MAX_BINARY_BLOB_INSPECT_BYTES).into_bytes();
        exact_bin.extend_from_slice(b"\x89PNG\r\n\x1a\n\x00");
        let bin_prefix = exact_bin.len();
        exact_bin.resize(bin_prefix + MAX_BINARY_BLOB_INSPECT_BYTES - 9, b'z');
        exact_bin.push(b'\n');
        let ok_bin = read_batch_responses(Cursor::new(exact_bin), &["exact.png"]);
        assert!(matches!(ok_bin.as_deref(), Ok([BlobInspection::GenuineBinary])));
    }
}

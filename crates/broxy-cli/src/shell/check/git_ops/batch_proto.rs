//! Read a single complete blob for the object selected by the same diff.
//! Only an explicit deletion in that diff may skip object inspection.
use super::{
    BlobInspection, MAX_BINARY_BLOB_INSPECT_BYTES, inspect_reader_bounded, oversized_blob_err,
};
use std::io::{BufRead, Read};

const MAX_HEADER_BYTES: usize = 128;

pub(super) fn read_response(
    reader: &mut impl BufRead,
    oid: &str,
    path: &str,
) -> Result<BlobInspection, String> {
    let line = read_line_bounded(reader, MAX_HEADER_BYTES)?
        .ok_or_else(|| format!("no Git object for `{path}`"))?;
    let header = std::str::from_utf8(&line).map_err(|_| "invalid Git object header")?;
    let size = header
        .strip_prefix(oid)
        .and_then(|rest| rest.strip_prefix(" blob "))
        .filter(|digits| digits.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|digits| digits.parse::<u64>().ok())
        .ok_or_else(|| format!("missing or unexpected Git blob for `{path}`"))?;
    let max = u64::try_from(MAX_BINARY_BLOB_INSPECT_BYTES).map_err(|_| "blob limit overflow")?;
    if size > max {
        return Err(oversized_blob_err(path));
    }
    let mut body = reader.by_ref().take(size);
    let item = inspect_reader_bounded(&mut body, path)?;
    if body.limit() != 0 {
        return Err(format!("truncated Git blob for `{path}`"));
    }
    consume_batch_newline(reader, path)?;
    Ok(item)
}

pub(super) fn finish(mut reader: impl BufRead) -> Result<(), String> {
    if read_line_bounded(&mut reader, MAX_HEADER_BYTES)?.is_some() {
        return Err("unexpected trailing output from git cat-file --batch".into());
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

fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_len: usize,
) -> Result<Option<Vec<u8>>, String> {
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

    fn read_batch_responses(
        mut reader: impl BufRead,
        paths: &[&str],
    ) -> Result<Vec<BlobInspection>, String> {
        let mut out = Vec::new();
        for path in paths {
            let expected = if *path == "b.png" {
                "b".repeat(64)
            } else {
                "a".repeat(40)
            };
            out.push(read_response(&mut reader, &expected, path)?);
        }
        finish(reader)?;
        Ok(out)
    }

    #[test]
    fn batch_protocol_parses_blobs_empty_and_sha256() -> Result<(), String> {
        let oid40 = "a".repeat(40);
        let oid64 = "b".repeat(64);
        let mut wire = Vec::new();
        wire.extend_from_slice(format!("{oid40} blob 5\nhello\n").as_bytes());
        wire.extend_from_slice(format!("{oid64} blob 4\nab\x00c\n").as_bytes());
        wire.extend_from_slice(format!("{oid40} blob 0\n\n").as_bytes());

        let paths = ["a.dat", "b.png", "empty.dat"];
        let res = read_batch_responses(Cursor::new(wire), &paths)?;
        assert_eq!(res.len(), 3);
        assert!(matches!(
            res.first(),
            Some(BlobInspection::DisguisedText(b)) if b.as_slice() == b"hello".as_slice()
        ));
        assert!(matches!(res.get(1), Some(BlobInspection::GenuineBinary)));
        assert!(matches!(res.get(2), Some(BlobInspection::DisguisedText(b)) if b.is_empty()));
        Ok(())
    }

    #[test]
    fn batch_protocol_fails_closed_on_eof_desync_non_blob_and_oversized() {
        let oid40 = "a".repeat(40);
        let oid64 = "b".repeat(64);
        for bad in [
            format!("{oid40} missing\n"),
            format!("{oid40} submodule\n"),
            format!("{oid64} blob 0\n\n"),
            format!("{oid40} blob +0\n\n"),
        ] {
            assert!(read_batch_responses(Cursor::new(bad), &["x"]).is_err());
        }
        let truncated_blob = format!("{oid40} blob 10\nshort");
        assert!(read_batch_responses(Cursor::new(truncated_blob), &["x"]).is_err());

        let bad_nl = format!("{oid40} blob 3\nabcX");
        assert!(read_batch_responses(Cursor::new(bad_nl), &["x"]).is_err());

        let extra_out = format!("{oid40} blob 1\na\n{oid40} blob 1\nb\n");
        assert!(read_batch_responses(Cursor::new(extra_out), &["x"]).is_err());

        let tree_obj = format!("{oid40} tree 0\n\n");
        assert!(read_batch_responses(Cursor::new(tree_obj), &["x"]).is_err());

        let missing_eof: &[u8] = b"";
        assert!(read_batch_responses(Cursor::new(missing_eof), &["x"]).is_err());

        let oversized_4mb_header = format!("{oid40} blob {}\n", 4 * 1024 * 1024);
        let err_4mb = read_batch_responses(Cursor::new(oversized_4mb_header), &["big.png"]);
        assert!(matches!(
            err_4mb.as_ref(),
            Err(msg) if msg.contains("exceeds 2 MiB check limit")
        ));

        let oversized_plus_one = format!("{oid40} blob {}\n", MAX_BINARY_BLOB_INSPECT_BYTES + 1);
        assert!(read_batch_responses(Cursor::new(oversized_plus_one), &["big.dat"]).is_err());

        let mut exact = format!("{oid40} blob {}\n", MAX_BINARY_BLOB_INSPECT_BYTES).into_bytes();
        let exact_prefix = exact.len();
        exact.resize(exact_prefix + MAX_BINARY_BLOB_INSPECT_BYTES, b'a');
        exact.push(b'\n');
        let ok = read_batch_responses(Cursor::new(exact), &["exact.dat"]);
        assert!(matches!(
            ok.as_deref(),
            Ok([BlobInspection::DisguisedText(b)]) if b.len() == MAX_BINARY_BLOB_INSPECT_BYTES
        ));

        let mut exact_bin =
            format!("{oid40} blob {}\n", MAX_BINARY_BLOB_INSPECT_BYTES).into_bytes();
        exact_bin.extend_from_slice(b"\x89PNG\r\n\x1a\n\x00");
        let bin_prefix = exact_bin.len();
        exact_bin.resize(bin_prefix + MAX_BINARY_BLOB_INSPECT_BYTES - 9, b'z');
        exact_bin.push(b'\n');
        let ok_bin = read_batch_responses(Cursor::new(exact_bin), &["exact.png"]);
        assert!(matches!(
            ok_bin.as_deref(),
            Ok([BlobInspection::GenuineBinary])
        ));
    }
}

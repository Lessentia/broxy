//! File verification, comparison, and bounded input adapters.

use std::io;
use std::path::Path;

use super::entry::{io_error, open_read_nonblocking, unsupported};
pub use super::file_diff::diff_files;
use super::stream::copy_sha256;
pub use super::stream::read_bounded;
use crate::domain::compare::{decode_sha256_hex, verify_sha256_digest};
use crate::{HashVerdict, OpsError};

/// Reads `path` and verifies its SHA-256 digest against `expected_hex`.
/// Opens with `O_NONBLOCK` and checks file type so FIFOs/devices fail fast without blocking.
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<HashVerdict, OpsError> {
    let file = open_read_nonblocking(path)?;
    let meta = file.metadata().map_err(|e| io_error(path, e))?;
    if !meta.is_file() {
        return Err(io_error(path, unsupported(meta.file_type())));
    }
    let digest = copy_sha256(file, io::sink()).map_err(|e| io_error(path, e))?;
    Ok(verify_sha256_digest(
        digest,
        decode_sha256_hex(expected_hex)?,
    ))
}

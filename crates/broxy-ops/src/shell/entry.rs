//! Unix directory-entry operations shared by target, blob and manifest I/O.
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, ErrorKind};
use std::mem::DropGuard;
use std::os::unix::fs::{
    DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink,
};
use std::path::Path;

use super::tx::random_hex_nonce;
use crate::OpsError;

pub(super) enum Entry {
    Absent,
    Regular(Metadata),
    Link,
}

/// Distinguishes atomic publish failure before rename (destination untouched) from
/// post-rename parent-directory sync failure (destination already visible on disk).
pub(super) enum PublishError {
    BeforePublish(OpsError),
    AfterPublishSync(OpsError),
}

impl PublishError {
    pub(super) fn into_ops_error(self) -> OpsError {
        match self {
            Self::BeforePublish(err) | Self::AfterPublishSync(err) => err,
        }
    }
}

pub(super) fn io_error(path: &Path, cause: impl std::fmt::Display) -> OpsError {
    OpsError::Io {
        path: path.display().to_string(),
        message: cause.to_string(),
    }
}

/// lstat: permission and traversal errors must never be interpreted as absence.
pub(super) fn inspect(path: &Path) -> Result<Entry, OpsError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(Entry::Regular(m)),
        Ok(m) if m.is_symlink() => Ok(Entry::Link),
        Ok(m) => Err(io_error(path, unsupported(m.file_type()))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Entry::Absent),
        Err(e) => Err(io_error(path, e)),
    }
}

pub(super) fn unsupported(kind: fs::FileType) -> &'static str {
    if kind.is_dir() {
        "unsupported directory entry: directory"
    } else if kind.is_fifo() {
        "unsupported directory entry: FIFO"
    } else if kind.is_socket() {
        "unsupported directory entry: socket"
    } else if kind.is_char_device() {
        "unsupported directory entry: character device"
    } else if kind.is_block_device() {
        "unsupported directory entry: block device"
    } else {
        "unsupported filesystem entry"
    }
}

// (O_NOFOLLOW, O_NONBLOCK) for the supported Linux and BSD ABIs. broxy-ops has no
// direct libc dependency. Unknown ABIs fail closed before opening any file.
fn open_flags() -> io::Result<(i32, i32)> {
    if cfg!(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    )) {
        Ok((0x100, 0x4))
    } else if cfg!(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    )) {
        Ok((0x20000, 0x800))
    } else if cfg!(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    )) {
        Ok((0x8000, 0x800))
    } else {
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "no verified O_NOFOLLOW/O_NONBLOCK for this ABI",
        ))
    }
}

pub(super) fn guarded_open(path: &Path, options: &mut OpenOptions) -> Result<File, OpsError> {
    let (nofollow, nonblock) = open_flags().map_err(|e| io_error(path, e))?;
    options
        .custom_flags(nofollow | nonblock)
        .open(path)
        .map_err(|e| io_error(path, e))
}

/// Comparisons follow symlinks, but opening a FIFO must not block before fstat.
pub(super) fn open_read_nonblocking(path: &Path) -> Result<File, OpsError> {
    let (_, nonblock) = open_flags().map_err(|e| io_error(path, e))?;
    OpenOptions::new()
        .read(true)
        .custom_flags(nonblock)
        .open(path)
        .map_err(|e| io_error(path, e))
}

/// O_NOFOLLOW rejects a racing symlink; O_NONBLOCK prevents a racing FIFO
/// from parking the caller. Check the opened descriptor before reading it.
pub(super) fn open_regular(path: &Path, observed: &Metadata) -> Result<(File, u32), OpsError> {
    let file = guarded_open(path, OpenOptions::new().read(true))?;
    let m = file.metadata().map_err(|e| io_error(path, e))?;
    if !m.is_file() || (observed.dev(), observed.ino()) != (m.dev(), m.ino()) {
        return Err(io_error(path, "directory entry changed during open"));
    }
    Ok((file, m.mode() & 0o7777))
}

/// Opens with `O_NONBLOCK` and checks the opened descriptor via `fstat` so a FIFO
/// or symlink-to-FIFO fails fast instead of blocking, while symlinks to directories work.
pub(super) fn sync_dir(dir: &Path) -> Result<(), OpsError> {
    let target = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let dir_file = open_read_nonblocking(target)?;
    let meta = dir_file.metadata().map_err(|e| io_error(target, e))?;
    if !meta.is_dir() {
        let msg = if meta.is_file() {
            "not a directory"
        } else {
            unsupported(meta.file_type())
        };
        return Err(io_error(target, msg));
    }
    dir_file.sync_all().map_err(|e| io_error(target, e))
}

pub(super) fn create_dir_all_synced(dir: &Path) -> Result<(), OpsError> {
    create_dir_all_synced_with(dir, |p| fs::create_dir(p))
}

pub(super) fn create_dir_all_synced_mode(dir: &Path, mode: u32) -> Result<(), OpsError> {
    create_dir_all_synced_with(dir, |p| DirBuilder::new().mode(mode).create(p))
}

fn create_dir_all_synced_with(
    dir: &Path,
    create_one: impl Fn(&Path) -> io::Result<()>,
) -> Result<(), OpsError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut cur = dir;
    while !cur.as_os_str().is_empty() && !cur.exists() {
        missing.push(cur.to_path_buf());
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent,
            _ => break,
        }
    }
    for folder in missing.into_iter().rev() {
        match create_one(&folder) {
            Ok(()) => {
                sync_dir(&folder)?;
                if let Some(parent) = folder.parent() {
                    sync_dir(parent)?;
                }
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
            Err(e) => return Err(io_error(&folder, e)),
        }
    }
    Ok(())
}

pub(super) fn remove(path: &Path, current: Entry) -> Result<bool, OpsError> {
    if matches!(current, Entry::Absent) {
        return Ok(false);
    }
    match fs::remove_file(path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                sync_dir(parent)?;
            }
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_error(path, e)),
    }
}

/// Both publication paths create an exclusive name in the destination's
/// directory. Only the successful creator owns its cleanup and rename.
fn publish_with_sync<T, R>(
    target: &Path,
    create: impl FnOnce(&Path) -> io::Result<T>,
    prepare: impl FnOnce(T) -> Result<R, OpsError>,
    sync_parent: impl FnOnce(&Path) -> Result<(), OpsError>,
) -> Result<R, PublishError> {
    let parent = target
        .parent()
        .ok_or_else(|| PublishError::BeforePublish(io_error(target, "missing parent")))?;
    create_dir_all_synced(parent).map_err(PublishError::BeforePublish)?;
    let tmp = parent.join(format!(
        ".broxy_tmp_{}",
        random_hex_nonce().map_err(PublishError::BeforePublish)?
    ));
    let staged = create(&tmp).map_err(|e| PublishError::BeforePublish(io_error(&tmp, e)))?;
    let cleanup = DropGuard::new(tmp.as_path(), |p| {
        let _removed = fs::remove_file(p);
    });
    let result = prepare(staged).map_err(PublishError::BeforePublish)?;
    fs::rename(&tmp, target).map_err(|e| PublishError::BeforePublish(io_error(target, e)))?;
    DropGuard::dismiss(cleanup);
    sync_parent(parent).map_err(PublishError::AfterPublishSync)?;
    Ok(result)
}

pub(super) fn write_atomic_with_sync<R>(
    target: &Path,
    mode: u32,
    write: impl FnOnce(&mut File) -> Result<R, OpsError>,
    sync_parent: impl FnOnce(&Path) -> Result<(), OpsError>,
) -> Result<R, PublishError> {
    publish_with_sync(
        target,
        |p| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(p)
        },
        |mut file| {
            let result = write(&mut file)?;
            file.set_permissions(fs::Permissions::from_mode(mode))
                .map_err(|e| io_error(target, e))?;
            file.sync_all().map_err(|e| io_error(target, e))?;
            Ok(result)
        },
        sync_parent,
    )
}

pub(super) fn write_atomic<R>(
    target: &Path,
    mode: u32,
    write: impl FnOnce(&mut File) -> Result<R, OpsError>,
) -> Result<R, OpsError> {
    write_atomic_with_sync(target, mode, write, sync_dir).map_err(PublishError::into_ops_error)
}

pub(super) fn link_atomic(path: &Path, target: &Path) -> Result<(), OpsError> {
    publish_with_sync(path, |p| symlink(target, p), Ok, sync_dir)
        .map_err(PublishError::into_ops_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::mem::DropGuard;

    #[test]
    fn regular_open_refuses_a_link_even_to_the_observed_inode()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(broxy_vault::SessionId::mint()?.as_str());
        fs::create_dir(&root)?;
        let root = DropGuard::new(root, |p| fs::remove_dir_all(p).expect("remove fixture"));
        let path = root.join("entry");
        let saved = root.join("saved");
        fs::write(&path, b"original")?;
        let observed = fs::symlink_metadata(&path)?;
        fs::rename(&path, &saved)?;
        symlink(&saved, &path)?;
        assert!(open_regular(&path, &observed).is_err());
        let (mut file, _) = open_regular(&saved, &observed)?;
        let mut bytes = [0; 8];
        file.read_exact(&mut bytes)?;
        assert_eq!(&bytes, b"original");
        Ok(())
    }
}

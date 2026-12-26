//! Track 6A regression tests for Item 6 in `broxy-ops`:
//! - `verify_file_sha256` opens with `O_NONBLOCK` + node-type check for fast error on FIFO.
//! - Snapshot/rollback durability preserves regular files, symlinks, and absent paths.

use broxy_ops::{FsNodeState, OpsError, TxStore, verify_file_sha256};
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

type TestResult = Result<(), Box<dyn Error>>;

fn temp_dir(prefix: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!(
        "{prefix}-{}",
        broxy_vault::SessionId::mint()?.as_str()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn item6_verify_file_sha256_fails_fast_on_fifo_and_dir() -> TestResult {
    let root = temp_dir("broxy-ops-fifo")?;
    let fifo = root.join("pipe.fifo");
    let status = Command::new("mkfifo").arg(&fifo).status()?;
    assert!(status.success(), "mkfifo failed");

    let expected = "0".repeat(64);
    let fifo_bg = fifo.clone();
    let expected_bg = expected.clone();
    let (tx, rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        let res = verify_file_sha256(&fifo_bg, &expected_bg);
        let _ = tx.send(res);
    });

    let outcome = rx.recv_timeout(Duration::from_secs(2));
    if outcome.is_err() {
        // Unblock a hung blocking-open worker before failing the test cleanly.
        let _ = OpenOptions::new()
            .write(true)
            .custom_flags(0x800)
            .open(&fifo);
        let _ = worker.join();
        let _ = fs::remove_dir_all(&root);
        return Err("verify_file_sha256 blocked on FIFO instead of failing fast".into());
    }
    let _ = worker.join();
    let res = outcome?;
    assert!(
        matches!(res, Err(OpsError::Io { ref message, .. }) if message.contains("FIFO")),
        "expected fast FIFO OpsError::Io, got {res:?}"
    );

    // Also fails cleanly on directory.
    let dir_res = verify_file_sha256(&root, &expected);
    assert!(
        matches!(dir_res, Err(OpsError::Io { ref message, .. }) if message.contains("directory")),
        "expected directory OpsError::Io, got {dir_res:?}"
    );

    // Regular file still verifies normally (including via symlink).
    let regular = root.join("regular.txt");
    let link = root.join("link.txt");
    fs::write(&regular, b"hello")?;
    symlink(&regular, &link)?;
    let sha = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
    assert!(matches!(
        verify_file_sha256(&regular, sha)?,
        broxy_ops::HashVerdict::Match { .. }
    ));
    assert!(matches!(
        verify_file_sha256(&link, sha)?,
        broxy_ops::HashVerdict::Match { .. }
    ));

    fs::remove_dir_all(&root)?;
    Ok(())
}

#[test]
fn item6_snapshot_and_rollback_handle_regular_symlink_and_absent_with_durability() -> TestResult {
    let root = temp_dir("broxy-ops-durable")?;
    let store = TxStore::new(root.join("tx"));

    // 1. Regular file snapshot + modify + rollback.
    let file = root.join("config.toml");
    fs::write(&file, b"original-bytes")?;
    let meta = store.snapshot(&file)?;
    fs::write(&file, b"modified-bytes")?;
    let rb = store.rollback_id(&meta.tx_id)?;
    assert_eq!(rb.restored_bytes, b"original-bytes".len());
    assert!(!rb.deleted_new_file);
    assert!(matches!(rb.node_state(), FsNodeState::RegularFile { .. }));
    assert_eq!(fs::read(&file)?, b"original-bytes");

    // 2. Absent file snapshot + create + rollback removes it cleanly.
    let absent = root.join("new.txt");
    let meta_absent = store.snapshot(&absent)?;
    fs::write(&absent, b"created")?;
    let rb_absent = store.rollback_id(&meta_absent.tx_id)?;
    assert!(rb_absent.deleted_new_file);
    assert!(matches!(rb_absent.node_state(), FsNodeState::Absent));
    assert!(!absent.exists());

    // 3. Symlink snapshot + replace + rollback restores link target.
    let sym = root.join("current");
    symlink(&file, &sym)?;
    let meta_sym = store.snapshot(&sym)?;
    fs::remove_file(&sym)?;
    fs::write(&sym, b"regular-replacement")?;
    let rb_sym = store.rollback_id(&meta_sym.tx_id)?;
    assert!(matches!(rb_sym.node_state(), FsNodeState::Symlink { .. }));
    assert_eq!(fs::read_link(&sym)?, file);

    fs::remove_dir_all(&root)?;
    Ok(())
}

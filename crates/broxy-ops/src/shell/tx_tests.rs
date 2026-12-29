use super::*;
use std::os::unix::fs::PermissionsExt;

type UnitResult = Result<(), Box<dyn std::error::Error>>;

fn fresh_root(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "broxy-ops-{tag}-{}",
        broxy_vault::SessionId::mint()?.as_str()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn post_rename_manifest_sync_failure_preserves_blob_for_rollback() -> UnitResult {
    let root = fresh_root("post-rename")?;
    let store_dir = root.join("tx");
    let store = TxStore::new(store_dir.clone());
    let file = root.join("target.txt");
    fs::write(&file, b"original-payload-bytes")?;

    let err = store
        .snapshot_with_manifest_sync(&file, |parent| {
            Err(io_error(parent, "simulated post-rename sync_dir failure"))
        })
        .expect_err("expected post-rename sync_dir error");
    assert!(
        matches!(err, OpsError::Io { .. }),
        "unexpected error: {err:?}"
    );

    // Published manifest already references the snapshot; its blob must remain intact.
    let history = store.list()?;
    assert_eq!(history.len(), 1);
    let FsNodeState::RegularFile { blob_name, .. } = history[0].node_state() else {
        return Err("expected regular file snapshot record".into());
    };
    assert!(
        store_dir.join(&blob_name).is_file(),
        "blob was deleted despite published manifest"
    );

    // Subsequent rollback recovers the exact original file contents.
    fs::write(&file, b"mutated-after-sync-error")?;
    let restored = store.rollback_latest()?;
    assert_eq!(restored.restored_bytes, b"original-payload-bytes".len());
    assert_eq!(fs::read(&file)?, b"original-payload-bytes");

    fs::remove_dir_all(&root)?;
    Ok(())
}

#[test]
fn pre_publish_failure_and_nested_store_chains_preserve_invariants() -> UnitResult {
    let root = fresh_root("pre-publish")?;
    let store_dir = root.join("tx");
    super::super::store::create_store(&store_dir)?;
    let file = root.join("target.txt");
    fs::write(&file, b"before-failure")?;

    // Failure before rename returns BeforePublish and leaves destination absent.
    let err = entry::write_atomic_with_sync(
        &store_dir.join("probe.out"),
        0o600,
        |_| Err::<(), _>(io_error(&store_dir, "simulated pre-publish failure")),
        entry::sync_dir,
    )
    .expect_err("expected BeforePublish");
    assert!(matches!(err, entry::PublishError::BeforePublish(_)));
    assert!(!store_dir.join("probe.out").exists());

    // Normal snapshot into a multi-level non-existent store path creates 0700 chain and restores cleanly.
    let deep_store = root.join("nested/level1/level2/tx");
    let deep_tx = TxStore::new(deep_store.clone());
    let meta = deep_tx.snapshot(&file)?;
    for dir in [
        root.join("nested"),
        root.join("nested/level1"),
        root.join("nested/level1/level2"),
        deep_store.clone(),
    ] {
        let mode = fs::symlink_metadata(&dir)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "expected 0700 on {}", dir.display());
    }
    fs::write(&file, b"overwritten")?;
    let rb = deep_tx.rollback_id(&meta.tx_id)?;
    assert_eq!(rb.restored_bytes, b"before-failure".len());
    assert_eq!(fs::read(&file)?, b"before-failure");

    // Resolver multi-level XDG_STATE_HOME chain also succeeds with 0700 private directories.
    let work = root.join("work");
    fs::create_dir_all(&work)?;
    let state_base = root.join("state_a/state_b");
    let loc = crate::TxStoreResolver::resolve_with(&work, None, Some(&state_base), None, &root)?;
    assert_eq!(loc.source, crate::StoreSource::PrivateState);
    assert_eq!(
        fs::symlink_metadata(&loc.path)?.permissions().mode() & 0o777,
        0o700
    );

    fs::remove_dir_all(&root)?;
    Ok(())
}

#[test]
fn sync_dir_and_create_store_fail_fast_on_fifo_and_preserve_dir_symlinks() -> UnitResult {
    use std::os::unix::fs::{OpenOptionsExt, symlink};
    use std::process::Command;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    let root = fresh_root("sync-fifo")?;
    let fifo = root.join("store.fifo");
    let status = Command::new("mkfifo").arg(&fifo).status()?;
    assert!(status.success(), "mkfifo failed");
    let fifo_link = root.join("store_link.fifo");
    symlink(&fifo, &fifo_link)?;
    let target = root.join("payload.txt");
    fs::write(&target, b"data")?;

    let run_bounded = |op: Box<dyn FnOnce() -> Result<(), OpsError> + Send>| -> Result<Result<(), OpsError>, Box<dyn std::error::Error>> {
        let (tx, rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let _ = tx.send(op());
        });
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(res) => {
                let _ = worker.join();
                Ok(res)
            }
            Err(_) => {
                let _ = OpenOptions::new().write(true).custom_flags(0x800).open(&fifo);
                let _ = worker.join();
                Err("sync_dir / create_store blocked on FIFO".into())
            }
        }
    };

    for bad_store in [fifo.clone(), fifo_link.clone()] {
        let t_copy = target.clone();
        let snap_res = run_bounded(Box::new(move || {
            TxStore::new(bad_store).snapshot(&t_copy).map(|_| ())
        }))?;
        assert!(
            matches!(snap_res, Err(OpsError::Io { ref message, .. }) if message.contains("FIFO")),
            "expected fast FIFO rejection from TxStore::snapshot, got {snap_res:?}"
        );
    }

    let fifo_direct = fifo.clone();
    let sync_res = run_bounded(Box::new(move || entry::sync_dir(&fifo_direct)))?;
    assert!(
        matches!(sync_res, Err(OpsError::Io { ref message, .. }) if message.contains("FIFO")),
        "expected fast FIFO rejection from sync_dir, got {sync_res:?}"
    );

    // Symlink to a real directory continues to work under existing symlink policy.
    let real_dir = root.join("real_dir");
    fs::create_dir(&real_dir)?;
    let dir_link = root.join("dir_link");
    symlink(&real_dir, &dir_link)?;
    entry::sync_dir(&dir_link)?;

    fs::remove_dir_all(&root)?;
    Ok(())
}

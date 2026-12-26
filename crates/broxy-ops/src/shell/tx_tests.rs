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
    assert!(matches!(err, OpsError::Io { .. }), "unexpected error: {err:?}");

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

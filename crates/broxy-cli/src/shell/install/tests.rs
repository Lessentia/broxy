use super::*;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;

fn journal_in(dir: &Path) -> Outcome<Journal> {
    Ok(Journal {
        path: dir.join(RECEIPT),
        lock: File::open(dir)?,
    })
}

#[test]
fn uninstall_recovers_on_both_sides_of_file_publication() -> Outcome {
    for published in [false, true] {
        let root = tempfile::tempdir()?;
        let target = Target::new(Some(root.path()))?;
        let config = Path::new("/etc/broxy");
        let dir = target.path(config)?;
        fs::create_dir_all(&dir)?;
        let journal = journal_in(&dir)?;
        let file = config.join("env.sh");
        let bytes = b"fixture";
        let plan = Layout {
            level: Level::User,
            config: config.into(),
            ca: config.join("ca"),
            files: vec![],
            trust: None,
        };
        let mut receipt = Receipt {
            ca: plan.ca.clone(),
            ..Default::default()
        };
        let mut temp = target.prepare_publication(&journal, &mut receipt, &file, bytes, 0o600)?;
        let disk = read_receipt(&journal.path)?.ok_or("missing receipt")?;
        assert_eq!(disk.phase, Phase::Pending);
        assert_eq!(
            disk.files.get(&file).ok_or("missing recorded file")?.digest,
            sha256_hex(bytes)
        );
        assert!(!target.path(&file)?.try_exists()?);
        if published {
            target.commit(temp, &target.path(&file)?, bytes, 0o600, None)?;
        } else {
            temp.file.write_all(b"partial staging bytes")?;
        }
        uninstall(&target, &plan, &journal, disk)?;
        assert!(dir.read_dir()?.next().is_none());
    }
    Ok(())
}

#[test]
fn v01_receipts_remain_readable_and_competing_publishers_keep_their_file() -> Outcome {
    for (old, expected) in [(false, Phase::Pending), (true, Phase::Complete)] {
        let wire = serde_json::json!({"files": {}, "directories": [], "ca": "/ca",
            "account": false, "activation":"Files", "complete": old});
        let receipt: Receipt = serde_json::from_value(wire)?;
        assert_eq!(receipt.phase, expected);
        assert_eq!(
            serde_json::to_value(receipt)?
                .get("complete")
                .and_then(serde_json::Value::as_bool),
            Some(old),
            "serialized receipt complete flag must match phase"
        );
    }
    let tmp = tempfile::tempdir()?;
    let target = Target::new(Some(tmp.path()))?;
    let journal = journal_in(tmp.path())?;
    let file = Path::new("/competing");
    let mut receipt = Receipt::default();
    let staged = target.prepare_publication(&journal, &mut receipt, file, b"same bytes", 0o600)?;
    let dest = target.path(file)?;
    fs::write(&dest, b"same bytes")?;
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o600))?;
    assert!(
        target
            .commit(staged, &dest, b"same bytes", 0o600, None)
            .is_err()
    );
    assert!(verify(&target, &receipt).is_err());
    let removable = verify_for_uninstall(&target, &receipt)
        .map_err(|e| format!("verify_for_uninstall failed: {e}"))?;
    assert!(
        !removable.contains_key(file),
        "competing publisher file must never be scheduled for deletion"
    );
    assert_eq!(fs::read(target.path(file)?)?, b"same bytes");
    Ok(())
}

#[test]
fn verify_rejects_incomplete_or_staged_receipt() -> Outcome {
    let tmp = tempfile::tempdir()?;
    let target = Target::new(Some(tmp.path()))?;
    let mut receipt = Receipt {
        phase: Phase::Applied,
        ..Default::default()
    };
    assert!(
        verify(&target, &receipt).is_err(),
        "applied phase must fail verify"
    );
    receipt.phase = Phase::Complete;
    receipt.ca_stage = Some(Scratch::reserved(
        PathBuf::from("/ca-stage"),
        0,
        ScratchKind::CaDir,
    ));
    assert!(
        verify(&target, &receipt).is_err(),
        "ca_stage present must fail verify"
    );
    receipt.ca_stage = None;
    receipt.pending = Some(Publication {
        file: PathBuf::from("/env.sh"),
        scratch: Scratch::reserved(PathBuf::from("/stage"), 0, ScratchKind::File),
    });
    assert!(
        verify(&target, &receipt).is_err(),
        "pending publication must fail verify"
    );
    receipt.pending = None;
    verify(&target, &receipt)
}

#[test]
fn uninstall_recovers_read_only_reservation_and_preserves_foreign_pending() -> Outcome {
    let tmp = tempfile::tempdir()?;
    let target = Target::new(Some(tmp.path()))?;
    let logical = Path::new("/.broxy-install-stage-test");
    let stage = target.path(logical)?;
    let uid = crate::shell::effective_uid();
    let scratch: Scratch = serde_json::from_value(serde_json::json!({"path":logical,"uid":uid}))?;
    fs::write(&stage, [])?;
    fs::set_permissions(&stage, fs::Permissions::from_mode(0o400))?;
    scratch.cleanup(&target, ScratchKind::File)?;
    assert!(!stage.try_exists()?);
    fs::create_dir(&stage)?;
    scratch.cleanup(&target, ScratchKind::File)?;
    assert!(stage.is_dir());
    fs::write(stage.join(KEY), b"existing key")?;
    fs::write(stage.join("foreign"), b"foreign")?;
    scratch.cleanup(&target, ScratchKind::CaDir)?;
    assert_eq!(fs::read(stage.join(KEY))?, b"existing key");
    let pending = tmp.path().join(RECEIPT_PENDING);
    fs::write(&pending, b"other program")?;
    target.cleanup_pending_receipt(tmp.path(), None)?;
    let journal = journal_in(tmp.path())?;
    let mut receipt = Receipt::default();
    target.save(&journal, &mut receipt)?;
    assert_eq!(fs::read(&pending)?, b"other program");
    let slot_path = tmp
        .path()
        .join(receipt.journal_slot.as_deref().ok_or("missing slot")?);
    fs::create_dir(&slot_path)?;
    assert!(target.save(&journal, &mut receipt).is_err());
    assert!(slot_path.is_dir());
    Ok(())
}

#[test]
fn verified_files_and_receipts_preserve_identical_replacements() -> Outcome {
    let tmp = tempfile::tempdir()?;
    let target = Target::new(Some(tmp.path()))?;
    let file = Path::new("/managed");
    let dest = target.path(file)?;
    let journal = journal_in(tmp.path())?;
    let mut receipt = Receipt::default();
    target.publish(&journal, &mut receipt, file, b"managed", 0o600)?;
    // v0.1 receipts have no inode. Verification must bind the observed entry.
    let legacy = receipt.files.get_mut(file).ok_or("missing entry")?;
    legacy.device = None;
    legacy.inode = None;
    let removable = verify_for_uninstall(&target, &receipt)
        .map_err(|e| format!("verify_for_uninstall failed: {e}"))?;
    for path in [&dest, &journal.path] {
        let replacement = tmp.path().join("replacement");
        fs::copy(path, &replacement)?;
        fs::rename(replacement, path)?;
    }
    assert!(
        target
            .remove_verified(&dest, removable.get(file).ok_or("missing candidate")?)
            .is_err()
    );
    assert_eq!(fs::read(&dest)?, b"managed");
    fs::remove_file(&dest)?;
    std::os::unix::fs::symlink(&journal.path, &dest)?;
    assert!(
        target
            .remove_verified(&dest, removable.get(file).ok_or("missing candidate")?)
            .is_err()
    );
    assert_eq!(fs::read_link(&dest)?, journal.path);
    let bytes = fs::read(&journal.path)?;
    assert!(target.save(&journal, &mut receipt).is_err());
    assert_eq!(fs::read(&journal.path)?, bytes);
    Ok(())
}

#[test]
fn uninstall_uses_receipt_when_unmanaged_policy_is_malformed() -> Outcome {
    let tmp = tempfile::tempdir()?;
    let target = Target::new(Some(tmp.path()))?;
    let config = Path::new("/home/broxy/.config/broxy");
    let dir = target.path(config)?;
    fs::create_dir_all(&dir)?;
    let policy = dir.join("broxy.toml");
    fs::write(&policy, b"[invalid")?;
    let journal = journal_in(&dir)?;
    let managed = config.join("env.sh");
    target.publish(
        &journal,
        &mut Receipt::default(),
        &managed,
        b"fixture",
        0o600,
    )?;
    let spec = InstallArgs {
        operation: Operation::Uninstall,
        execution: Execution::Apply,
        level: Level::User,
        root: Some(tmp.path().into()),
        ca_dir: None,
    };
    let mut terminal = crate::shell::io::ShellIo::new(Vec::new(), Vec::new());
    run(&mut terminal, &spec)?;
    assert_eq!(fs::read(policy)?, b"[invalid");
    assert!(!journal.path.try_exists()?);
    assert!(!target.path(&managed)?.try_exists()?);
    Ok(())
}

mod pending_receipt;

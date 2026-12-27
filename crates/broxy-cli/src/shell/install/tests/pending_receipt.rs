use super::*;

#[test]
fn pending_receipt_preserves_foreign_json_and_unbound_ca_preserves_foreign_files() -> Outcome {
    let tmp = tempfile::tempdir()?;
    let target = Target::new(Some(tmp.path()))?;
    let config = Path::new("/home/broxy/.config/broxy");
    let dir = target.path(config)?;
    fs::create_dir_all(&dir)?;
    let pending = dir.join(RECEIPT_PENDING);
    for payload in [b"{}".as_slice(), b"{malformed".as_slice(), b"".as_slice()] {
        fs::write(&pending, payload)?;
        target.cleanup_pending_receipt(&dir, None)?;
        assert_eq!(fs::read(&pending)?, payload);
    }
    fs::write(&pending, b"{\"broxy_receipt\":1,\"files\":{")?;
    target.cleanup_pending_receipt(&dir, None)?;
    assert!(!pending.try_exists()?);

    let run_staged = |root: &Path, op, exec, ca_dir| -> Outcome {
        let mut io = crate::shell::io::ShellIo::new(Vec::new(), Vec::new());
        run(
            &mut io,
            &InstallArgs {
                operation: op,
                execution: exec,
                level: Level::User,
                root: Some(root.into()),
                ca_dir,
            },
        )
    };
    for cut in [b"".as_slice(), &RECEIPT_PREFIX[..26]] {
        let managed_root = tempfile::tempdir()?;
        let t = Target::new(Some(managed_root.path()))?;
        let d = t.path(config)?;
        fs::create_dir_all(&d)?;
        let journal = journal_in(&d)?;
        let mut r = Receipt::default();
        t.publish(&journal, &mut r, &config.join("env.sh"), b"x", 0o600)?;
        let slot = r.journal_slot.clone().ok_or("missing journal_slot")?;
        fs::write(d.join(&slot), cut)?;
        fs::write(d.join(RECEIPT_PENDING), b"{}")?;
        run_staged(
            managed_root.path(),
            Operation::Uninstall,
            Execution::Apply,
            None,
        )?;
        assert!(!d.join(&slot).try_exists()? && !journal.path.try_exists()?);
        assert_eq!(fs::read(d.join(RECEIPT_PENDING))?, b"{}");
    }
    let bad_ver = dir.join("bad-version.json");
    fs::write(&bad_ver, br#"{"broxy_receipt":2,"files":{},"directories":[],"ca":"/ca","account":false,"activation":"Files","complete":true}"#)?;
    assert!(read_receipt(&bad_ver).is_err());
    let long_slot = format!(".broxy-install-receipt.{}.pending", "a".repeat(256));
    for slot in ["../escape", long_slot.as_str()] {
        let bad = dir.join(RECEIPT);
        fs::write(
            &bad,
            format!(
                r#"{{"broxy_receipt":1,"files":{{}},"directories":[],"ca":"/ca","account":false,"activation":"Files","journal_slot":"{slot}","complete":true}}"#
            ),
        )?;
        assert!(read_receipt(&bad).is_err());
        assert!(run_staged(tmp.path(), Operation::Install, Execution::Preview, None).is_err());
        fs::remove_file(&bad)?;
    }
    for (cut, mode, removed) in [
        (b"".as_slice(), 0o600, true),
        (b"".as_slice(), 0o400, true),
        (b"".as_slice(), 0o000, true),
        (b"".as_slice(), 0o644, false),
        (b"x".as_slice(), 0o400, false),
        (&RECEIPT_PREFIX[..26], 0o600, true),
        (RECEIPT_PREFIX, 0o600, true),
        (br#"{"broxy_receipt":1,"files":{"#, 0o600, true),
    ] {
        let first_root = tempfile::tempdir()?;
        let d = Target::new(Some(first_root.path()))?.path(config)?;
        fs::create_dir_all(&d)?;
        let slot = d.join(".broxy-install-receipt.0123456789abcdef0123456789abcdef.pending");
        fs::write(&slot, cut)?;
        fs::set_permissions(&slot, fs::Permissions::from_mode(mode))?;
        run_staged(
            first_root.path(),
            Operation::Uninstall,
            Execution::Apply,
            None,
        )?;
        assert_eq!(!slot.try_exists()?, removed);
    }
    let locked_root = tempfile::tempdir()?;
    let locked_target = Target::new(Some(locked_root.path()))?;
    let locked_dir = locked_target.path(config)?;
    fs::create_dir_all(&locked_dir)?;
    let locked_meta = fs::symlink_metadata(&locked_dir)?;
    let peer_lock = File::open(&locked_dir)?;
    peer_lock.try_lock()?;
    let mut lock_io = crate::shell::io::ShellIo::new(Vec::new(), Vec::new());
    let lock_spec = InstallArgs {
        operation: Operation::Install,
        execution: Execution::Apply,
        level: Level::User,
        root: Some(locked_root.path().into()),
        ca_dir: None,
    };
    let created_lock = vec![CreatedDir::from_existing(
        &locked_target,
        config.to_owned(),
    )?];
    assert!(
        run_locked(
            &mut lock_io,
            &lock_spec,
            &locked_target,
            &locked_dir,
            created_lock
        )
        .is_err()
    );
    let after_meta = fs::symlink_metadata(&locked_dir)?;
    assert_eq!(
        (after_meta.dev(), after_meta.ino()),
        (locked_meta.dev(), locked_meta.ino())
    );
    drop(peer_lock);
    for mode in [0o300, 0o000] {
        let r_root = tempfile::tempdir()?;
        let t = Target::new(Some(r_root.path()))?;
        let d = t.path(config)?;
        fs::create_dir_all(&d)?;
        let sub_logical = config.join("systemd");
        let sub = t.path(&sub_logical)?;
        fs::create_dir(&sub)?;
        fs::set_permissions(&sub, fs::Permissions::from_mode(mode))?;
        let mut rec = Receipt {
            ca: config.join("ca"),
            directories: BTreeSet::from([sub_logical]),
            ..Default::default()
        };
        let d_journal = journal_in(&d)?;
        t.save(&d_journal, &mut rec)?;
        run_staged(r_root.path(), Operation::Uninstall, Execution::Apply, None)?;
        assert!(!sub.try_exists()? && !d_journal.path.try_exists()?);
    }
    let unreadable = dir.join(RECEIPT_PENDING);
    fs::write(&unreadable, b"locked")?;
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000))?;
    target.save(&journal_in(&dir)?, &mut Receipt::default())?;
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600))?;
    assert_eq!(fs::read(&unreadable)?, b"locked");
    let bad_ca_root = tempfile::tempdir()?;
    assert!(
        run_staged(
            bad_ca_root.path(),
            Operation::Install,
            Execution::Apply,
            Some("relative/ca".into())
        )
        .is_err()
    );
    assert!(bad_ca_root.path().read_dir()?.next().is_none());

    // Unbound CA reservation must preserve a non-empty directory containing foreign root.pem,
    // and must remove an empty mode-0000 reserved directory cleanly.
    let uid = crate::shell::effective_uid();
    let foreign_dir_logical = config.join(".broxy-ca-foreign");
    let foreign_dir = target.path(&foreign_dir_logical)?;
    fs::create_dir(&foreign_dir)?;
    fs::write(
        foreign_dir.join(broxy_proxy::CA_CERT_FILENAME),
        b"foreign-marker",
    )?;
    let reserved_foreign = Scratch::reserved(foreign_dir_logical, uid, ScratchKind::CaDir);
    reserved_foreign.cleanup(&target, ScratchKind::CaDir)?;
    assert_eq!(
        fs::read(foreign_dir.join(broxy_proxy::CA_CERT_FILENAME))?,
        b"foreign-marker"
    );

    let empty_0000_logical = config.join(".broxy-ca-empty-0000");
    let empty_0000 = target.path(&empty_0000_logical)?;
    fs::create_dir(&empty_0000)?;
    fs::set_permissions(&empty_0000, fs::Permissions::from_mode(0o000))?;
    let reserved_empty = Scratch::reserved(empty_0000_logical, uid, ScratchKind::CaDir);
    reserved_empty.cleanup(&target, ScratchKind::CaDir)?;
    assert!(!empty_0000.try_exists()?);
    Ok(())
}

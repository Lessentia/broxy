use super::*;
use crate::shell::feedback::locks::{LockBudget, replace};
use std::os::unix::fs::symlink;

#[test]
fn uncontended_auto_lease_takes_primary_without_creating_fallback_lock()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let lease = acquire_auto_lease(tmp.path(), &[]).map_err(|_| "lease failed")?;
    assert!(matches!(lease, AutoLease::Primary(_)));
    assert_eq!(fs::read_dir(tmp.path())?.count(), 0);
    Ok(())
}

#[test]
fn auto_lease_returns_to_primary_when_fallback_stays_busy_and_primary_frees()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().to_path_buf();
    let primary = DirLock::exclusive(&dir, LockBudget::Wait)?;
    let _fallback = FallbackLock::exclusive(&dir, LockBudget::Wait)?;
    let releaser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(6));
        drop(primary);
    });
    let lease = acquire_auto_lease(&dir, &[]).map_err(|_| "expected primary return")?;
    releaser.join().map_err(|_| "releaser panicked")?;
    assert!(matches!(lease, AutoLease::Primary(_)));
    Ok(())
}

#[test]
fn stuck_dual_locks_bail_fast_while_commit_progress_extends_wait()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().to_path_buf();
    let tracked = [dir.join("active.json")];
    replace(&tracked[0], b"0")?;

    let primary = DirLock::exclusive(&dir, LockBudget::Wait)?;
    let fallback = FallbackLock::exclusive(&dir, LockBudget::Wait)?;
    let started = Instant::now();
    let stuck = acquire_auto_lease(&dir, &tracked);
    let stuck_ms = started.elapsed().as_millis();
    assert!(matches!(
        stuck,
        Err(AutoLeaseError::Exhausted(DropReason::LockTimeout))
    ));
    assert!(
        stuck_ms < 50,
        "stuck dual locks waited too long: {stuck_ms}ms"
    );

    let dir_clone = dir.clone();
    let tracked_file = tracked[0].clone();
    let mover = thread::spawn(move || -> Result<(), StorageError> {
        for step in 1u8..=5 {
            thread::sleep(Duration::from_millis(8));
            replace(&tracked_file, &[b'0' + step])?;
        }
        drop(fallback);
        Ok(())
    });
    let lease = acquire_auto_lease(&dir_clone, &tracked).map_err(|_| "progress should win")?;
    mover.join().map_err(|_| "mover panicked")??;
    drop(primary);
    assert!(matches!(lease, AutoLease::Fallback(_)));
    Ok(())
}

#[test]
fn shared_readers_on_both_locks_do_not_starve_writer_past_stall_window()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().to_path_buf();
    drop(FallbackLock::exclusive(&dir, LockBudget::Wait)?);
    let r_primary = DirLock::shared(&dir, LockBudget::Wait)?;
    let r_fallback = FallbackLock::shared_if_exists(&dir, LockBudget::Wait)?;
    let releaser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(32));
        drop(r_fallback);
        drop(r_primary);
    });
    let lease = acquire_auto_lease(&dir, &[]).map_err(|_| "reader overlap should not drop")?;
    releaser.join().map_err(|_| "releaser panicked")?;
    assert!(matches!(
        lease,
        AutoLease::Primary(_) | AutoLease::Fallback(_)
    ));
    Ok(())
}

#[test]
fn invalid_fallback_lock_preserves_store_invalid_reason_and_still_allows_primary()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().to_path_buf();
    let decoy = dir.join("decoy");
    fs::write(&decoy, b"untouched")?;
    let bad_lock = dir.join(concat!(env!("CARGO_PKG_VERSION"), "-storage1.lock"));
    symlink(&decoy, &bad_lock)?;

    // Held primary + symlink fallback lock must report StoreInvalid, never LockTimeout.
    let primary = DirLock::exclusive(&dir, LockBudget::Wait)?;
    let err = acquire_auto_lease(&dir, &[]);
    assert!(matches!(
        err,
        Err(AutoLeaseError::Exhausted(DropReason::StoreInvalid))
    ));

    // Briefly held primary + symlink fallback still succeeds once primary frees.
    let releaser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(6));
        drop(primary);
    });
    let lease = acquire_auto_lease(&dir, &[]).map_err(|_| "primary should recover")?;
    releaser.join().map_err(|_| "releaser panicked")?;
    assert!(matches!(lease, AutoLease::Primary(_)));
    assert_eq!(fs::read(&decoy)?, b"untouched");
    Ok(())
}

#[test]
fn loss_lock_bails_fast_when_stuck_and_extends_on_progress()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().to_path_buf();
    let lock_path = dir.join("losses.lock");
    let data_path = dir.join("losses.json");
    replace(&data_path, b"{}")?;

    let held = FallbackLock::exclusive_file(&lock_path, LockBudget::Wait)?;
    let started = Instant::now();
    let stuck = acquire_loss_lock(&dir, &lock_path, &data_path);
    assert!(matches!(
        stuck,
        Err(err) if err.reason == DropReason::LockTimeout
    ));
    assert!(started.elapsed().as_millis() < 40);

    let data_clone = data_path.clone();
    let mover = thread::spawn(move || -> Result<(), StorageError> {
        for step in 1u8..=4 {
            thread::sleep(Duration::from_millis(4));
            replace(&data_clone, &[b'0' + step])?;
        }
        drop(held);
        Ok(())
    });
    let acquired = acquire_loss_lock(&dir, &lock_path, &data_path)?;
    mover.join().map_err(|_| "mover panicked")??;
    drop(acquired);
    Ok(())
}

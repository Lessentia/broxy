use super::*;
use crate::shell::feedback::locks::{LockBudget, replace};
use std::{
    os::unix::fs::symlink,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::SystemTime,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

pub(super) fn with_churn<T>(
    paths: Vec<PathBuf>,
    interval: Duration,
    action: impl FnOnce() -> T,
) -> Result<(T, u128, usize), Box<dyn std::error::Error>> {
    let stop = Arc::new(AtomicBool::new(false));
    let failed = Arc::new(AtomicBool::new(false));
    let count = Arc::new(AtomicUsize::new(0));
    let (stop_bg, failed_bg, count_bg) =
        (Arc::clone(&stop), Arc::clone(&failed), Arc::clone(&count));
    let bg = thread::spawn(move || -> Result<(), StorageError> {
        while !stop_bg.load(Ordering::Relaxed) {
            for path in &paths {
                if let Err(err) = replace(path, b"synthetic") {
                    failed_bg.store(true, Ordering::Release);
                    return Err(err);
                }
            }
            count_bg.fetch_add(1, Ordering::Release);
            thread::sleep(interval);
        }
        Ok(())
    });
    while count.load(Ordering::Acquire) == 0 && !failed.load(Ordering::Acquire) && !bg.is_finished()
    {
        thread::yield_now();
    }
    if failed.load(Ordering::Acquire) || bg.is_finished() {
        stop.store(true, Ordering::Release);
        bg.join().map_err(|_| "churn panicked")??;
        return Err("churn exited before first successful round".into());
    }
    let before = count.load(Ordering::Acquire);
    let started = Instant::now();
    let outcome = action();
    let elapsed_ms = started.elapsed().as_millis();
    let updates = count.load(Ordering::Acquire).saturating_sub(before);
    stop.store(true, Ordering::Release);
    bg.join().map_err(|_| "churn panicked")??;
    Ok((outcome, elapsed_ms, updates))
}

#[test]
fn uncontended_auto_lease_takes_primary_without_creating_fallback_lock() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let lease = acquire_auto_lease(tmp.path(), &tracked_auto_paths(tmp.path()))
        .map_err(|_| "lease failed")?;
    assert!(matches!(lease, AutoLease::Primary(_)));
    assert_eq!(fs::read_dir(tmp.path())?.count(), 0);
    Ok(())
}

#[test]
fn auto_lease_returns_to_primary_when_fallback_stays_busy_and_primary_frees() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().to_path_buf();
    let primary = DirLock::exclusive(&dir, LockBudget::Wait)?;
    let _fallback = FallbackLock::exclusive(&dir, LockBudget::Wait)?;
    let releaser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(6));
        drop(primary);
    });
    let lease = acquire_auto_lease(&dir, &tracked_auto_paths(&dir))
        .map_err(|_| "expected primary return")?;
    releaser.join().map_err(|_| "releaser panicked")?;
    assert!(matches!(lease, AutoLease::Primary(_)));
    Ok(())
}

#[test]
fn stuck_dual_locks_bail_fast_while_commit_progress_extends_wait() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().to_path_buf();
    let tracked = tracked_auto_paths(&dir);
    replace(&tracked.primary[0], b"0")?;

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

    let tracked_file = tracked.primary[0].clone();
    let mover = thread::spawn(move || -> Result<(), StorageError> {
        for step in 1u8..=5 {
            thread::sleep(Duration::from_millis(8));
            replace(&tracked_file, &[b'0' + step])?;
        }
        drop(fallback);
        Ok(())
    });
    let lease = acquire_auto_lease(&dir, &tracked).map_err(|_| "progress should win")?;
    mover.join().map_err(|_| "mover panicked")??;
    drop(primary);
    assert!(matches!(lease, AutoLease::Fallback(_)));
    Ok(())
}

#[test]
fn shared_readers_on_both_locks_do_not_starve_writer_past_stall_window() -> TestResult {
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
    let lease = acquire_auto_lease(&dir, &tracked_auto_paths(&dir))
        .map_err(|_| "reader overlap should not drop")?;
    releaser.join().map_err(|_| "releaser panicked")?;
    assert!(matches!(
        lease,
        AutoLease::Primary(_) | AutoLease::Fallback(_)
    ));
    Ok(())
}

#[test]
fn invalid_fallback_lock_preserves_store_invalid_reason_and_still_allows_primary() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().to_path_buf();
    let decoy = dir.join("decoy");
    fs::write(&decoy, b"untouched")?;
    let bad_lock = dir.join(concat!(env!("CARGO_PKG_VERSION"), "-storage1.lock"));
    symlink(&decoy, &bad_lock)?;

    let primary = DirLock::exclusive(&dir, LockBudget::Wait)?;
    assert!(matches!(
        acquire_auto_lease(&dir, &tracked_auto_paths(&dir)),
        Err(AutoLeaseError::Exhausted(DropReason::StoreInvalid))
    ));
    let releaser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(6));
        drop(primary);
    });
    let lease = acquire_auto_lease(&dir, &tracked_auto_paths(&dir))
        .map_err(|_| "primary should recover")?;
    releaser.join().map_err(|_| "releaser panicked")?;
    assert!(matches!(lease, AutoLease::Primary(_)));
    assert_eq!(fs::read(&decoy)?, b"untouched");
    Ok(())
}

#[test]
fn loss_lock_bails_fast_when_stuck_and_extends_on_progress() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().to_path_buf();
    let lock_path = dir.join(concat!(env!("CARGO_PKG_VERSION"), "-losses1.lock"));
    let data_path = dir.join(concat!(env!("CARGO_PKG_VERSION"), "-losses1.json"));

    let held = FallbackLock::exclusive_file(&lock_path, LockBudget::Wait)?;
    let started = Instant::now();
    let stuck = acquire_loss_lock(&lock_path, &data_path);
    assert!(matches!(stuck, Err(err) if err.reason == DropReason::LockTimeout));
    assert!(started.elapsed().as_millis() < 40);

    // data_path does not exist yet: first creation (None -> Some) + same-size replaces extend wait.
    let data_clone = data_path.clone();
    let mover = thread::spawn(move || -> Result<(), StorageError> {
        for step in 0u8..6 {
            thread::sleep(Duration::from_millis(2));
            replace(&data_clone, &[b'0' + step, b'0'])?;
        }
        drop(held);
        Ok(())
    });
    let acquired = acquire_loss_lock(&lock_path, &data_path)?;
    mover.join().map_err(|_| "mover panicked")??;
    drop(acquired);
    Ok(())
}

#[test]
fn progress_stamp_isolates_unrelated_and_loss_churn_under_coarse_mtime() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let auto_tracked = tracked_auto_paths(dir);
    let losses_json = dir.join(concat!(env!("CARGO_PKG_VERSION"), "-losses1.json"));
    let loss_tracked = [losses_json.clone()];

    let auto_stamp = || {
        (
            capture_progress_stamp(&auto_tracked.primary),
            capture_progress_stamp(&auto_tracked.fallback),
        )
    };
    let auto_before = auto_stamp();
    let loss_before = capture_progress_stamp(&loss_tracked);

    replace(&dir.join("unrelated.data"), b"noise")?;
    replace(&losses_json, b"{}")?;
    assert_eq!(auto_stamp(), auto_before);
    let loss_created = capture_progress_stamp(&loss_tracked);
    assert_ne!(loss_created, loss_before);

    // Same-size atomic replacement under an identical pinned mtime still changes inode stamp.
    let fixed_mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    File::options()
        .write(true)
        .open(&losses_json)?
        .set_modified(fixed_mtime)?;
    let loss_pinned = capture_progress_stamp(&loss_tracked);
    replace(&losses_json, b"[]")?;
    File::options()
        .write(true)
        .open(&losses_json)?
        .set_modified(fixed_mtime)?;
    let loss_replaced = capture_progress_stamp(&loss_tracked);
    assert_ne!(loss_replaced, loss_pinned);
    assert_eq!(
        loss_replaced.files[0].map(|s| (s.len, s.mtime)),
        loss_pinned.files[0].map(|s| (s.len, s.mtime))
    );
    assert_ne!(
        loss_replaced.files[0].map(|s| s.ino),
        loss_pinned.files[0].map(|s| s.ino)
    );

    // Data-shard creation/replacement updates AUTO_WRITE stamp without affecting LOSS_WRITE stamp.
    let eff = &auto_tracked.primary[0];
    replace(eff, b"000")?;
    let auto_created = auto_stamp();
    assert_ne!(auto_created, auto_before);
    assert_eq!(capture_progress_stamp(&loss_tracked), loss_replaced);
    replace(eff, b"001")?;
    assert_ne!(auto_stamp(), auto_created);
    assert_eq!(capture_progress_stamp(&loss_tracked), loss_replaced);
    Ok(())
}

#[test]
fn stuck_auto_and_loss_locks_ignore_unrelated_same_dir_churn() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().to_path_buf();
    let tracked = tracked_auto_paths(&dir);
    let losses_lock = dir.join(concat!(env!("CARGO_PKG_VERSION"), "-losses1.lock"));
    let losses_json = dir.join(concat!(env!("CARGO_PKG_VERSION"), "-losses1.json"));
    replace(&tracked.primary[0], b"seed")?;

    let _primary = DirLock::exclusive(&dir, LockBudget::Wait)?;
    let _fallback = FallbackLock::exclusive(&dir, LockBudget::Wait)?;
    let (auto_res, auto_ms, auto_updates) = with_churn(
        vec![dir.join("unrelated.data"), losses_json.clone()],
        Duration::from_millis(2),
        || acquire_auto_lease(&dir, &tracked),
    )?;
    assert!(matches!(
        auto_res,
        Err(AutoLeaseError::Exhausted(DropReason::LockTimeout))
    ));
    assert!(auto_updates >= 1, "missing AUTO_WRITE churn");
    assert!(
        auto_ms < 50,
        "unrelated/loss churn falsely extended stuck AUTO_WRITE to {auto_ms}ms"
    );

    let _loss_held = FallbackLock::exclusive_file(&losses_lock, LockBudget::Wait)?;
    let (loss_res, loss_ms, loss_updates) = with_churn(
        vec![
            dir.join("unrelated.data"),
            tracked.primary[0].clone(),
            HEALTH_STORE.active_path(&dir),
        ],
        Duration::from_millis(1),
        || acquire_loss_lock(&losses_lock, &losses_json),
    )?;
    assert!(matches!(loss_res, Err(err) if err.reason == DropReason::LockTimeout));
    assert!(loss_updates >= 1, "missing LOSS_WRITE churn");
    assert!(
        loss_ms < 25,
        "unrelated/data churn falsely extended stuck LOSS_WRITE to {loss_ms}ms"
    );
    Ok(())
}

#[test]
fn first_creation_and_same_size_replaces_extend_auto_wait() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().to_path_buf();
    let tracked = tracked_auto_paths(&dir);

    let primary = DirLock::exclusive(&dir, LockBudget::Wait)?;
    let fallback = FallbackLock::exclusive(&dir, LockBudget::Wait)?;
    let health_file = HEALTH_STORE.active_path(&dir);
    let mover = thread::spawn(move || -> Result<(), StorageError> {
        for step in 0u8..4 {
            thread::sleep(Duration::from_millis(8));
            replace(&health_file, &[b'a' + step, b'x', b'y'])?;
        }
        drop(fallback);
        Ok(())
    });
    let lease = acquire_auto_lease(&dir, &tracked).map_err(|_| "creation progress should win")?;
    mover.join().map_err(|_| "mover panicked")??;
    drop(primary);
    assert!(matches!(lease, AutoLease::Fallback(_)));
    Ok(())
}

#[test]
fn churn_helper_surfaces_io_error_without_hanging_on_unavailable_path() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let ok_path = tmp.path().join("ok.data");
    let missing_parent = tmp.path().join("missing-subdir").join("unrelated.data");
    let ran = AtomicBool::new(false);
    let res = with_churn(
        vec![ok_path, missing_parent],
        Duration::from_millis(1),
        || {
            ran.store(true, Ordering::Relaxed);
        },
    );
    assert!(
        res.is_err(),
        "expected churn helper to surface error on unavailable path"
    );
    assert!(
        !ran.load(Ordering::Relaxed),
        "action must not run after failed churn"
    );
    Ok(())
}

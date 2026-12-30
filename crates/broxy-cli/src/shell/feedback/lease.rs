//! Progress-aware single-lock leases for automatic dual-shard writes and loss recording.
//! Never holds Level-1 (`DirLock`) and Level-2 (`FallbackLock`) simultaneously.

use super::{
    IMPACT_STORE,
    fallback::{EFFICIENCY_FALLBACK_STORE, IMPACT_FALLBACK_STORE},
    health::{FallbackLock, HEALTH_STORE},
    locks::{DirLock, DropReason, LockMode, StorageError, try_lock_once},
    store::reasons,
};
use crate::{
    domain::storage_wait::{
        CommitProgress, LockContention, ProgressWaiter, WaitBudgets, WaitPhase, WaitStep,
    },
    shell::efficiency::LEGACY_STORE,
};
use std::{
    fs::{self, File},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

pub(in crate::shell) struct AutoPaths {
    primary: [PathBuf; 4],
    fallback: [PathBuf; 5],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProgressStamp<const N: usize> {
    files: [Option<FileStamp>; N],
}

impl<const N: usize> ProgressStamp<N> {
    fn changed(&mut self, tracked: &[PathBuf; N]) -> bool {
        let next = capture_progress_stamp(tracked);
        let changed = *self != next;
        *self = next;
        changed
    }
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    fs::symlink_metadata(path).ok().map(|meta| FileStamp {
        dev: meta.dev(),
        ino: meta.ino(),
        len: meta.len(),
        mtime: (meta.mtime(), meta.mtime_nsec()),
        ctime: (meta.ctime(), meta.ctime_nsec()),
    })
}

fn capture_progress_stamp<const N: usize>(tracked_files: &[PathBuf; N]) -> ProgressStamp<N> {
    ProgressStamp {
        files: tracked_files.each_ref().map(|path| file_stamp(path)),
    }
}

fn staged_write(tracked: &[PathBuf]) -> bool {
    let Some(dir) = tracked.first().and_then(|path| path.parent()) else {
        return false;
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    // Bound the probe even with stale temporary files. Never open a candidate
    // or treat unrelated directory activity as commit progress.
    entries.take(64).flatten().any(|entry| {
        let name = entry.file_name();
        let Some((target, _)) = name
            .to_str()
            .and_then(|s| s.strip_prefix('.'))
            .and_then(|s| s.rsplit_once(".tmp-"))
        else {
            return false;
        };
        tracked
            .iter()
            .any(|p| p.file_name() == Some(target.as_ref()))
            && entry.metadata().is_ok_and(|m| {
                m.is_file()
                    && m.modified()
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age < Duration::from_secs(1))
            })
    })
}

fn probe_shared(file: &File) -> bool {
    if matches!(try_lock_once(file, LockMode::Shared), Ok(true)) {
        let _unlocked = file.unlock();
        true
    } else {
        false
    }
}

fn detect_contention(dir_file: &File, fallback_file: Option<&File>) -> LockContention {
    if probe_shared(dir_file) || fallback_file.is_some_and(probe_shared) {
        LockContention::ReadersActive
    } else {
        LockContention::ExclusiveOnly
    }
}

/// Linear single-lock lease for one automatic feedback/efficiency write.
pub(in crate::shell) enum AutoLease {
    Primary(DirLock),
    Fallback(FallbackLock),
}

pub(in crate::shell) enum AutoLeaseError {
    Primary(StorageError),
    Exhausted(DropReason),
}

pub(in crate::shell) fn tracked_auto_paths(dir: &Path) -> AutoPaths {
    AutoPaths {
        primary: [
            LEGACY_STORE,
            IMPACT_STORE,
            reasons::PRIMARY.totals,
            reasons::PRIMARY.utf8,
        ]
        .map(|store| store.active_path(dir)),
        fallback: [
            EFFICIENCY_FALLBACK_STORE,
            IMPACT_FALLBACK_STORE,
            reasons::FALLBACK.totals,
            reasons::FALLBACK.utf8,
            HEALTH_STORE,
        ]
        .map(|store| store.active_path(dir)),
    }
}

enum FallbackState {
    Unopened,
    Open(File),
    Failed(DropReason),
}

impl FallbackState {
    fn file(&self) -> Option<&File> {
        match self {
            Self::Open(file) => Some(file),
            Self::Unopened | Self::Failed(_) => None,
        }
    }

    fn reason(&self) -> DropReason {
        match self {
            Self::Failed(reason) => *reason,
            Self::Unopened | Self::Open(_) => DropReason::LockTimeout,
        }
    }

    fn try_acquire(&mut self, dir: &Path) -> Option<FallbackLock> {
        if matches!(self, Self::Unopened) {
            *self = match FallbackLock::open_exclusive_unlocked(dir) {
                Ok(file) => Self::Open(file),
                Err(err) => Self::Failed(err.reason),
            };
        }
        let locked = match self {
            Self::Open(file) => match try_lock_once(file, LockMode::Exclusive) {
                Ok(acquired) => acquired,
                Err(err) => {
                    *self = Self::Failed(err.reason);
                    false
                }
            },
            Self::Unopened | Self::Failed(_) => false,
        };
        if locked && let Self::Open(file) = std::mem::replace(self, Self::Unopened) {
            return Some(FallbackLock::from_locked_file(file));
        }
        None
    }
}

fn busy_step(
    waiter: &mut ProgressWaiter,
    origin: Instant,
    progress: CommitProgress,
    primary: &[PathBuf],
) -> WaitStep {
    let mut now = origin.elapsed();
    if progress == CommitProgress::Unchanged && waiter.staging_probe_due(now) {
        if staged_write(primary) {
            waiter.on_staged_write();
        }
        // Charge the directory probe to the absolute cap, not to the next phase.
        now = origin.elapsed();
    }
    waiter.on_busy(now, progress)
}

fn execute_wait_step(
    step: WaitStep,
    waiter: &mut ProgressWaiter,
    origin: Instant,
    dir_file: &File,
    fallback: &FallbackState,
) -> Result<(), DropReason> {
    let resolved = match step {
        WaitStep::ProbeReaders => {
            let contention = detect_contention(dir_file, fallback.file());
            waiter.on_reader_probe(origin.elapsed(), contention)
        }
        WaitStep::EnterDualShard | WaitStep::Yield | WaitStep::Sleep(_) | WaitStep::TimedOut => {
            step
        }
    };
    match resolved {
        WaitStep::EnterDualShard | WaitStep::ProbeReaders => Ok(()),
        WaitStep::Yield => {
            thread::yield_now();
            Ok(())
        }
        WaitStep::Sleep(dur) => {
            thread::sleep(dur);
            Ok(())
        }
        WaitStep::TimedOut => Err(fallback.reason()),
    }
}

pub(in crate::shell) fn acquire_auto_lease(
    dir: &Path,
    paths: &AutoPaths,
) -> Result<AutoLease, AutoLeaseError> {
    let dir_file = DirLock::open_unlocked(dir).map_err(AutoLeaseError::Primary)?;
    if try_lock_once(&dir_file, LockMode::Exclusive).map_err(AutoLeaseError::Primary)? {
        return Ok(AutoLease::Primary(DirLock::from_locked_file(dir_file)));
    }
    let origin = Instant::now();
    let mut primary_stamp = capture_progress_stamp(&paths.primary);
    let mut fallback_stamp: Option<ProgressStamp<_>> = None;
    let mut waiter = ProgressWaiter::new(WaitBudgets::AUTO_WRITE, Duration::ZERO);
    let mut fallback = FallbackState::Unopened;
    loop {
        if try_lock_once(&dir_file, LockMode::Exclusive).map_err(AutoLeaseError::Primary)? {
            return Ok(AutoLease::Primary(DirLock::from_locked_file(dir_file)));
        }
        if waiter.phase() == WaitPhase::DualShard
            && let Some(lock) = fallback.try_acquire(dir)
        {
            return Ok(AutoLease::Fallback(lock));
        }
        let fallback_changed = fallback_stamp
            .as_mut()
            .is_some_and(|s| s.changed(&paths.fallback));
        let progress = if primary_stamp.changed(&paths.primary) {
            CommitProgress::Primary
        } else if fallback_changed {
            CommitProgress::Fallback
        } else {
            CommitProgress::Unchanged
        };
        let step = busy_step(&mut waiter, origin, progress, &paths.primary);
        if step == WaitStep::EnterDualShard {
            fallback_stamp = Some(capture_progress_stamp(&paths.fallback));
        }
        execute_wait_step(step, &mut waiter, origin, &dir_file, &fallback)
            .map_err(AutoLeaseError::Exhausted)?;
    }
}

pub(in crate::shell) fn acquire_loss_lock(
    lock_path: &Path,
    data_path: &Path,
) -> Result<FallbackLock, StorageError> {
    let lock_file = FallbackLock::open_file_unlocked(lock_path)?;
    if try_lock_once(&lock_file, LockMode::Exclusive)? {
        return Ok(FallbackLock::from_locked_file(lock_file));
    }
    let tracked = [data_path.to_path_buf()];
    let origin = Instant::now();
    let mut stamp = capture_progress_stamp(&tracked);
    let mut waiter = ProgressWaiter::new(WaitBudgets::LOSS_WRITE, Duration::ZERO);
    loop {
        if try_lock_once(&lock_file, LockMode::Exclusive)? {
            return Ok(FallbackLock::from_locked_file(lock_file));
        }
        let progress = if stamp.changed(&tracked) {
            CommitProgress::Primary
        } else {
            CommitProgress::Unchanged
        };
        match busy_step(&mut waiter, origin, progress, &tracked) {
            WaitStep::EnterDualShard | WaitStep::ProbeReaders => continue,
            WaitStep::Yield => thread::yield_now(),
            WaitStep::Sleep(dur) => thread::sleep(dur),
            WaitStep::TimedOut => return Err(StorageError::lock_busy()),
        }
    }
}

#[cfg(test)]
#[path = "lease_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "lease_flush_tests.rs"]
mod flush_tests;

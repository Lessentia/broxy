use super::*;
use crate::shell::feedback::locks::{LockBudget, replace, staged_file};
use std::{io::Write, sync::Barrier};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn fallback_activity_never_delays_entry_to_an_available_fallback() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let paths = tracked_auto_paths(dir);
    let _primary = DirLock::exclusive(dir, LockBudget::Wait)?;
    let _pending = paths
        .fallback
        .iter()
        .map(|p| staged_file(p))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(staged_write(&paths.fallback));
    assert!(!staged_write(&paths.primary));
    let mut times = Vec::new();
    let churn = tracked_auto_paths(dir).fallback.into();
    let (result, _, updates) =
        tests::with_churn(churn, Duration::from_millis(1), || -> TestResult {
            for _ in 0..5 {
                let start = Instant::now();
                let lease = acquire_auto_lease(dir, &paths).map_err(|_| "fallback unavailable")?;
                times.push(start.elapsed());
                assert!(matches!(lease, AutoLease::Fallback(_)));
            }
            Ok(())
        })?;
    result?;
    assert!(updates > 0);
    times.sort_unstable();
    assert!(times[2] < Duration::from_millis(25), "{times:?}");
    Ok(())
}

#[test]
fn fallback_released_after_primary_flush_budget_still_gets_a_retry() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let paths = tracked_auto_paths(dir);
    let _primary = DirLock::exclusive(dir, LockBudget::Wait)?;
    let _pending = staged_file(&paths.primary[0])?;
    let fallback = FallbackLock::exclusive(dir, LockBudget::Wait)?;
    let release = thread::spawn(move || {
        thread::sleep(Duration::from_millis(68));
        drop(fallback);
    });
    let lease = acquire_auto_lease(dir, &paths);
    release.join().map_err(|_| "release panicked")?;
    assert!(matches!(lease, Ok(AutoLease::Fallback(_))));
    Ok(())
}

#[test]
fn pending_replace_bridges_fifty_ms_only_for_the_matching_store() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let paths = tracked_auto_paths(dir);
    let loss = dir.join("losses.json");
    let lock = dir.join("losses.lock");

    let primary = DirLock::exclusive(dir, LockBudget::Wait)?;
    let staged = staged_file(&paths.primary[0])?;
    assert!(!staged_write(std::slice::from_ref(&loss)));
    let writer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        drop(staged);
        drop(primary);
    });
    let lease = acquire_auto_lease(dir, &paths);
    writer.join().map_err(|_| "writer panicked")?;
    assert!(matches!(lease, Ok(AutoLease::Primary(_))));
    drop(lease);

    let held = FallbackLock::exclusive_file(&lock, LockBudget::Wait)?;
    let staged = staged_file(&loss)?;
    assert!(!staged_write(&paths.primary));
    assert!(!staged_write(&paths.fallback));
    let writer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        drop(staged);
        drop(held);
    });
    let acquired = acquire_loss_lock(&lock, &loss);
    writer.join().map_err(|_| "loss writer panicked")?;
    drop(acquired?);
    Ok(())
}

#[derive(Default)]
struct Samples {
    fallback: usize,
    dropped: usize,
    times: Vec<Duration>,
}

impl Samples {
    fn burst(&mut self, dir: &Path, block_fallback: bool, delay: Duration) -> TestResult {
        let primary = DirLock::exclusive(dir, LockBudget::Wait)?;
        let fallback = block_fallback
            .then(|| FallbackLock::exclusive(dir, LockBudget::Wait))
            .transpose()?;
        let start = Barrier::new(5);
        let paths = tracked_auto_paths(dir);
        let overflow = EFFICIENCY_FALLBACK_STORE.active_path(dir);
        let staged = if delay.is_zero() {
            None
        } else {
            let mut file = staged_file(&paths.primary[0])?;
            file.write_all(b"holder")?;
            Some(file)
        };
        thread::scope(|scope| -> TestResult {
            let mut workers = Vec::new();
            for _ in 0..4 {
                workers.push(scope.spawn(|| {
                    start.wait();
                    let began = Instant::now();
                    let result = match acquire_auto_lease(dir, &paths) {
                        Ok(AutoLease::Primary(_guard)) => {
                            replace(&paths.primary[0], b"primary").map(|()| (0, 0))
                        }
                        Ok(AutoLease::Fallback(_guard)) => {
                            replace(&overflow, b"fallback").map(|()| (1, 0))
                        }
                        Err(AutoLeaseError::Exhausted(DropReason::LockTimeout)) => Ok((0, 1)),
                        Err(AutoLeaseError::Exhausted(_)) => Err(StorageError::io()),
                        Err(AutoLeaseError::Primary(err)) => Err(err),
                    };
                    (result, began.elapsed())
                }));
            }
            start.wait();
            if let Some(file) = staged {
                thread::sleep(delay);
                file.persist(&paths.primary[0])?;
                drop(primary);
                drop(fallback);
            }
            for worker in workers {
                let (result, elapsed) = worker.join().map_err(|_| "worker panicked")?;
                let (spilled, lost) = result?;
                self.fallback += spilled;
                self.dropped += lost;
                self.times.push(elapsed);
            }
            Ok(())
        })
    }
}

fn four_writers(delay: Duration) -> TestResult {
    for dual in [false, true] {
        let tmp = tempfile::tempdir()?;
        let mut samples = Samples::default();
        for _ in 0..10 {
            samples.burst(tmp.path(), dual, delay)?;
        }
        let Samples {
            fallback,
            dropped,
            mut times,
        } = samples;
        let n = times.len();
        let expected = match (delay.is_zero(), dual) {
            (false, false) | (false, true) => (0, 0),
            (true, false) => (n, 0),
            (true, true) => (0, n),
        };
        assert_eq!((fallback, dropped), expected);
        if delay.is_zero() {
            times.sort_unstable();
            let median = (times[(n - 1) / 2] + times[n / 2]) / 2;
            assert!(median < Duration::from_millis(25), "idle median {median:?}");
        }
    }
    Ok(())
}

#[test]
fn four_writers_wait_for_one_flush() -> TestResult {
    four_writers(Duration::from_millis(40))
}

#[test]
fn four_writers_bail_fast_without_a_staged_write() -> TestResult {
    four_writers(Duration::ZERO)
}

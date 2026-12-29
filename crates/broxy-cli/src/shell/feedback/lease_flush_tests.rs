use super::*;
use crate::shell::feedback::locks::{LockBudget, replace, staged_file};
use std::{io::Write, sync::Barrier};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn pending_replace_bridges_fifty_ms_only_for_the_matching_store() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let paths = tracked_auto_paths(dir);
    let loss = dir.join("losses.json");
    let lock = dir.join("losses.lock");

    let primary = DirLock::exclusive(dir, LockBudget::Wait)?;
    let staged = staged_file(&paths[0])?;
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
    assert!(!staged_write(&paths));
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
    fn burst(&mut self, dir: &Path, block_fallback: bool) -> TestResult {
        let primary = DirLock::exclusive(dir, LockBudget::Wait)?;
        let fallback = block_fallback
            .then(|| FallbackLock::exclusive(dir, LockBudget::Wait))
            .transpose()?;
        let start = Barrier::new(5);
        let paths = tracked_auto_paths(dir);
        thread::scope(|scope| -> TestResult {
            let mut workers = Vec::new();
            for _ in 0..4 {
                workers.push(scope.spawn(|| {
                    start.wait();
                    let began = Instant::now();
                    let result = match acquire_auto_lease(dir, &paths) {
                        Ok(AutoLease::Primary(_guard)) => {
                            replace(&paths[0], b"primary").map(|()| (0, 0))
                        }
                        Ok(AutoLease::Fallback(_guard)) => {
                            replace(&paths[1], b"fallback").map(|()| (1, 0))
                        }
                        Err(AutoLeaseError::Exhausted(DropReason::LockTimeout)) => Ok((0, 1)),
                        Err(AutoLeaseError::Exhausted(_)) => Err(StorageError::io()),
                        Err(AutoLeaseError::Primary(err)) => Err(err),
                    };
                    (result, began.elapsed())
                }));
            }
            start.wait();
            thread::sleep(Duration::from_millis(40));
            replace(&paths[0], b"holder")?;
            drop(primary);
            drop(fallback);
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

#[test]
fn four_writers_wait_for_one_flush() -> TestResult {
    let mut total = 0;
    for dual in [false, true] {
        let tmp = tempfile::tempdir()?;
        let mut samples = Samples::default();
        for _ in 0..10 {
            samples.burst(tmp.path(), dual)?;
        }
        let Samples {
            fallback,
            dropped,
            mut times,
        } = samples;
        times.sort_unstable();
        let n = times.len();
        let median = (times[(n - 1) / 2] + times[n / 2]) / 2;
        let p95 = times[(95 * n).div_ceil(100) - 1];
        writeln!(
            std::io::stderr(),
            "dual={dual} n={n} fallback={fallback} dropped={dropped} median={median:?} p95={p95:?}"
        )?;
        total += fallback + dropped;
    }
    assert_eq!(total, 0);
    Ok(())
}

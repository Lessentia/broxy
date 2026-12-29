//! Pure progress-aware lock wait policy for dual-shard automatic feedback writes.
//! Distinguishes stuck exclusive locks (fast bounded bail-out) from active write
//! bursts and concurrent shared readers on constrained CPUs (progress-extended wait
//! up to a hard ceiling).

use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaitBudgets {
    primary_grace: Duration,
    stall_window: Duration,
    progress_window: Duration,
    reader_cap: Duration,
    hard_cap: Duration,
    min_sleep: Duration,
    max_sleep: Duration,
}

impl WaitBudgets {
    /// One 40 ms flush plus scheduling slack before spill. Both idle deadlines
    /// run from first contention, leaving room below the 50 ms overhead ceiling.
    pub const AUTO_WRITE: Self = Self {
        primary_grace: Duration::from_millis(42),
        stall_window: Duration::from_millis(44),
        progress_window: Duration::from_millis(60),
        reader_cap: Duration::from_millis(120),
        hard_cap: Duration::from_millis(250),
        min_sleep: Duration::from_micros(100),
        max_sleep: Duration::from_millis(1),
    };

    /// No secondary lock. A staged replacement or commit can bridge a 50 ms
    /// flush, while an idle loss lock consumes less than 25 ms.
    pub const LOSS_WRITE: Self = Self {
        primary_grace: Duration::ZERO,
        stall_window: Duration::from_millis(16),
        progress_window: Duration::from_millis(60),
        reader_cap: Duration::ZERO,
        hard_cap: Duration::from_millis(120),
        min_sleep: Duration::from_micros(100),
        max_sleep: Duration::from_millis(1),
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitPhase {
    PrimaryOnly,
    DualShard,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockContention {
    ExclusiveOnly,
    ReadersActive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitStep {
    EnterDualShard,
    ProbeReaders,
    Yield,
    Sleep(Duration),
    TimedOut,
}

#[derive(Clone, Debug)]
pub struct ProgressWaiter<S> {
    budgets: WaitBudgets,
    primary_until: Duration,
    staged_until: Duration,
    stall_until: Duration,
    hard_until: Duration,
    reader_until: Duration,
    phase: WaitPhase,
    last_stamp: S,
    next_sleep: Option<Duration>,
}

impl<S: PartialEq> ProgressWaiter<S> {
    #[must_use]
    pub fn new(budgets: WaitBudgets, now: Duration, initial_stamp: S) -> Self {
        let hard_until = now.saturating_add(budgets.hard_cap);
        let reader_until = now.saturating_add(budgets.reader_cap).min(hard_until);
        let phase = if budgets.primary_grace.is_zero() {
            WaitPhase::DualShard
        } else {
            WaitPhase::PrimaryOnly
        };
        Self {
            budgets,
            primary_until: now.saturating_add(budgets.primary_grace).min(hard_until),
            staged_until: now.saturating_add(budgets.progress_window).min(hard_until),
            stall_until: now.saturating_add(budgets.stall_window).min(hard_until),
            hard_until,
            reader_until,
            phase,
            last_stamp: initial_stamp,
            next_sleep: None,
        }
    }

    #[must_use]
    pub const fn phase(&self) -> WaitPhase {
        self.phase
    }

    /// Check for a still unpublished write only at the first idle deadline.
    pub fn staging_probe_due(&self, now: Duration) -> bool {
        let deadline = match self.phase {
            WaitPhase::PrimaryOnly => self.primary_until,
            WaitPhase::DualShard => self.stall_until,
        };
        now >= deadline && now < self.staged_until
    }

    pub fn on_staged_write(&mut self) {
        // A temporary file is a hint, never renewable proof of a commit.
        self.primary_until = self.primary_until.max(self.staged_until);
        self.stall_until = self.stall_until.max(self.staged_until);
    }

    pub fn on_busy(&mut self, now: Duration, stamp: S) -> WaitStep {
        if now >= self.hard_until {
            return WaitStep::TimedOut;
        }
        if stamp != self.last_stamp {
            self.last_stamp = stamp;
            let extended = now
                .saturating_add(self.budgets.progress_window)
                .min(self.hard_until);
            self.stall_until = self.stall_until.max(extended);
            // Leave time for fallback even during continuous commits.
            self.primary_until = self.primary_until.max(extended.min(self.reader_until));
        }
        match self.phase {
            WaitPhase::PrimaryOnly if now >= self.primary_until => {
                self.phase = WaitPhase::DualShard;
                self.next_sleep = None;
                WaitStep::EnterDualShard
            }
            WaitPhase::PrimaryOnly => self.advance_backoff(self.primary_until.saturating_sub(now)),
            WaitPhase::DualShard if now < self.stall_until => {
                self.advance_backoff(self.stall_until.saturating_sub(now))
            }
            WaitPhase::DualShard if now < self.reader_until => WaitStep::ProbeReaders,
            WaitPhase::DualShard => WaitStep::TimedOut,
        }
    }

    pub fn on_reader_probe(&mut self, now: Duration, contention: LockContention) -> WaitStep {
        match contention {
            LockContention::ExclusiveOnly => WaitStep::TimedOut,
            LockContention::ReadersActive if now >= self.reader_until => WaitStep::TimedOut,
            LockContention::ReadersActive => {
                let extended = now
                    .saturating_add(self.budgets.stall_window)
                    .min(self.reader_until);
                self.stall_until = self.stall_until.max(extended);
                let limit = self.stall_until.min(self.hard_until);
                if now >= limit {
                    return WaitStep::TimedOut;
                }
                self.advance_backoff(limit.saturating_sub(now))
            }
        }
    }

    fn advance_backoff(&mut self, remaining: Duration) -> WaitStep {
        match self.next_sleep {
            None => {
                self.next_sleep = Some(self.budgets.min_sleep);
                WaitStep::Yield
            }
            Some(delay) => {
                let capped = delay.min(remaining);
                self.next_sleep = Some(delay.saturating_mul(2).min(self.budgets.max_sleep));
                WaitStep::Sleep(capped)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn us(n: u64) -> Duration {
        Duration::from_micros(n)
    }

    #[test]
    fn stuck_dual_locks_probe_once_at_stall_then_time_out() {
        let mut waiter = ProgressWaiter::new(WaitBudgets::AUTO_WRITE, Duration::ZERO, 1u64);
        assert_eq!(waiter.phase(), WaitPhase::PrimaryOnly);
        assert_eq!(waiter.on_busy(Duration::ZERO, 1), WaitStep::Yield);
        assert_eq!(waiter.on_busy(us(50), 1), WaitStep::Sleep(us(100)));
        assert_eq!(waiter.on_busy(ms(40), 1), WaitStep::Sleep(us(200)));
        assert_eq!(waiter.on_busy(ms(42), 1), WaitStep::EnterDualShard);
        assert_eq!(waiter.phase(), WaitPhase::DualShard);
        assert_eq!(waiter.on_busy(ms(42), 1), WaitStep::Yield);
        assert_eq!(waiter.on_busy(ms(43), 1), WaitStep::Sleep(us(100)));
        assert_eq!(waiter.on_busy(ms(44), 1), WaitStep::ProbeReaders);
        assert_eq!(
            waiter.on_reader_probe(ms(44), LockContention::ExclusiveOnly),
            WaitStep::TimedOut
        );
    }

    #[test]
    fn commit_progress_extends_stall_window_up_to_hard_cap() {
        let mut waiter = ProgressWaiter::new(WaitBudgets::AUTO_WRITE, Duration::ZERO, 1u64);
        assert_eq!(waiter.on_busy(ms(42), 1), WaitStep::EnterDualShard);
        let mut stamp = 1u64;
        for t in (43..=243).step_by(50) {
            stamp += 1;
            let step = waiter.on_busy(ms(t), stamp);
            assert!(
                matches!(step, WaitStep::Yield | WaitStep::Sleep(_)),
                "unexpected {step:?} at {t}ms"
            );
        }
        assert_eq!(waiter.on_busy(ms(250), stamp + 1), WaitStep::TimedOut);
    }

    #[test]
    fn preemption_gap_with_commit_progress_recovers_instead_of_timing_out() {
        let mut waiter = ProgressWaiter::new(WaitBudgets::AUTO_WRITE, Duration::ZERO, 10u64);
        assert_eq!(waiter.on_busy(ms(42), 10), WaitStep::EnterDualShard);
        assert_eq!(waiter.on_busy(ms(42), 10), WaitStep::Yield);
        // Preempted past the idle deadline, but another writer committed.
        assert_eq!(waiter.on_busy(ms(50), 11), WaitStep::Sleep(us(100)));
        assert_eq!(waiter.on_busy(ms(109), 11), WaitStep::Sleep(us(200)));
        assert_eq!(waiter.on_busy(ms(110), 11), WaitStep::ProbeReaders);
        assert_eq!(
            waiter.on_reader_probe(ms(110), LockContention::ExclusiveOnly),
            WaitStep::TimedOut
        );
    }

    #[test]
    fn shared_readers_extend_lazily_up_to_reader_cap_without_shrinking_commit_window() {
        let mut waiter = ProgressWaiter::new(WaitBudgets::AUTO_WRITE, Duration::ZERO, 1u64);
        assert_eq!(waiter.on_busy(ms(42), 1), WaitStep::EnterDualShard);
        for t in [44u64, 88] {
            assert_eq!(waiter.on_busy(ms(t), 1), WaitStep::ProbeReaders);
            let step = waiter.on_reader_probe(ms(t), LockContention::ReadersActive);
            assert!(
                matches!(step, WaitStep::Yield | WaitStep::Sleep(_)),
                "readers timed out early at {t}ms"
            );
        }
        // Reader cap reached at 120ms without writes.
        assert_eq!(waiter.on_busy(ms(120), 1), WaitStep::TimedOut);

        // Commit at 115ms earns stall_until=175ms past reader_cap.
        let mut mixed = ProgressWaiter::new(WaitBudgets::AUTO_WRITE, Duration::ZERO, 1u64);
        assert_eq!(mixed.on_busy(ms(42), 1), WaitStep::EnterDualShard);
        assert_eq!(mixed.on_busy(ms(115), 2), WaitStep::Yield);
        assert_eq!(mixed.on_busy(ms(125), 2), WaitStep::Sleep(us(100)));
        assert_eq!(mixed.on_busy(ms(175), 2), WaitStep::TimedOut);
    }

    #[test]
    fn loss_write_skips_primary_and_reader_probe_and_caps_at_hard_limit() {
        let mut waiter = ProgressWaiter::new(WaitBudgets::LOSS_WRITE, Duration::ZERO, 1u64);
        assert_eq!(waiter.phase(), WaitPhase::DualShard);
        assert_eq!(waiter.on_busy(ms(5), 1), WaitStep::Yield);
        assert_eq!(waiter.on_busy(ms(16), 1), WaitStep::TimedOut);

        let mut progressing = ProgressWaiter::new(WaitBudgets::LOSS_WRITE, Duration::ZERO, 1u64);
        for (stamp, t) in (2u64..).zip((4..=104).step_by(50)) {
            assert!(matches!(
                progressing.on_busy(ms(t), stamp),
                WaitStep::Yield | WaitStep::Sleep(_)
            ));
        }
        assert_eq!(progressing.on_busy(ms(120), 99), WaitStep::TimedOut);
    }

    #[test]
    fn staging_bridges_one_flush_and_cannot_renew_without_a_commit() {
        for (budgets, idle, end) in [
            (WaitBudgets::AUTO_WRITE, 42, WaitStep::EnterDualShard),
            (WaitBudgets::LOSS_WRITE, 16, WaitStep::TimedOut),
        ] {
            let mut waiter = ProgressWaiter::new(budgets, ms(500), 1);
            assert!(!waiter.staging_probe_due(ms(499 + idle)));
            assert!(waiter.staging_probe_due(ms(500 + idle)));
            waiter.on_staged_write();
            assert_eq!(waiter.on_busy(ms(550), 1), WaitStep::Yield);
            assert!(!waiter.staging_probe_due(ms(560)));
            waiter.on_staged_write();
            assert_eq!(waiter.on_busy(ms(560), 1), end);
        }
    }
}

//! Pure progress-aware lock wait policy for dual-shard automatic feedback writes.
//! Distinguishes stuck exclusive locks (fast bounded bail-out) from active write
//! bursts and concurrent shared readers on constrained CPUs (progress-extended wait
//! up to a hard ceiling).

use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaitBudgets {
    primary_grace: Duration,
    stall_window: Duration,
    reader_cap: Duration,
    hard_cap: Duration,
    min_sleep: Duration,
    max_sleep: Duration,
}

impl WaitBudgets {
    /// Automatic dual-shard write budgets: 2 ms primary grace, 16 ms zero-progress
    /// stall window (18 ms total when both locks are stuck), 120 ms cap for pure
    /// reader-only overlap, and 250 ms hard cap matching `LockBudget::Wait`.
    pub const AUTO_WRITE: Self = Self {
        primary_grace: Duration::from_millis(2),
        stall_window: Duration::from_millis(16),
        reader_cap: Duration::from_millis(120),
        hard_cap: Duration::from_millis(250),
        min_sleep: Duration::from_micros(100),
        max_sleep: Duration::from_micros(250),
    };

    /// Loss-counter lock budgets: immediate single-lock wait with 6 ms zero-progress
    /// stall window and 40 ms hard cap when multiple timed-out writers queue together.
    pub const LOSS_WRITE: Self = Self {
        primary_grace: Duration::ZERO,
        stall_window: Duration::from_millis(6),
        reader_cap: Duration::ZERO,
        hard_cap: Duration::from_millis(40),
        min_sleep: Duration::from_micros(100),
        max_sleep: Duration::from_micros(250),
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
    started_at: Duration,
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
        let (phase, stall_until) = if budgets.primary_grace.is_zero() {
            (
                WaitPhase::DualShard,
                now.saturating_add(budgets.stall_window).min(hard_until),
            )
        } else {
            (
                WaitPhase::PrimaryOnly,
                now.saturating_add(budgets.primary_grace).min(hard_until),
            )
        };
        Self {
            budgets,
            started_at: now,
            stall_until,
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

    pub fn on_busy(&mut self, now: Duration, stamp: S) -> WaitStep {
        match self.phase {
            WaitPhase::PrimaryOnly => self.step_primary(now, stamp),
            WaitPhase::DualShard => self.step_dual(now, stamp),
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

    fn step_primary(&mut self, now: Duration, stamp: S) -> WaitStep {
        let grace_until = self
            .started_at
            .saturating_add(self.budgets.primary_grace)
            .min(self.hard_until);
        if now >= self.hard_until {
            return WaitStep::TimedOut;
        }
        if now >= grace_until {
            self.phase = WaitPhase::DualShard;
            self.last_stamp = stamp;
            self.stall_until = now
                .saturating_add(self.budgets.stall_window)
                .min(self.hard_until);
            self.next_sleep = None;
            return WaitStep::EnterDualShard;
        }
        self.advance_backoff(grace_until.saturating_sub(now))
    }

    fn step_dual(&mut self, now: Duration, stamp: S) -> WaitStep {
        if stamp != self.last_stamp {
            self.last_stamp = stamp;
            let extended = now
                .saturating_add(self.budgets.stall_window)
                .min(self.hard_until);
            self.stall_until = self.stall_until.max(extended);
        }
        let limit = self.stall_until.min(self.hard_until);
        if now >= limit {
            if now < self.reader_until {
                return WaitStep::ProbeReaders;
            }
            return WaitStep::TimedOut;
        }
        self.advance_backoff(limit.saturating_sub(now))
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
        assert_eq!(waiter.on_busy(ms(2), 1), WaitStep::EnterDualShard);
        assert_eq!(waiter.phase(), WaitPhase::DualShard);
        assert_eq!(waiter.on_busy(ms(2), 1), WaitStep::Yield);
        assert_eq!(waiter.on_busy(ms(17), 1), WaitStep::Sleep(us(100)));
        assert_eq!(waiter.on_busy(ms(18), 1), WaitStep::ProbeReaders);
        assert_eq!(
            waiter.on_reader_probe(ms(18), LockContention::ExclusiveOnly),
            WaitStep::TimedOut
        );
    }

    #[test]
    fn commit_progress_extends_stall_window_up_to_hard_cap() {
        let mut waiter = ProgressWaiter::new(WaitBudgets::AUTO_WRITE, Duration::ZERO, 1u64);
        assert_eq!(waiter.on_busy(ms(2), 1), WaitStep::EnterDualShard);
        let mut stamp = 1u64;
        for t in (12..=242).step_by(10) {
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
        assert_eq!(waiter.on_busy(ms(2), 10), WaitStep::EnterDualShard);
        assert_eq!(waiter.on_busy(ms(2), 10), WaitStep::Yield);
        // Thread preempted past 18ms, but another writer committed (stamp 10 -> 11).
        assert_eq!(waiter.on_busy(ms(25), 11), WaitStep::Sleep(us(100)));
        assert_eq!(waiter.on_busy(ms(40), 11), WaitStep::Sleep(us(200)));
        assert_eq!(waiter.on_busy(ms(41), 11), WaitStep::ProbeReaders);
        assert_eq!(
            waiter.on_reader_probe(ms(41), LockContention::ExclusiveOnly),
            WaitStep::TimedOut
        );
    }

    #[test]
    fn shared_readers_extend_lazily_up_to_reader_cap_without_shrinking_commit_window() {
        let mut waiter = ProgressWaiter::new(WaitBudgets::AUTO_WRITE, Duration::ZERO, 1u64);
        assert_eq!(waiter.on_busy(ms(2), 1), WaitStep::EnterDualShard);
        for t in [18u64, 34, 50, 66, 82, 98, 114] {
            assert_eq!(waiter.on_busy(ms(t), 1), WaitStep::ProbeReaders);
            let step = waiter.on_reader_probe(ms(t), LockContention::ReadersActive);
            assert!(
                matches!(step, WaitStep::Yield | WaitStep::Sleep(_)),
                "readers timed out early at {t}ms"
            );
        }
        // Reader cap reached at 120ms without writes.
        assert_eq!(waiter.on_busy(ms(120), 1), WaitStep::TimedOut);

        // Commit at 115ms earns stall_until=131ms past reader_cap.
        let mut mixed = ProgressWaiter::new(WaitBudgets::AUTO_WRITE, Duration::ZERO, 1u64);
        assert_eq!(mixed.on_busy(ms(2), 1), WaitStep::EnterDualShard);
        assert_eq!(mixed.on_busy(ms(115), 2), WaitStep::Yield);
        assert_eq!(mixed.on_busy(ms(125), 2), WaitStep::Sleep(us(100)));
        assert_eq!(mixed.on_busy(ms(131), 2), WaitStep::TimedOut);
    }

    #[test]
    fn loss_write_skips_primary_and_reader_probe_and_caps_at_hard_limit() {
        let mut waiter = ProgressWaiter::new(WaitBudgets::LOSS_WRITE, Duration::ZERO, 1u64);
        assert_eq!(waiter.phase(), WaitPhase::DualShard);
        assert_eq!(waiter.on_busy(ms(5), 1), WaitStep::Yield);
        assert_eq!(waiter.on_busy(ms(6), 1), WaitStep::TimedOut);

        let mut progressing = ProgressWaiter::new(WaitBudgets::LOSS_WRITE, Duration::ZERO, 1u64);
        for (stamp, t) in (2u64..).zip((4..=36).step_by(4)) {
            assert!(matches!(
                progressing.on_busy(ms(t), stamp),
                WaitStep::Yield | WaitStep::Sleep(_)
            ));
        }
        assert_eq!(progressing.on_busy(ms(40), 99), WaitStep::TimedOut);
    }
}

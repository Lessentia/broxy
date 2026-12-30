//! Bound feedback lock waits, renewing only on progress or shared reader overlap.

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
    /// Idle writers try fallback after 3 ms and give both locks 16 ms more.
    /// A staged primary replacement or observed commit can bridge a slow flush.
    pub const AUTO_WRITE: Self = Self {
        primary_grace: Duration::from_millis(3),
        stall_window: Duration::from_millis(16),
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
        stall_window: Duration::from_millis(8),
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
pub enum CommitProgress {
    Unchanged,
    Primary,
    Fallback,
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
pub struct ProgressWaiter {
    budgets: WaitBudgets,
    primary_until: Duration,
    staged_until: Duration,
    stall_until: Duration,
    hard_until: Duration,
    reader_until: Duration,
    phase: WaitPhase,
    next_sleep: Option<Duration>,
}

impl ProgressWaiter {
    #[must_use]
    pub fn new(budgets: WaitBudgets, now: Duration) -> Self {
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
            next_sleep: None,
        }
    }

    #[must_use]
    pub const fn phase(&self) -> WaitPhase {
        self.phase
    }

    /// Check for a still unpublished write only at the first idle deadline.
    pub fn staging_probe_due(&self, now: Duration) -> bool {
        now < self.staged_until
            && match self.phase {
                WaitPhase::PrimaryOnly => now >= self.primary_until,
                // A loss writer starts here and has no primary grace. Automatic
                // writers already checked for staging before opening fallback.
                WaitPhase::DualShard => {
                    self.budgets.primary_grace.is_zero() && now >= self.stall_until
                }
            }
    }

    pub fn on_staged_write(&mut self) {
        // A temporary file is a hint, never renewable proof of a commit.
        match self.phase {
            WaitPhase::PrimaryOnly => {
                self.primary_until = self.primary_until.max(self.staged_until)
            }
            WaitPhase::DualShard => self.stall_until = self.stall_until.max(self.staged_until),
        }
    }

    pub fn on_busy(&mut self, now: Duration, progress: CommitProgress) -> WaitStep {
        if now >= self.hard_until {
            return WaitStep::TimedOut;
        }
        if self.phase == WaitPhase::PrimaryOnly {
            if progress == CommitProgress::Primary {
                let extended = now.saturating_add(self.budgets.progress_window);
                self.primary_until = self.primary_until.max(extended.min(self.reader_until));
            }
            if now < self.primary_until {
                return self.advance_backoff(self.primary_until.saturating_sub(now));
            }
            self.phase = WaitPhase::DualShard;
            self.stall_until = now
                .saturating_add(self.budgets.stall_window)
                .min(self.hard_until);
            self.next_sleep = None;
            return WaitStep::EnterDualShard;
        }
        if progress != CommitProgress::Unchanged {
            let extended = now
                .saturating_add(self.budgets.progress_window)
                .min(self.hard_until);
            self.stall_until = self.stall_until.max(extended);
        }
        if now < self.stall_until {
            self.advance_backoff(self.stall_until.saturating_sub(now))
        } else if now < self.reader_until {
            WaitStep::ProbeReaders
        } else {
            WaitStep::TimedOut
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
                self.advance_backoff(self.stall_until.saturating_sub(now))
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
    use super::CommitProgress::{Fallback, Primary, Unchanged};
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn us(n: u64) -> Duration {
        Duration::from_micros(n)
    }

    fn auto() -> ProgressWaiter {
        ProgressWaiter::new(WaitBudgets::AUTO_WRITE, Duration::ZERO)
    }

    #[test]
    fn stuck_dual_locks_probe_once_at_stall_then_time_out() {
        let mut waiter = auto();
        assert_eq!(waiter.phase(), WaitPhase::PrimaryOnly);
        assert_eq!(waiter.on_busy(ms(0), Unchanged), WaitStep::Yield);
        assert_eq!(waiter.on_busy(us(50), Unchanged), WaitStep::Sleep(us(100)));
        assert_eq!(waiter.on_busy(ms(2), Unchanged), WaitStep::Sleep(us(200)));
        assert!(waiter.staging_probe_due(ms(3)));
        assert_eq!(waiter.on_busy(ms(3), Unchanged), WaitStep::EnterDualShard);
        assert_eq!(waiter.phase(), WaitPhase::DualShard);
        assert_eq!(waiter.on_busy(ms(3), Unchanged), WaitStep::Yield);
        assert_eq!(waiter.on_busy(ms(18), Unchanged), WaitStep::Sleep(us(100)));
        assert!(!waiter.staging_probe_due(ms(19)));
        assert_eq!(waiter.on_busy(ms(19), Unchanged), WaitStep::ProbeReaders);
        assert_eq!(
            waiter.on_reader_probe(ms(19), LockContention::ExclusiveOnly),
            WaitStep::TimedOut
        );
    }

    #[test]
    fn only_primary_commits_earn_more_primary_grace() {
        let mut fallback = auto();
        assert_eq!(fallback.on_busy(ms(2), Fallback), WaitStep::Yield);
        assert_eq!(fallback.on_busy(ms(3), Fallback), WaitStep::EnterDualShard);
        assert_eq!(fallback.on_busy(ms(18), Fallback), WaitStep::Yield);
        assert_eq!(fallback.on_busy(ms(78), Unchanged), WaitStep::ProbeReaders);

        let mut primary = auto();
        assert_eq!(primary.on_busy(ms(2), Primary), WaitStep::Yield);
        assert_eq!(primary.on_busy(ms(52), Fallback), WaitStep::Sleep(us(100)));
        assert_eq!(primary.on_busy(ms(62), Fallback), WaitStep::EnterDualShard);
    }

    #[test]
    fn staged_primary_allows_one_flush_then_a_full_dual_window() {
        let mut waiter = auto();
        assert!(!waiter.staging_probe_due(ms(2)));
        assert!(waiter.staging_probe_due(ms(3)));
        waiter.on_staged_write();
        assert_eq!(waiter.on_busy(ms(50), Unchanged), WaitStep::Yield);
        assert!(!waiter.staging_probe_due(ms(60)));
        assert_eq!(waiter.on_busy(ms(60), Unchanged), WaitStep::EnterDualShard);
        assert_eq!(waiter.on_busy(ms(60), Unchanged), WaitStep::Yield);
        assert_eq!(waiter.on_busy(ms(75), Unchanged), WaitStep::Sleep(us(100)));
        assert_eq!(waiter.on_busy(ms(76), Unchanged), WaitStep::ProbeReaders);
    }

    #[test]
    fn commit_progress_extends_stall_window_up_to_hard_cap() {
        let mut waiter = auto();
        assert_eq!(waiter.on_busy(ms(3), Unchanged), WaitStep::EnterDualShard);
        for t in (4..=204).step_by(50) {
            let step = waiter.on_busy(ms(t), Primary);
            assert!(matches!(step, WaitStep::Yield | WaitStep::Sleep(_)));
        }
        assert_eq!(waiter.on_busy(ms(250), Primary), WaitStep::TimedOut);

        let mut preempted = auto();
        assert_eq!(
            preempted.on_busy(ms(245), Unchanged),
            WaitStep::EnterDualShard
        );
        assert_eq!(preempted.on_busy(ms(245), Unchanged), WaitStep::Yield);
        assert_eq!(
            preempted.on_busy(us(249_990), Unchanged),
            WaitStep::Sleep(us(10))
        );
        assert_eq!(preempted.on_busy(ms(250), Unchanged), WaitStep::TimedOut);
    }

    #[test]
    fn preemption_gap_with_commit_progress_recovers_instead_of_timing_out() {
        let mut waiter = auto();
        assert_eq!(waiter.on_busy(ms(3), Unchanged), WaitStep::EnterDualShard);
        assert_eq!(waiter.on_busy(ms(3), Unchanged), WaitStep::Yield);
        assert_eq!(waiter.on_busy(ms(50), Primary), WaitStep::Sleep(us(100)));
        assert_eq!(waiter.on_busy(ms(109), Unchanged), WaitStep::Sleep(us(200)));
        assert_eq!(waiter.on_busy(ms(110), Unchanged), WaitStep::ProbeReaders);
        assert_eq!(
            waiter.on_reader_probe(ms(110), LockContention::ExclusiveOnly),
            WaitStep::TimedOut
        );
    }

    #[test]
    fn shared_readers_extend_lazily_up_to_reader_cap_without_shrinking_commit_window() {
        let mut waiter = auto();
        assert_eq!(waiter.on_busy(ms(3), Unchanged), WaitStep::EnterDualShard);
        for t in (19..120).step_by(16) {
            assert!(!waiter.staging_probe_due(ms(t)));
            assert_eq!(waiter.on_busy(ms(t), Unchanged), WaitStep::ProbeReaders);
            let step = waiter.on_reader_probe(ms(t), LockContention::ReadersActive);
            assert!(matches!(step, WaitStep::Yield | WaitStep::Sleep(_)));
        }
        assert_eq!(waiter.on_busy(ms(120), Unchanged), WaitStep::TimedOut);

        let mut mixed = auto();
        assert_eq!(mixed.on_busy(ms(3), Unchanged), WaitStep::EnterDualShard);
        assert_eq!(mixed.on_busy(ms(115), Primary), WaitStep::Yield);
        assert_eq!(mixed.on_busy(ms(125), Unchanged), WaitStep::Sleep(us(100)));
        assert_eq!(mixed.on_busy(ms(175), Unchanged), WaitStep::TimedOut);
    }

    #[test]
    fn loss_write_skips_primary_and_reader_probe_and_caps_at_hard_limit() {
        let mut waiter = ProgressWaiter::new(WaitBudgets::LOSS_WRITE, ms(0));
        assert_eq!(waiter.phase(), WaitPhase::DualShard);
        assert_eq!(waiter.on_busy(ms(5), Unchanged), WaitStep::Yield);
        assert_eq!(waiter.on_busy(ms(8), Unchanged), WaitStep::TimedOut);

        let mut progressing = ProgressWaiter::new(WaitBudgets::LOSS_WRITE, ms(0));
        for t in [4, 54, 104] {
            assert!(matches!(
                progressing.on_busy(ms(t), Primary),
                WaitStep::Yield | WaitStep::Sleep(_)
            ));
        }
        assert_eq!(progressing.on_busy(ms(120), Primary), WaitStep::TimedOut);
    }

    #[test]
    fn staged_loss_write_bridges_one_flush_and_cannot_renew() {
        let mut waiter = ProgressWaiter::new(WaitBudgets::LOSS_WRITE, ms(500));
        assert!(!waiter.staging_probe_due(ms(507)));
        assert!(waiter.staging_probe_due(ms(508)));
        waiter.on_staged_write();
        assert_eq!(waiter.on_busy(ms(550), Unchanged), WaitStep::Yield);
        assert!(!waiter.staging_probe_due(ms(560)));
        waiter.on_staged_write();
        assert_eq!(waiter.on_busy(ms(560), Unchanged), WaitStep::TimedOut);
    }
}

//! One CPU budget shared by outer workers and their Cargo or libtest children.
use super::arena::MAX_LAYER_F_WORKERS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JobBudget(usize);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Allocation {
    pub workers: usize,
    pub per_worker: usize,
}

impl JobBudget {
    pub fn new(
        requested: Option<usize>,
        available: usize,
        cargo_jobs: Option<&str>,
    ) -> Result<Self, &'static str> {
        let jobs = requested.unwrap_or_else(|| available.clamp(1, 6));
        if !(1..=16).contains(&jobs) {
            return Err("jobs must be in 1..=16");
        }
        let Some(raw) = cargo_jobs else {
            return Ok(Self(jobs));
        };
        let limit = raw
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=16).contains(n))
            .ok_or("CARGO_BUILD_JOBS must be in 1..=16")?;
        Ok(Self(jobs.min(limit)))
    }

    pub fn total(self) -> usize {
        self.0
    }

    pub fn mutation_workers(self, selected: usize, shards: usize) -> usize {
        let limit = if selected >= 8 {
            MAX_LAYER_F_WORKERS
        } else {
            1
        };
        self.0.min(shards).min(limit)
    }

    pub fn split(self, capacity: usize) -> Allocation {
        let workers = self.0.min(capacity);
        Allocation {
            workers,
            per_worker: self.0 / workers.max(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_caps_both_default_and_explicit_jobs() -> Result<(), &'static str> {
        for (limit, automatic, explicit) in [
            (None, 6, 16),
            (Some("1"), 1, 1),
            (Some("2"), 2, 2),
            (Some("16"), 6, 16),
        ] {
            assert_eq!(JobBudget::new(None, 32, limit)?.total(), automatic);
            assert_eq!(JobBudget::new(Some(16), 32, limit)?.total(), explicit);
        }
        assert_eq!(JobBudget::new(Some(1), 8, Some("2"))?.total(), 1);
        assert_eq!(JobBudget::new(None, 2, Some("16"))?.total(), 2);
        Ok(())
    }

    #[test]
    fn invalid_caps_are_rejected_before_starting_workers() {
        for bad in ["", "0", "17", "-1", "many", "9999999999999999999999"] {
            for requested in [None, Some(1)] {
                assert!(JobBudget::new(requested, 4, Some(bad)).is_err());
            }
        }
    }

    #[test]
    fn mutation_slots_follow_selection_and_admission() -> Result<(), &'static str> {
        let single = JobBudget::new(Some(2), 6, Some("1"))?;
        assert_eq!(single.mutation_workers(42, 4), 1);
        let budget = JobBudget::new(Some(6), 6, Some("2"))?;
        assert_eq!(budget.mutation_workers(7, 4), 1);
        assert_eq!(budget.mutation_workers(8, 1), 1);
        assert_eq!(budget.mutation_workers(42, 4), 2);
        assert_eq!(
            budget.split(2),
            Allocation {
                workers: 2,
                per_worker: 1
            }
        );
        assert_eq!(
            budget.split(1),
            Allocation {
                workers: 1,
                per_worker: 2
            }
        );
        assert_eq!(budget.split(0).workers, 0);
        Ok(())
    }

    #[test]
    fn libtest_threads_fit_even_for_small_batches_and_odd_budgets() -> Result<(), &'static str> {
        for total in 1..=16 {
            let budget = JobBudget::new(Some(total), 6, None)?;
            for binaries in 1..=20 {
                let share = budget.split(binaries.min(8));
                assert_eq!(share.workers, total.min(binaries).min(8));
                assert_eq!(share.per_worker, total / share.workers);
                assert!(share.per_worker >= 1 && share.workers * share.per_worker <= total);
            }
        }
        Ok(())
    }
}

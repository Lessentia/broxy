//! UTF-8 details are a subset of existing invalid_utf8 reasons, never additional failures.
use super::{Call, Child, FailureReason, Stage};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Utf8FailureKind {
    InvalidSequence,
    IncompleteEof,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Utf8Counts {
    invalid_sequence: u64,
    incomplete_eof: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(try_from = "WireDay")]
pub struct Utf8Day {
    invalid_utf8: Utf8Counts,
    child_zero_invalid_utf8: Utf8Counts,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireDay {
    invalid_utf8: Utf8Counts,
    child_zero_invalid_utf8: Utf8Counts,
}

impl TryFrom<WireDay> for Utf8Day {
    type Error = &'static str;

    fn try_from(row: WireDay) -> Result<Self, Self::Error> {
        let all = row.invalid_utf8;
        let zero = row.child_zero_invalid_utf8;
        if zero.invalid_sequence > all.invalid_sequence || zero.incomplete_eof > all.incomplete_eof
        {
            return Err("child-zero UTF-8 detail exceeds its total");
        }
        Ok(Self {
            invalid_utf8: all,
            child_zero_invalid_utf8: zero,
        })
    }
}

pub type Utf8History = BTreeMap<u64, Utf8Day>;

impl Utf8Counts {
    fn increment(&mut self, kind: Utf8FailureKind) {
        let n = match kind {
            Utf8FailureKind::InvalidSequence => &mut self.invalid_sequence,
            Utf8FailureKind::IncompleteEof => &mut self.incomplete_eof,
        };
        *n = n.saturating_add(1);
    }

    fn merge(&mut self, other: &Self) {
        self.invalid_sequence = self.invalid_sequence.saturating_add(other.invalid_sequence);
        self.incomplete_eof = self.incomplete_eof.saturating_add(other.incomplete_eof);
    }
}

impl Utf8Day {
    pub fn observe(&mut self, kind: Utf8FailureKind, child: Child) {
        self.invalid_utf8.increment(kind);
        if child == Child::ExitZero {
            self.child_zero_invalid_utf8.increment(kind);
        }
    }

    /// Absence of detail means no observation, including on an older build.
    /// Preserve the exact legacy report shape for such windows.
    pub fn window(histories: &[Utf8History], today: u64, days: u64) -> Option<Self> {
        let mut result = None;
        let range = today.saturating_sub(days.saturating_sub(1))..=today;
        for (date, day) in histories.iter().flatten() {
            if range.contains(date) {
                let totals = result.get_or_insert_with(Self::default);
                totals.invalid_utf8.merge(&day.invalid_utf8);
                totals
                    .child_zero_invalid_utf8
                    .merge(&day.child_zero_invalid_utf8);
            }
        }
        result
    }
}

impl Call {
    pub fn utf8_failure(&self) -> Option<Utf8FailureKind> {
        if self.stage == Stage::InvalidUtf8 && self.failure_reason == FailureReason::InvalidUtf8 {
            self.utf8_kind
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn windows_saturate_each_detail_and_keep_child_zero_a_subset() -> Result<(), &'static str> {
        let mut active = Utf8Day::default();
        active.observe(Utf8FailureKind::IncompleteEof, Child::ExitNonzero);
        active.observe(Utf8FailureKind::InvalidSequence, Child::ExitZero);
        let mut previous = Utf8Day::default();
        previous.observe(Utf8FailureKind::IncompleteEof, Child::ExitZero);
        let mut full = Utf8Day::default();
        full.invalid_utf8.invalid_sequence = u64::MAX;
        let histories = [
            Utf8History::from([(93, previous), (100, active)]),
            Utf8History::from([(94, full)]),
        ];
        assert!(Utf8Day::window(&histories, 107, 7).is_none());
        let week = Utf8Day::window(&histories, 100, 7).ok_or("missing week")?;
        assert_eq!(week.invalid_utf8.invalid_sequence, u64::MAX);
        assert_eq!(week.invalid_utf8.incomplete_eof, 1);
        assert_eq!(week.child_zero_invalid_utf8.invalid_sequence, 1);
        assert_eq!(week.child_zero_invalid_utf8.incomplete_eof, 0);
        let month = Utf8Day::window(&histories, 100, 30).ok_or("missing month")?;
        assert_eq!(month.invalid_utf8.incomplete_eof, 2);
        assert_eq!(month.child_zero_invalid_utf8.incomplete_eof, 1);
        Ok(())
    }

    #[test]
    fn corrupt_child_zero_subtotals_are_rejected() {
        let impossible = json!({
            "invalid_utf8": {"invalid_sequence": 1, "incomplete_eof": 1},
            "child_zero_invalid_utf8": {"invalid_sequence": 0, "incomplete_eof": 2}
        });
        assert!(serde_json::from_value::<Utf8Day>(impossible).is_err());
    }
}

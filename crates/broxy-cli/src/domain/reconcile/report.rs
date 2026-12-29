//! Compact, zero-trace reconciliation report types and aggregation.
use super::{Entry, Group, Payload, Record};
use serde::Serialize;

const MAX_SAMPLES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Equal,
    Different,
    Ambiguous,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Scope {
    SelectedFields,
    SelectedFieldsAndAmount,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AmountMode {
    Disabled,
    Enabled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum SampleFilter {
    All,
    AmountMismatch,
    Changed,
    BeforeOnly,
    AfterOnly,
    Ambiguous,
}

impl SampleFilter {
    fn parse(raw: &str) -> Result<Self, &'static str> {
        match raw {
            "all" => Ok(Self::All),
            "amount-mismatch" => Ok(Self::AmountMismatch),
            "changed" => Ok(Self::Changed),
            "before-only" => Ok(Self::BeforeOnly),
            "after-only" => Ok(Self::AfterOnly),
            "ambiguous" => Ok(Self::Ambiguous),
            _ => Err(
                "invalid --only (expected all|amount-mismatch|changed|before-only|after-only|ambiguous)",
            ),
        }
    }

    fn matches(self, kind: Difference, amount_change: AmountChange) -> bool {
        match self {
            Self::All => true,
            Self::AmountMismatch => {
                kind == Difference::Changed && amount_change == AmountChange::Mismatch
            }
            Self::Changed => kind == Difference::Changed,
            Self::BeforeOnly => kind == Difference::BeforeOnly,
            Self::AfterOnly => kind == Difference::AfterOnly,
            Self::Ambiguous => kind == Difference::Ambiguous,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SampleQuery {
    filter: SampleFilter,
    offset: usize,
}

impl SampleQuery {
    pub(super) fn parse(only: Option<&str>, offset: Option<&str>) -> Result<Self, &'static str> {
        let filter = match only {
            Some(raw) => SampleFilter::parse(raw)?,
            None => SampleFilter::All,
        };
        let offset = match offset {
            Some(raw) => parse_offset(raw)?,
            None => 0,
        };
        Ok(Self { filter, offset })
    }

    pub(super) fn filter(self) -> SampleFilter {
        self.filter
    }

    fn window(self, matching: usize) -> Option<SampleWindow> {
        (self.filter != SampleFilter::All || self.offset > 0).then_some(SampleWindow {
            filter: self.filter,
            offset: self.offset,
            matching,
        })
    }

    fn paginate(self, mut samples: Vec<Sample>) -> (Option<SampleWindow>, Vec<Sample>, usize) {
        // Sampling by key would disclose relative order of private identifiers.
        samples.sort_unstable_by_key(|s| {
            (
                s.before.is_empty(),
                s.before.first().copied(),
                s.after.first().copied(),
            )
        });
        let matching = samples.len();
        let page: Vec<Sample> = samples
            .into_iter()
            .skip(self.offset)
            .take(MAX_SAMPLES)
            .collect();
        let omitted = matching.saturating_sub(self.offset.saturating_add(page.len()));
        (self.window(matching), page, omitted)
    }
}

fn parse_offset(raw: &str) -> Result<usize, &'static str> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid --offset (expected non-negative integer)");
    }
    raw.parse::<usize>()
        .map_err(|_| "invalid --offset (expected non-negative integer)")
}

#[derive(Serialize)]
pub(super) struct SampleWindow {
    pub filter: SampleFilter,
    pub offset: usize,
    pub matching: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AmountChange {
    Same,
    Mismatch,
}

#[derive(Serialize)]
pub(super) struct Report {
    pub schema: &'static str,
    pub verdict: Verdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    pub before_rows: usize,
    pub after_rows: usize,
    #[serde(flatten)]
    pub counts: Counts,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amounts: Option<Amounts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_changes: Option<Vec<usize>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample_window: Option<SampleWindow>,
    pub samples: Vec<Sample>,
    pub omitted: usize,
}

#[derive(Default, Serialize)]
pub(super) struct Counts {
    pub matched: usize,
    pub changed: usize,
    pub before_only: usize,
    pub after_only: usize,
    pub before_duplicates: usize,
    pub after_duplicates: usize,
    pub ambiguous_keys: usize,
}

#[derive(Serialize)]
pub(super) struct Amounts {
    pub mismatches: usize,
    pub net_delta_minor: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Difference {
    BeforeOnly,
    AfterOnly,
    Changed,
    Ambiguous,
}

#[derive(Serialize)]
pub(super) struct Sample {
    pub kind: Difference,
    pub before: Vec<usize>,
    pub after: Vec<usize>,
}

pub(super) struct Summary {
    counts: Counts,
    mismatches: usize,
    delta: i128,
    field_changes: Option<Vec<usize>>,
    query: SampleQuery,
    samples: Vec<Sample>,
}

impl Summary {
    pub(super) fn new(selected_count: Option<usize>, query: SampleQuery) -> Self {
        Self {
            counts: Counts::default(),
            mismatches: 0,
            delta: 0,
            field_changes: selected_count.map(|count| vec![0; count]),
            query,
            samples: Vec::new(),
        }
    }

    pub(super) fn observe(&mut self, group: &Group) -> Result<(), &'static str> {
        let c = &mut self.counts;
        c.before_duplicates += group.before.len().saturating_sub(1);
        c.after_duplicates += group.after.len().saturating_sub(1);
        let (kind, amount_change) = match (group.before.as_slice(), group.after.as_slice()) {
            ([old], [new]) if old.record == new.record => {
                c.matched += 1;
                return Ok(());
            }
            ([old], [new]) => {
                c.changed += 1;
                let amount_change = self.observe_pair(&old.record, &new.record)?;
                (Difference::Changed, amount_change)
            }
            ([_], []) => {
                c.before_only += 1;
                (Difference::BeforeOnly, AmountChange::Same)
            }
            ([], [_]) => {
                c.after_only += 1;
                (Difference::AfterOnly, AmountChange::Same)
            }
            ([_, _, ..], _) | (_, [_, _, ..]) => {
                c.ambiguous_keys += 1;
                (Difference::Ambiguous, AmountChange::Same)
            }
            ([], []) => return Err("empty reconciliation group"),
        };
        if self.query.filter().matches(kind, amount_change) {
            self.samples.push(Sample {
                kind,
                before: positions(&group.before),
                after: positions(&group.after),
            });
        }
        Ok(())
    }

    fn observe_pair(&mut self, old: &Record, new: &Record) -> Result<AmountChange, &'static str> {
        let amount_change = match (old.amount, new.amount) {
            (Some(a), Some(b)) if a != b => {
                self.mismatches += 1;
                let change = i128::from(b) - i128::from(a);
                self.delta = self.delta.checked_add(change).ok_or("amount overflow")?;
                AmountChange::Mismatch
            }
            (Some(_), Some(_)) | (None, None) => AmountChange::Same,
            (Some(_), None) | (None, Some(_)) => return Err("inconsistent amount mode"),
        };
        if let (Payload::Selected(before), Payload::Selected(after), Some(counts)) =
            (&old.payload, &new.payload, self.field_changes.as_mut())
        {
            for ((count, left), right) in counts.iter_mut().zip(before).zip(after) {
                if left != right {
                    *count += 1;
                }
            }
        }
        Ok(amount_change)
    }

    pub(super) fn finish(
        self,
        before_rows: usize,
        after_rows: usize,
        scope: Option<Scope>,
        amount_mode: AmountMode,
    ) -> Result<Report, &'static str> {
        let verdict = if self.counts.ambiguous_keys > 0 {
            Verdict::Ambiguous
        } else if self.counts.matched == before_rows && self.counts.matched == after_rows {
            Verdict::Equal
        } else {
            Verdict::Different
        };
        let amounts = match amount_mode {
            AmountMode::Disabled => None,
            AmountMode::Enabled => {
                let net = i64::try_from(self.delta).map_err(|_| "amount overflow")?;
                Some(Amounts {
                    mismatches: self.mismatches,
                    net_delta_minor: (self.counts.matched + self.counts.changed > 0)
                        .then(|| net.to_string()),
                })
            }
        };
        let (sample_window, samples, omitted) = self.query.paginate(self.samples);
        Ok(Report {
            schema: "broxy.reconcile.v1",
            verdict,
            scope,
            before_rows,
            after_rows,
            counts: self.counts,
            amounts,
            field_changes: self.field_changes,
            sample_window,
            samples,
            omitted,
        })
    }
}

fn positions(entries: &[Entry]) -> Vec<usize> {
    entries.iter().take(2).map(|entry| entry.position).collect()
}

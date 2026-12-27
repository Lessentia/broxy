use super::{Fact, Health, INVALID, NodeAgg, parse_facts};
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "UPPERCASE")]
enum Verdict {
    Healthy,
    Improved,
    #[default]
    Unchanged,
    Regressed,
    Incomplete,
    Uncertain,
}

#[derive(Default, Serialize)]
struct CompareReport {
    schema: &'static str,
    before_total: usize,
    after_total: usize,
    before_failing: usize,
    after_failing: usize,
    after_unknown: usize,
    resolved_nodes: usize,
    regressed_nodes: usize,
    unchanged_failing_nodes: usize,
    still_healthy_nodes: usize,
    uncertain_nodes: usize,
    added_nodes: usize,
    added_failing_nodes: usize,
    removed_nodes: usize,
    missing_failing_nodes: usize,
    conflicting_nodes: usize,
    digest_changed_nodes: usize,
    verdict: Verdict,
}

impl CompareReport {
    fn compute_verdict(&self, after_healthy: usize) -> Verdict {
        if self.regressed_nodes > 0
            || self.added_failing_nodes > 0
            || self.after_failing > self.before_failing
        {
            Verdict::Regressed
        } else if self.missing_failing_nodes > 0 {
            Verdict::Incomplete
        } else if self.after_failing > 0 {
            if self.resolved_nodes > 0
                && self.removed_nodes == 0
                && self.after_unknown == 0
                && self.uncertain_nodes == 0
            {
                Verdict::Improved
            } else {
                Verdict::Unchanged
            }
        } else if self.removed_nodes > 0 {
            Verdict::Incomplete
        } else if self.after_unknown > 0
            || self.uncertain_nodes > 0
            || after_healthy == 0
            || (self.before_failing > 0 && self.resolved_nodes == 0)
        {
            Verdict::Uncertain
        } else {
            Verdict::Healthy
        }
    }
}

/// Compares a baseline batch against an updated batch locally with positive-proof recovery rules.
pub fn compare(before_input: &[u8], after_input: &[u8]) -> Result<String, &'static str> {
    let (before, after) = (parse_facts(before_input)?, parse_facts(after_input)?);
    let after_healthy = after
        .iter()
        .filter(|f| f.diag.health == Health::Healthy)
        .count();
    let (map_before, map_after) = (aggregate_nodes(&before), aggregate_nodes(&after));
    let mut r = CompareReport {
        schema: "broxy.compare.v2",
        before_total: before.len(),
        after_total: after.len(),
        before_failing: before
            .iter()
            .filter(|f| f.diag.health == Health::Failing)
            .count(),
        after_failing: after
            .iter()
            .filter(|f| f.diag.health == Health::Failing)
            .count(),
        after_unknown: after
            .iter()
            .filter(|f| f.diag.health == Health::Unknown)
            .count(),
        conflicting_nodes: map_after.values().filter(|a| a.is_conflicting()).count(),
        ..CompareReport::default()
    };
    for (node, b) in &map_before {
        match map_after.get(node) {
            None => {
                r.removed_nodes += 1;
                if b.health() == Health::Failing {
                    r.missing_failing_nodes += 1;
                }
            }
            Some(a) => {
                match (b.health(), a.health()) {
                    (Health::Failing, Health::Healthy) => r.resolved_nodes += 1,
                    (Health::Failing, Health::Failing) => r.unchanged_failing_nodes += 1,
                    (Health::Healthy, Health::Healthy) => r.still_healthy_nodes += 1,
                    (Health::Unknown, Health::Healthy) => {}
                    (Health::Healthy | Health::Unknown, Health::Failing) => r.regressed_nodes += 1,
                    (Health::Failing | Health::Healthy | Health::Unknown, Health::Unknown) => {
                        r.uncertain_nodes += 1
                    }
                }
                if !b.digests.is_empty() && !a.digests.is_empty() && b.digests != a.digests {
                    r.digest_changed_nodes += 1;
                }
            }
        }
    }
    for (node, a) in &map_after {
        if !map_before.contains_key(node) {
            r.added_nodes += 1;
            match a.health() {
                Health::Failing => r.added_failing_nodes += 1,
                Health::Unknown => r.uncertain_nodes += 1,
                Health::Healthy => {}
            }
        }
    }
    // A named recovery cannot account for an unrelated, anonymous failure.
    let verdict = r.compute_verdict(after_healthy);
    r.verdict = if matches!(verdict, Verdict::Healthy | Verdict::Improved)
        && before
            .iter()
            .chain(&after)
            .any(|f| f.node.is_none() && f.diag.health == Health::Failing)
    {
        Verdict::Uncertain
    } else {
        verdict
    };
    serde_json::to_string(&r).map_err(|_| INVALID)
}

fn aggregate_nodes(facts: &[Fact]) -> HashMap<String, NodeAgg> {
    let mut out: HashMap<String, NodeAgg> = HashMap::new();
    for fact in facts {
        if let Some(node) = &fact.node {
            out.entry(node.clone()).or_default().record(fact);
        }
    }
    out
}

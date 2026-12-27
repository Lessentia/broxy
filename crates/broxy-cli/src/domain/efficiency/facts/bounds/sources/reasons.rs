use crate::domain::efficiency::{Drill, Labels, Purpose, Reason, Switch};
use std::collections::BTreeMap;

fn split_drill(iter: impl Iterator<Item = (Reason, u128)>) -> (u128, u128, u128) {
    let (mut forced, mut other, mut unknown) = (0u128, 0u128, 0u128);
    for (reason, n) in iter {
        // Reuse the exact classifier that produced the legacy log histogram.
        let bucket = Labels {
            purpose: Purpose::Drill,
            reason,
            switch: Switch::Unknown,
        }
        .drill();
        match bucket {
            Drill::Forced => forced += n,
            Drill::Other => other += n,
            Drill::Unknown => unknown += n,
        }
    }
    (forced, other, unknown)
}

pub(super) fn split_drill_map(row: Option<&BTreeMap<Reason, u64>>) -> (u128, u128, u128) {
    row.map_or((0, 0, 0), |map| {
        split_drill(map.iter().map(|(&r, &n)| (r, u128::from(n))))
    })
}

pub(super) fn unattr_drill_floors(
    legacy: Option<&BTreeMap<Reason, u64>>,
    companion: &BTreeMap<Reason, u128>,
) -> (u128, u128, u128) {
    legacy.map_or((0, 0, 0), |map| {
        split_drill(map.iter().map(|(&r, &lv)| {
            (
                r,
                u128::from(lv).saturating_sub(companion.get(&r).copied().unwrap_or(0)),
            )
        }))
    })
}

pub(super) fn unattr_reason_floor(
    legacy: Option<&BTreeMap<Reason, u64>>,
    companion: &BTreeMap<Reason, u128>,
) -> u128 {
    legacy.map_or(0, |map| {
        map.iter().fold(0u128, |acc, (&r, &lv)| {
            acc + u128::from(lv).saturating_sub(companion.get(&r).copied().unwrap_or(0))
        })
    })
}

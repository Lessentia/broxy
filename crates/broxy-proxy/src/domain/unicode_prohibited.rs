//! Complete Unicode 15.1.0 RFC 4518 §2.4 prohibited scalar ranges (`Cn` unassigned, `Co` private-use,
//! non-characters, `U+0340..=U+0341`, and `U+FFFD` — 962,189 scalars across 707 sorted inclusive ranges).

mod lower;
mod middle;
mod upper;

// Equal-size blocks preserve a single sorted slice for binary search.
const BLOCKS: [[(u32, u32); 101]; 7] = [
    lower::FROM_0340,
    lower::FROM_0C3A,
    lower::FROM_1941,
    middle::FROM_AB27,
    middle::FROM_10A59,
    upper::FROM_11D3E,
    upper::FROM_1E13E,
];
const PROHIBITED_RANGES: &[(u32, u32)] = BLOCKS.as_flattened();

/// Return `true` iff `ch` is prohibited under RFC 4518 §2.4 in Unicode 15.1.0.
pub(crate) fn is_prohibited_unicode_15_1(ch: char) -> bool {
    let cp = u32::from(ch);
    let idx = PROHIBITED_RANGES.partition_point(|&(_, end)| end < cp);
    PROHIBITED_RANGES
        .get(idx)
        .is_some_and(|&(start, end)| (start..=end).contains(&cp))
}

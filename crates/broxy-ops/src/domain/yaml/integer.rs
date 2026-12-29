//! Exact identities for positive integers outside the u128 range.
use super::Id;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

pub(super) enum Radix {
    Hex,
    Octal,
}

impl Radix {
    pub(super) fn canonical(self, input: &str) -> Option<String> {
        let base = match self {
            Self::Hex => 16,
            Self::Octal => 8,
        };
        if input.is_empty() || !input.chars().all(|digit| digit.is_digit(base)) {
            return None;
        }
        let digits = input.trim_start_matches('0');
        if digits.is_empty() {
            return Some("0".into());
        }
        if let Ok(value) = u128::from_str_radix(digits, base) {
            return Some(value.to_string());
        }
        match self {
            Self::Hex => Some(format!("0x{}", digits.to_ascii_lowercase())),
            Self::Octal => octal_to_hex(digits),
        }
    }
}

fn octal_to_hex(digits: &str) -> Option<String> {
    // Four octal digits encode exactly three hex digits. Only the first
    // group may omit leading zeroes.
    let first = (digits.len().checked_sub(1)? % 4) + 1;
    let (head, rest) = digits.split_at_checked(first)?;
    let mut hex = format!("0x{:x}", u16::from_str_radix(head, 8).ok()?);
    for chunk in rest.as_bytes().as_chunks::<4>().0 {
        let group = std::str::from_utf8(chunk).ok()?;
        let value = u16::from_str_radix(group, 8).ok()?;
        write!(hex, "{value:03x}").ok()?;
    }
    Some(hex)
}

fn hex_to_decimal(digits: &str) -> Option<String> {
    // Each 15-digit chunk multiplies by at most 2^60. Both that factor
    // and the carry fit in one base-10^19 limb, and the product fits u128.
    const BASE: u128 = 10_000_000_000_000_000_000;
    let mut limbs = vec![0u128];
    for chunk in digits.as_bytes().chunks(15) {
        let shift = 4 * chunk.len();
        let mut carry = u128::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
        for limb in &mut limbs {
            let wide = (*limb << shift) + carry;
            *limb = wide % BASE;
            carry = wide / BASE;
        }
        if carry != 0 {
            limbs.push(carry);
        }
    }
    let mut decimal = limbs.pop()?.to_string();
    for limb in limbs.iter().rev() {
        write!(decimal, "{limb:019}").ok()?;
    }
    Some(decimal)
}

#[derive(Default)]
pub(super) struct LargeIntegers {
    // The table owns decimal spellings and aliases already matched by length.
    ids: HashMap<String, Id>,
    decimal_lengths: BTreeSet<usize>,
    pending: BTreeMap<usize, HashMap<String, Id>>,
    count: usize,
}

impl LargeIntegers {
    pub(super) fn len(&self) -> usize {
        self.count
    }

    pub(super) fn intern(&mut self, value: String, fresh: Id) -> Option<Id> {
        if let Some(id) = self.ids.get(&value) {
            return Some(*id);
        }
        let id = if let Some(hex) = value.strip_prefix("0x") {
            let digits = hex.len();
            self.intern_hex(value, digits, fresh)?
        } else {
            self.resolve_pending(value.len())?;
            *self.ids.entry(value).or_insert(fresh)
        };
        if id == fresh {
            self.count += 1;
        }
        Some(id)
    }

    fn intern_hex(&mut self, value: String, digits: usize, fresh: Id) -> Option<Id> {
        // For positive normalized integers, 10 < 16 < 100 implies that
        // H significant hex digits need between H and 2H decimal digits.
        let possible = digits..=digits.saturating_mul(2);
        if self.decimal_lengths.range(possible).next().is_none() {
            let group = self.pending.entry(digits).or_default();
            return Some(*group.entry(value).or_insert(fresh));
        }
        let decimal = hex_to_decimal(value.strip_prefix("0x")?)?;
        let id = *self.ids.entry(decimal).or_insert(fresh);
        self.ids.insert(value, id);
        Some(id)
    }

    fn resolve_pending(&mut self, digits: usize) -> Option<()> {
        if !self.decimal_lengths.insert(digits) {
            return Some(());
        }
        // Invert H <= D <= 2H. Each deferred group moves at most once.
        // Only hex values are converted, so even an enormous decimal stays linear.
        let possible = digits.div_ceil(2)..=digits;
        while let Some((&width, _)) = self.pending.range(possible.clone()).next() {
            for (hex, id) in self.pending.remove(&width)? {
                let decimal = hex_to_decimal(hex.strip_prefix("0x")?)?;
                self.ids.insert(decimal, id);
                self.ids.insert(hex, id);
            }
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::LargeIntegers;

    #[test]
    fn unrelated_lengths_stay_deferred_in_either_order() {
        let hex = "0x100000000000000000000000000000000";
        let equivalent = format!("{}{}", u128::MAX / 10, u128::MAX % 10 + 1);
        for digits in [16_000, 32_000, 64_000, 128_000] {
            for hex_first in [false, true] {
                let mut table = LargeIntegers::default();
                let decimal = "9".repeat(digits);
                let (first, second) = if hex_first {
                    (hex, decimal.as_str())
                } else {
                    (decimal.as_str(), hex)
                };
                assert_eq!(table.intern(first.into(), 0), Some(0));
                assert_eq!(table.intern(second.into(), 1), Some(1));
                let expected = usize::from(!hex_first);
                assert_eq!(table.intern(hex.into(), 2), Some(expected));
                assert_eq!(table.pending.len(), 1);
                assert!(table.ids.contains_key(&decimal));
                assert_eq!(table.intern(equivalent.to_owned(), 2), Some(expected));
                assert!(table.pending.is_empty());
                assert_eq!(table.len(), 2);
            }
        }
    }
}

//! Compare folded field names from the end without allocating a normalized copy.

pub(super) const fn letter_mask(mut letters: &[u8]) -> u32 {
    let mut mask = 0u32;
    while let [byte, rest @ ..] = letters {
        if byte.is_ascii_lowercase() {
            mask |= 1u32 << (*byte - b'a');
        }
        letters = rest;
    }
    mask
}

#[inline]
const fn in_letter_mask(mask: u32, byte: u8) -> bool {
    let lower = byte.to_ascii_lowercase();
    lower.is_ascii_lowercase() && (mask & (1u32 << (lower - b'a'))) != 0
}

#[inline]
const fn is_boundary(prev: u8, curr: u8) -> bool {
    !matches!(curr, b'_' | b'-')
        && (matches!(prev, b'_' | b'-' | b'.')
            || prev.is_ascii_lowercase() && curr.is_ascii_uppercase())
}

#[inline]
fn trim_trailing_seps(bytes: &[u8]) -> usize {
    let mut pos = bytes.len();
    while let Some(next) = pos.checked_sub(1)
        && matches!(bytes.get(next), Some(b'_' | b'-'))
    {
        pos = next;
    }
    pos
}

/// Yields the previous virtual byte of `field_name(key)` without allocation.
/// UTF-8 leading bytes (`0xC5`, `0xE2`) never occur as continuation bytes, so
/// `[0xC5, 0xBF]` and `[0xE2, 0x84, 0xAA]` uniquely identify `'ſ'` and `'K'`.
#[inline]
fn prev_folded_byte(bytes: &[u8], pos: &mut usize) -> Option<u8> {
    let next = pos.checked_sub(1)?;
    let byte = *bytes.get(next)?;
    if byte < 0x80 {
        *pos = next;
        return Some(byte);
    }
    if byte == 0xBF
        && let Some(prev) = next.checked_sub(1)
        && bytes.get(prev) == Some(&0xC5)
    {
        *pos = prev;
        return Some(b's');
    }
    if byte == 0xAA
        && let Some(start) = next.checked_sub(2)
        && bytes.get(start..next) == Some([0xE2, 0x84].as_slice())
    {
        *pos = start;
        return Some(b'k');
    }
    *pos = next;
    Some(byte)
}

#[inline]
pub(super) fn scan_key<const MAX_LEN: usize>(
    key: &str,
    last_mask: u32,
    is_exact: impl Fn(&[u8]) -> bool,
    is_suffix: impl Fn(&[u8]) -> bool,
) -> bool {
    let bytes = key.as_bytes();
    let mut pos = trim_trailing_seps(bytes);
    let Some(last) = prev_folded_byte(bytes, &mut pos) else {
        return false;
    };
    if !in_letter_mask(last_mask, last) {
        return false;
    }

    let mut buf = [0u8; MAX_LEN];
    let Some(slot) = buf.get_mut(MAX_LEN - 1) else {
        return false;
    };
    *slot = last.to_ascii_lowercase();
    let mut len = 1usize;
    let mut curr = last;

    while let Some(prev) = prev_folded_byte(bytes, &mut pos) {
        if is_boundary(prev, curr) && len >= 2 && buf.get(MAX_LEN - len..).is_some_and(&is_suffix) {
            return true;
        }
        if matches!(prev, b'_' | b'-') {
            curr = prev;
        } else if prev.is_ascii_alphabetic() {
            if len == MAX_LEN {
                return false;
            }
            len += 1;
            let Some(slot) = buf.get_mut(MAX_LEN - len) else {
                return false;
            };
            *slot = prev.to_ascii_lowercase();
            curr = prev;
        } else {
            return false;
        }
    }
    len >= 2 && buf.get(MAX_LEN - len..).is_some_and(is_exact)
}

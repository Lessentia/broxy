//! Pure Safe Rust LZ4-style block codec for in-memory compressed log blocks.
//!
//! RAM-only layout: `token = (lit_nib << 4) | match_nib`, optional varint tail (`255..rem`)
//! when `lit_nib == 15`, literal bytes, then (unless at input end with `match_nib == 0`)
//! 2-byte LE `offset` (`1..=65535`) and optional varint tail for `match_len - 4`.

const MIN_MATCH: usize = 4;
const HASH_SIZE: usize = 1 << 12;
const HASH_SHIFT: u32 = 20;
const HASH_MULT: u32 = 2_654_435_761;
const EMPTY_SLOT: u16 = u16::MAX;
const MAX_BLOCK_BYTES: usize = 65_534;
const MIN_COMPRESS_INPUT: usize = 16;
const MIN_SAVINGS_BYTES: usize = 16;
const TAIL_LITERAL_MARGIN: usize = 5;

/// Compresses one in-memory block (`<= 65534` bytes); returns `None` if savings `< 16` bytes.
#[must_use]
pub fn compress_block(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() < MIN_COMPRESS_INPUT || input.len() > MAX_BLOCK_BYTES {
        return None;
    }
    let mut table = [EMPTY_SLOT; HASH_SIZE];
    let mut out = Vec::with_capacity(input.len() / 2);
    let (mut anchor, mut pos) = (0usize, 0usize);
    let match_limit = input.len().saturating_sub(TAIL_LITERAL_MARGIN);
    while pos < match_limit {
        let Some(cand) = probe_table(input, pos, &mut table) else {
            pos = pos.saturating_add(1usize.saturating_add(pos.saturating_sub(anchor) >> 7));
            continue;
        };
        let Some(match_len) = extend_match(input, cand, pos) else {
            pos = pos.saturating_add(1usize.saturating_add(pos.saturating_sub(anchor) >> 7));
            continue;
        };
        let offset = u16::try_from(pos.saturating_sub(cand)).ok()?;
        emit_sequence(&mut out, input.get(anchor..pos)?, offset, match_len);
        pos = pos.saturating_add(match_len);
        anchor = pos;
        if pos >= 2 && pos < match_limit {
            record_position(input, pos - 2, &mut table);
        }
    }
    if anchor < input.len() {
        emit_literals(&mut out, input.get(anchor..)?, 0);
    }
    (out.len().saturating_add(MIN_SAVINGS_BYTES) < input.len()).then_some(out)
}

/// Decompresses a block produced by [`compress_block`] into `out`, enforcing exact `expected_len`.
pub fn decompress_block_into(
    input: &[u8],
    expected_len: usize,
    out: &mut Vec<u8>,
) -> Result<(), &'static str> {
    out.clear();
    if out.capacity() < expected_len {
        out.reserve(expected_len);
    }
    let mut cursor = 0usize;
    while cursor < input.len() {
        let token = *input.get(cursor).ok_or("truncated lz token")?;
        cursor += 1;
        let lit_base = usize::from(token >> 4);
        let lit_len = if lit_base == 15 {
            read_len_tail(input, &mut cursor, lit_base)?
        } else {
            lit_base
        };
        copy_literals(input, &mut cursor, lit_len, expected_len, out)?;
        if cursor == input.len() {
            if (token & 0x0F) != 0 {
                return Err("truncated lz match");
            }
            break;
        }
        copy_match(input, &mut cursor, token & 0x0F, expected_len, out)?;
    }
    if out.len() != expected_len {
        return Err("lz length mismatch");
    }
    Ok(())
}

fn hash4(input: &[u8], pos: usize) -> Option<usize> {
    let slice = input.get(pos..pos.checked_add(4)?)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    let idx = u32::from_le_bytes(arr).wrapping_mul(HASH_MULT) >> HASH_SHIFT;
    usize::try_from(idx).ok()
}

fn record_position(input: &[u8], pos: usize, table: &mut [u16; HASH_SIZE]) {
    if let Some(h) = hash4(input, pos)
        && let Some(slot) = table.get_mut(h)
        && let Ok(encoded) = u16::try_from(pos)
    {
        *slot = encoded;
    }
}

fn probe_table(input: &[u8], pos: usize, table: &mut [u16; HASH_SIZE]) -> Option<usize> {
    let slot = table.get_mut(hash4(input, pos)?)?;
    let prev = *slot;
    *slot = u16::try_from(pos).ok()?;
    if prev == EMPTY_SLOT {
        return None;
    }
    let cand = usize::from(prev);
    (cand < pos).then_some(cand)
}

fn extend_match(input: &[u8], cand: usize, pos: usize) -> Option<usize> {
    let head_a = input.get(cand..cand.checked_add(MIN_MATCH)?)?;
    let head_b = input.get(pos..pos.checked_add(MIN_MATCH)?)?;
    if head_a != head_b {
        return None;
    }
    let (mut len, max_len) = (MIN_MATCH, input.len().saturating_sub(pos));
    while len.saturating_add(8) <= max_len {
        let Some(a) = input.get(cand + len..cand + len + 8) else {
            break;
        };
        let Some(b) = input.get(pos + len..pos + len + 8) else {
            break;
        };
        if a != b {
            break;
        }
        len += 8;
    }
    while len < max_len {
        let Some(a) = input.get(cand + len) else {
            break;
        };
        let Some(b) = input.get(pos + len) else { break };
        if a != b {
            break;
        }
        len += 1;
    }
    Some(len)
}

fn write_len_tail(out: &mut Vec<u8>, mut extra: usize) {
    while extra >= 255 {
        out.push(255);
        extra -= 255;
    }
    if let Ok(rem) = u8::try_from(extra) {
        out.push(rem);
    }
}

fn emit_literals(out: &mut Vec<u8>, literals: &[u8], match_nib: u8) {
    let lit_len = literals.len();
    let lit_nib = u8::try_from(lit_len.min(15)).unwrap_or(15);
    out.push((lit_nib << 4) | (match_nib & 0x0F));
    if lit_len >= 15 {
        write_len_tail(out, lit_len - 15);
    }
    out.extend_from_slice(literals);
}

fn emit_sequence(out: &mut Vec<u8>, literals: &[u8], offset: u16, match_len: usize) {
    let match_extra = match_len.saturating_sub(MIN_MATCH);
    let match_nib = u8::try_from(match_extra.min(15)).unwrap_or(15);
    emit_literals(out, literals, match_nib);
    out.extend_from_slice(&offset.to_le_bytes());
    if match_extra >= 15 {
        write_len_tail(out, match_extra - 15);
    }
}

fn read_len_tail(
    input: &[u8],
    cursor: &mut usize,
    mut total: usize,
) -> Result<usize, &'static str> {
    loop {
        let byte = *input.get(*cursor).ok_or("truncated lz length")?;
        *cursor += 1;
        total = total
            .checked_add(usize::from(byte))
            .ok_or("lz length overflow")?;
        if byte != 255 {
            return Ok(total);
        }
    }
}

fn copy_literals(
    input: &[u8],
    cursor: &mut usize,
    lit_len: usize,
    expected_len: usize,
    out: &mut Vec<u8>,
) -> Result<(), &'static str> {
    let lit_end = cursor.checked_add(lit_len).ok_or("lz literal overflow")?;
    let lits = input.get(*cursor..lit_end).ok_or("truncated lz literals")?;
    if out
        .len()
        .checked_add(lit_len)
        .is_none_or(|n| n > expected_len)
    {
        return Err("lz output overflow");
    }
    out.extend_from_slice(lits);
    *cursor = lit_end;
    Ok(())
}

fn copy_match(
    input: &[u8],
    cursor: &mut usize,
    match_nib: u8,
    expected_len: usize,
    out: &mut Vec<u8>,
) -> Result<(), &'static str> {
    let off_end = cursor.checked_add(2).ok_or("lz offset overflow")?;
    let off_slice = input.get(*cursor..off_end).ok_or("truncated lz offset")?;
    let off_arr: [u8; 2] = off_slice.try_into().map_err(|_| "truncated lz offset")?;
    let offset = usize::from(u16::from_le_bytes(off_arr));
    *cursor = off_end;
    if offset == 0 || offset > out.len() {
        return Err("invalid lz offset");
    }
    let base = usize::from(match_nib);
    let extra = if base == 15 {
        read_len_tail(input, cursor, base)?
    } else {
        base
    };
    let match_len = extra
        .checked_add(MIN_MATCH)
        .ok_or("lz match length overflow")?;
    if out
        .len()
        .checked_add(match_len)
        .is_none_or(|n| n > expected_len)
    {
        return Err("lz output overflow");
    }
    let mut src = out.len().checked_sub(offset).ok_or("invalid lz offset")?;
    if offset >= match_len {
        let end = src.checked_add(match_len).ok_or("lz match overflow")?;
        out.extend_from_within(src..end);
    } else {
        for _ in 0..match_len {
            let byte = *out.get(src).ok_or("invalid lz offset")?;
            out.push(byte);
            src += 1;
        }
    }
    Ok(())
}

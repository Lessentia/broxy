use zeroize::Zeroize;

pub(super) const CHUNK_BYTES: usize = 2048;

pub(super) const fn is_label_separator(ch: char) -> bool {
    matches!(ch, '_' | '-' | ' ' | '.' | '/' | '\\')
}

pub(super) struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    pub(super) const fn new() -> Self {
        Self {
            buf: [0_u8; N],
            len: 0,
        }
    }

    pub(super) fn push_char(&mut self, ch: char) -> Option<()> {
        let need = ch.len_utf8();
        let dst = self.buf.get_mut(self.len..self.len + need)?;
        ch.encode_utf8(dst);
        self.len += need;
        Some(())
    }

    pub(super) fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(self.buf.get(..self.len)?).ok()
    }
}

impl<const N: usize> Drop for StackBuf<N> {
    fn drop(&mut self) {
        if let Some(used) = self.buf.get_mut(..self.len) {
            used.zeroize();
        }
    }
}

/// Zero-init, zero-alloc exact byte check equivalent to `text.chars().any(is_invisible)`.
pub(super) fn contains_invisible(text: &str) -> bool {
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if !matches!(b, 0xC2 | 0xE2 | 0xEF) {
            continue;
        }
        let pair = (bytes.get(i + 1).copied(), bytes.get(i + 2).copied());
        if (b == 0xC2 && pair.0 == Some(0xAD))
            || (b == 0xE2
                && matches!(
                    pair,
                    (Some(0x80), Some(0x8B..=0x8D)) | (Some(0x81), Some(0xA0))
                ))
            || (b == 0xEF && pair == (Some(0xBB), Some(0xBF)))
        {
            return true;
        }
    }
    false
}

pub(super) struct FoldScratch {
    compact: [u8; CHUNK_BYTES],
    orig_pos: [u16; CHUNK_BYTES],
}

impl FoldScratch {
    pub(super) const fn new() -> Self {
        Self {
            compact: [0_u8; CHUNK_BYTES],
            orig_pos: [0_u16; CHUNK_BYTES],
        }
    }

    /// Every trigger starts on a UTF-8 boundary. Map those bytes back to
    /// the input for card pairs, including pairs that span two chunks.
    pub(super) fn fold_chunk(&mut self, chunk: &str) -> Option<(&[u8], &[u16])> {
        let mut len = 0;
        for (pos, ch) in chunk.char_indices() {
            if is_label_separator(ch) {
                continue;
            }
            let folded = fold_char(ch)?;
            let end = len + folded.len_utf8();
            folded.encode_utf8(self.compact.get_mut(len..end)?);
            *self.orig_pos.get_mut(len)? = u16::try_from(pos).ok()?;
            len = end;
        }
        Some((self.compact.get(..len)?, self.orig_pos.get(..len)?))
    }
}

impl Drop for FoldScratch {
    fn drop(&mut self) {
        self.compact.zeroize();
        self.orig_pos.zeroize();
    }
}

fn fold_char(ch: char) -> Option<char> {
    if ch.is_ascii() {
        return Some(ch.to_ascii_lowercase());
    }
    if matches!(ch, 'а'..='я') {
        return Some(ch);
    }
    let mut lower = ch.to_lowercase();
    let first = lower.next()?;
    // Expansions like U+0130 need the full scanner's Unicode handling.
    if lower.next().is_some() {
        return None;
    }
    Some(if first == 'ё' { 'е' } else { first })
}

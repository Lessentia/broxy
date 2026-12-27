use zeroize::{Zeroize, Zeroizing};

use super::ProxyError;

const MAX_CHUNK_SIZE_LINE: usize = 64;
const MAX_TRAILER_LINE: usize = 8192;
const COMPACT_THRESHOLD: usize = 4096;

/// Output of one step of [`ChunkedDecoder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChunkStep {
    /// Decoded payload bytes (bounded by `max_total_bytes` before allocation).
    Data(Vec<u8>),
    /// Need more wire bytes before the next frame is ready.
    NeedMore,
    /// Terminal `0\r\n` chunk and final CRLF/trailers validated completely.
    Complete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    SizeLine,
    Data { remaining: usize },
    DataCrlf,
    Trailers,
    Done,
}

/// Unified, memory-bounded incremental HTTP/1.1 chunked transfer-encoding decoder
/// shared by buffered bodies and live SSE streams (Simplification #1 + P1 framing fix).
#[derive(Debug)]
pub struct ChunkedDecoder {
    state: ChunkState,
    buf: Zeroizing<Vec<u8>>,
    /// Cursor into `buf`; invariant: `read_pos <= buf.len()`.
    read_pos: usize,
    /// Offset relative to `read_pos` already scanned without finding `\r\n`.
    scan_pos: usize,
    max_total_bytes: usize,
    decoded_total: usize,
}

impl ChunkedDecoder {
    /// Creates a new decoder capped at `max_total_bytes` total payload bytes.
    #[must_use]
    pub fn new(max_total_bytes: usize) -> Self {
        Self {
            state: ChunkState::SizeLine,
            buf: Zeroizing::new(Vec::new()),
            read_pos: 0,
            scan_pos: 0,
            max_total_bytes,
            decoded_total: 0,
        }
    }

    /// Feeds raw wire bytes into the decoder.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), ProxyError> {
        if !bytes.is_empty() {
            self.compact_if_needed();
            self.reserve_zeroizing(bytes.len());
            self.buf.extend_from_slice(bytes);
        }
        if self.state == ChunkState::SizeLine {
            self.scan_line_end(MAX_CHUNK_SIZE_LINE)?;
        }
        Ok(())
    }

    /// Advances the chunked state machine by one step.
    pub fn next_step(&mut self) -> Result<ChunkStep, ProxyError> {
        loop {
            match self.state {
                ChunkState::Done => return Ok(ChunkStep::Complete),
                ChunkState::SizeLine => {
                    let Some(crlf) = self.scan_line_end(MAX_CHUNK_SIZE_LINE)? else {
                        return Ok(ChunkStep::NeedMore);
                    };
                    let size = parse_chunk_size(self.unread().get(..crlf).unwrap_or(&[]))?;
                    self.consume(crlf.saturating_add(2));
                    if size == 0 {
                        self.state = ChunkState::Trailers;
                    } else {
                        // Enforce body cap IMMEDIATELY upon reading declared chunk size.
                        if self.decoded_total.saturating_add(size) > self.max_total_bytes {
                            return Err(ProxyError::BodyTooLarge {
                                limit: self.max_total_bytes,
                            });
                        }
                        self.state = ChunkState::Data { remaining: size };
                    }
                }
                ChunkState::Data { remaining } => {
                    let unread = self.unread();
                    if unread.is_empty() {
                        return Ok(ChunkStep::NeedMore);
                    }
                    let take = remaining.min(unread.len());
                    let data = unread.get(..take).unwrap_or(&[]).to_vec();
                    self.consume(take);
                    self.decoded_total = self.decoded_total.saturating_add(take);
                    let left = remaining.saturating_sub(take);
                    self.state = if left == 0 {
                        ChunkState::DataCrlf
                    } else {
                        ChunkState::Data { remaining: left }
                    };
                    return Ok(ChunkStep::Data(data));
                }
                ChunkState::DataCrlf => {
                    let unread = self.unread();
                    if unread.len() < 2 {
                        return Ok(ChunkStep::NeedMore);
                    }
                    if unread.get(..2) != Some(b"\r\n".as_slice()) {
                        return Err(ProxyError::InvalidHttp(
                            "missing CRLF delimiter after chunk payload".to_string(),
                        ));
                    }
                    self.consume(2);
                    self.state = ChunkState::SizeLine;
                }
                ChunkState::Trailers => {
                    if self.unread().get(..2) == Some(b"\r\n".as_slice()) {
                        self.consume(2);
                        self.state = ChunkState::Done;
                        return Ok(ChunkStep::Complete);
                    }
                    let Some(crlf) = self.scan_line_end(MAX_TRAILER_LINE)? else {
                        return Ok(ChunkStep::NeedMore);
                    };
                    self.consume(crlf.saturating_add(2));
                }
            }
        }
    }

    /// Validates that the terminal chunk was received cleanly; rejects premature EOF.
    pub fn finish(&self) -> Result<(), ProxyError> {
        if matches!(self.state, ChunkState::Done) {
            Ok(())
        } else {
            Err(ProxyError::InvalidHttp(
                "truncated chunked HTTP body: missing terminal 0-length chunk".to_string(),
            ))
        }
    }

    fn unread(&self) -> &[u8] {
        self.buf.get(self.read_pos..).unwrap_or(&[])
    }

    fn consume(&mut self, n: usize) {
        self.read_pos = self.read_pos.saturating_add(n).min(self.buf.len());
        self.scan_pos = 0;
        if self.read_pos == self.buf.len() {
            self.clear_buf();
        }
    }

    fn clear_buf(&mut self) {
        if !self.buf.is_empty() {
            self.buf.as_mut_slice().zeroize();
            self.buf.clear();
        }
        self.read_pos = 0;
    }

    fn compact_if_needed(&mut self) {
        if self.read_pos == 0 {
            return;
        }
        if self.read_pos >= self.buf.len() {
            self.clear_buf();
            return;
        }
        let unread_len = self.buf.len().saturating_sub(self.read_pos);
        if self.read_pos >= COMPACT_THRESHOLD && self.read_pos >= unread_len {
            self.buf.copy_within(self.read_pos.., 0);
            if let Some(tail) = self.buf.get_mut(unread_len..) {
                tail.zeroize();
            }
            self.buf.truncate(unread_len);
            self.read_pos = 0;
        }
    }

    fn reserve_zeroizing(&mut self, additional: usize) {
        let spare = self.buf.capacity().saturating_sub(self.buf.len());
        if additional <= spare {
            return;
        }
        let unread = self.buf.get(self.read_pos..).unwrap_or(&[]);
        let needed = unread.len().saturating_add(additional);
        let new_cap = needed.max(self.buf.capacity().saturating_mul(2));
        let mut next = Zeroizing::new(Vec::with_capacity(new_cap));
        next.extend_from_slice(unread);
        let old = std::mem::replace(&mut self.buf, next);
        drop(old);
        self.read_pos = 0;
    }

    fn scan_line_end(&mut self, limit: usize) -> Result<Option<usize>, ProxyError> {
        let unread = self.buf.get(self.read_pos..).unwrap_or(&[]);
        bounded_line_end(unread, limit, &mut self.scan_pos)
    }
}

/// Encodes one HTTP/1.1 chunked-transfer frame (`<hex>\r\n<bytes>\r\n`).
#[must_use]
pub fn encode_http_chunk(bytes: &[u8]) -> Vec<u8> {
    let header = format!("{:x}\r\n", bytes.len());
    let mut out = Vec::with_capacity(header.len() + bytes.len() + 2);
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(bytes);
    out.extend_from_slice(b"\r\n");
    out
}

fn bounded_line_end(
    buf: &[u8],
    limit: usize,
    scan_pos: &mut usize,
) -> Result<Option<usize>, ProxyError> {
    let max_window = limit.saturating_add(2);
    let window = if buf.len() > max_window {
        buf.get(..max_window).unwrap_or(buf)
    } else {
        buf
    };
    let search_from = scan_pos.saturating_sub(1).min(window.len());
    if let Some(crlf) = find_crlf(window, search_from) {
        *scan_pos = crlf;
        return Ok(Some(crlf));
    }
    let len = window.strip_suffix(b"\r").unwrap_or(window).len();
    if len > limit {
        return Err(ProxyError::InvalidHttp(
            "oversized HTTP chunk framing line".into(),
        ));
    }
    *scan_pos = window.len();
    Ok(None)
}

fn find_crlf(window: &[u8], start: usize) -> Option<usize> {
    let mut offset = start.saturating_add(1);
    while let Some(rest) = window.get(offset..) {
        let rel = rest.iter().position(|&b| b == b'\n')?;
        let lf = offset.saturating_add(rel);
        let cr = lf.saturating_sub(1);
        if window.get(cr) == Some(&b'\r') {
            return Some(cr);
        }
        offset = lf.saturating_add(1);
    }
    None
}

fn parse_chunk_size(line_bytes: &[u8]) -> Result<usize, ProxyError> {
    let line = std::str::from_utf8(line_bytes)
        .map_err(|_| ProxyError::InvalidHttp("invalid chunk size encoding".to_string()))?;
    let hex_part = line.split(';').next().unwrap_or("").trim();
    if hex_part.is_empty() {
        return Err(ProxyError::InvalidHttp("empty chunk size".to_string()));
    }
    usize::from_str_radix(hex_part, 16)
        .map_err(|_| ProxyError::InvalidHttp(format!("invalid hex chunk size `{hex_part}`")))
}

use std::io::Read;
use std::time::{Duration, Instant};

use broxy_proxy::domain::http::encode_http_chunk;
use broxy_proxy::{ChunkStep, ChunkedDecoder, ProxyError};

const MAX_SIZE_LINE: usize = 64;
const MAX_TRAILER_LINE: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OracleError {
    BodyTooLarge(usize),
    InvalidHttp,
}

fn classify_error(err: &ProxyError) -> OracleError {
    match err {
        ProxyError::BodyTooLarge { limit } => OracleError::BodyTooLarge(*limit),
        ProxyError::InvalidHttp(_) => OracleError::InvalidHttp,
        ProxyError::ResidualPii
        | ProxyError::ServiceUnavailable(_)
        | ProxyError::InvalidUpstream(_)
        | ProxyError::Scanner(_)
        | ProxyError::Vault(_)
        | ProxyError::ActorClosed
        | ProxyError::Io(_)
        | ProxyError::IpcProtocol(_) => {
            panic!("unexpected non-HTTP ProxyError from ChunkedDecoder: {err:?}")
        }
    }
}

/// Independent whole-buffer reference oracle for HTTP/1.1 chunked framing.
fn reference_decode_chunked(wire: &[u8], max_total_bytes: usize) -> Result<Vec<u8>, OracleError> {
    let mut rest = wire;
    let mut out = Vec::new();
    loop {
        let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
            return Err(OracleError::InvalidHttp);
        };
        if crlf > MAX_SIZE_LINE {
            return Err(OracleError::InvalidHttp);
        }
        let line = std::str::from_utf8(rest.get(..crlf).unwrap_or(&[]))
            .map_err(|_| OracleError::InvalidHttp)?;
        let hex = line.split(';').next().unwrap_or("").trim();
        if hex.is_empty() {
            return Err(OracleError::InvalidHttp);
        }
        let size = usize::from_str_radix(hex, 16).map_err(|_| OracleError::InvalidHttp)?;
        rest = rest.get(crlf + 2..).ok_or(OracleError::InvalidHttp)?;
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > max_total_bytes {
            return Err(OracleError::BodyTooLarge(max_total_bytes));
        }
        let payload = rest.get(..size).ok_or(OracleError::InvalidHttp)?;
        out.extend_from_slice(payload);
        rest = rest.get(size..).ok_or(OracleError::InvalidHttp)?;
        if rest.get(..2) != Some(b"\r\n".as_slice()) {
            return Err(OracleError::InvalidHttp);
        }
        rest = rest.get(2..).ok_or(OracleError::InvalidHttp)?;
    }

    loop {
        if rest.get(..2) == Some(b"\r\n".as_slice()) {
            return Ok(out);
        }
        let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
            return Err(OracleError::InvalidHttp);
        };
        if crlf > MAX_TRAILER_LINE {
            return Err(OracleError::InvalidHttp);
        }
        rest = rest.get(crlf + 2..).ok_or(OracleError::InvalidHttp)?;
    }
}

fn decode_with_cadence(
    wire: &[u8],
    max_total_bytes: usize,
    step_size: usize,
) -> Result<Vec<u8>, ProxyError> {
    let mut dec = ChunkedDecoder::new(max_total_bytes);
    let mut out = Vec::new();
    if wire.is_empty() {
        dec.push(&[])?;
        if let ChunkStep::Data(bytes) = dec.next_step()? {
            out.extend_from_slice(&bytes);
        }
    } else {
        for part in wire.chunks(step_size) {
            dec.push(part)?;
            let mut completed = false;
            loop {
                match dec.next_step()? {
                    ChunkStep::Complete => {
                        completed = true;
                        break;
                    }
                    ChunkStep::Data(bytes) => out.extend_from_slice(&bytes),
                    ChunkStep::NeedMore => break,
                }
            }
            if completed {
                // Subsequent calls after Complete must stay Complete even if extra bytes arrive.
                assert_eq!(dec.next_step()?, ChunkStep::Complete);
                break;
            }
        }
    }
    dec.finish()?;
    Ok(out)
}

fn assert_matches_oracle_all_cadences(wire: &[u8], max_total_bytes: usize) {
    let expected = reference_decode_chunked(wire, max_total_bytes);
    let cadences = [1usize, 7, 13, 31, 64, wire.len().max(1)];
    for step in cadences {
        let actual = decode_with_cadence(wire, max_total_bytes, step);
        match (&expected, &actual) {
            (Ok(exp), Ok(got)) => {
                assert_eq!(got, exp, "payload mismatch for cadence={step}");
            }
            (Err(exp_err), Err(got_err)) => {
                assert_eq!(
                    classify_error(got_err),
                    *exp_err,
                    "error class mismatch for cadence={step}: {got_err:?}"
                );
            }
            (exp, got) => {
                panic!(
                    "oracle/decoder outcome diverged at cadence={step}: expected={exp:?}, got={got:?}"
                );
            }
        }
    }
}

#[test]
fn valid_streams_match_oracle_across_cadences() {
    let binary_payload: Vec<u8> = (0u8..=u8::MAX).collect();
    let mut embedded_crlf = Vec::new();
    embedded_crlf.extend_from_slice(&encode_http_chunk(b"a\r\n0\r\n\r\nb"));
    embedded_crlf.extend_from_slice(&encode_http_chunk(&binary_payload));
    embedded_crlf.extend_from_slice(b"0\r\n\r\n");

    let extensions_and_trailers = concat!(
        "5;ext=val;quoted=\"1;2\"\r\nhello\r\n",
        "  6 ; flag \r\n world\r\n",
        "0;final=true\r\n",
        "X-Checksum: sha256=deadbeef\r\n",
        "X-Trace-Id: trace-42\r\n",
        "\r\n",
    )
    .as_bytes();

    let pipelined: &[u8] =
        b"4\r\nping\r\n4\r\npong\r\n0\r\n\r\nGET /next HTTP/1.1\r\nHost: local\r\n\r\n";

    let mut exact_64_size_line = Vec::new();
    exact_64_size_line.extend_from_slice(b"3;");
    exact_64_size_line.extend(std::iter::repeat_n(b'x', 62));
    exact_64_size_line.extend_from_slice(b"\r\nabc\r\n0\r\n\r\n");

    let mut exact_8192_trailer = Vec::new();
    exact_8192_trailer.extend_from_slice(b"2\r\nok\r\n0\r\n");
    exact_8192_trailer.extend(std::iter::repeat_n(b't', 8192));
    exact_8192_trailer.extend_from_slice(b"\r\n\r\n");

    let cases: &[(&[u8], usize)] = &[
        (b"0\r\n\r\n", 0),
        (b"0\r\n\r\n", 1024),
        (&embedded_crlf, 4096),
        (extensions_and_trailers, 1024),
        (pipelined, 1024),
        (&exact_64_size_line, 64),
        (&exact_8192_trailer, 64),
    ];

    for &(wire, limit) in cases {
        assert_matches_oracle_all_cadences(wire, limit);
    }

    let bare_lf_and_double_cr_cases: &[(&[u8], usize)] = &[
        (b"\n5\r\nhello\r\n0\r\n\r\n", 64),
        (b"5;a\nb\r\nhello\r\n0\r\n\r\n", 64),
        (b"5;a\r\r\nhello\r\n0\r\n\r\n", 64),
        (b"0\r\nX-Bare: a\nb\r\nX-Cr: c\r\r\n\r\n", 64),
        (b"4\n", 64),
    ];

    for &(wire, limit) in bare_lf_and_double_cr_cases {
        assert_matches_oracle_all_cadences(wire, limit);
    }

    // Extra bytes pushed after Complete must remain benign and keep Complete/finish Ok.
    let mut dec = ChunkedDecoder::new(64);
    assert!(dec.push(pipelined).is_ok());
    let mut got = Vec::new();
    loop {
        match dec.next_step() {
            Ok(ChunkStep::Data(part)) => got.extend_from_slice(&part),
            Ok(ChunkStep::Complete) => break,
            other => panic!("unexpected step on pipelined stream: {other:?}"),
        }
    }
    assert_eq!(got, b"pingpong");
    assert!(dec.push(b"extra-pipelined-bytes").is_ok());
    assert_eq!(dec.next_step().ok(), Some(ChunkStep::Complete));
    assert!(dec.finish().is_ok());
}

#[test]
fn invalid_and_limit_inputs_match_oracle_across_cadences() {
    let mut oversized_size_line = vec![b'a'; 65];
    oversized_size_line.extend_from_slice(b"\r\n");

    let mut oversized_size_no_crlf = vec![b'a'; 64];
    oversized_size_no_crlf.extend_from_slice(b"\rx");

    let mut oversized_size_double_cr = vec![b'a'; 64];
    oversized_size_double_cr.extend_from_slice(b"\r\r");

    let mut oversized_trailer = Vec::new();
    oversized_trailer.extend_from_slice(b"1\r\nx\r\n0\r\n");
    oversized_trailer.extend(std::iter::repeat_n(b'z', 8193));
    oversized_trailer.extend_from_slice(b"\r\n\r\n");

    // The largest valid size fits the target's usize, but exceeds the body budget.
    let max_size = format!("{:x}\r\n", usize::MAX);
    let bad_cases: &[(&[u8], usize, OracleError)] = &[
        (b"", 64, OracleError::InvalidHttp),
        (b"\r\n", 64, OracleError::InvalidHttp),
        (b"   \r\n", 64, OracleError::InvalidHttp),
        (b";ext=1\r\n", 64, OracleError::InvalidHttp),
        (b"zz\r\n", 64, OracleError::InvalidHttp),
        (b"5g\r\nhello\r\n0\r\n\r\n", 64, OracleError::InvalidHttp),
        (b"-1\r\n", 64, OracleError::InvalidHttp),
        (b"0x5\r\nhello\r\n0\r\n\r\n", 64, OracleError::InvalidHttp),
        (b"\xff\r\n", 64, OracleError::InvalidHttp),
        (b"10000000000000000\r\n", 64, OracleError::InvalidHttp),
        (
            b"ffffffffffffffffffffffff\r\n",
            64,
            OracleError::InvalidHttp,
        ),
        (max_size.as_bytes(), 64, OracleError::BodyTooLarge(64)),
        (b"5\r\nhello\n\n0\r\n\r\n", 64, OracleError::InvalidHttp),
        (b"5\r\nhelloXX0\r\n\r\n", 64, OracleError::InvalidHttp),
        (b"5\r\nhello\rX0\r\n\r\n", 64, OracleError::InvalidHttp),
        (b"5\r\nhello\r\n", 64, OracleError::InvalidHttp),
        (b"5\r\nhel", 64, OracleError::InvalidHttp),
        (b"0\r\n", 64, OracleError::InvalidHttp),
        (b"0\r\nX-Trailer: open", 64, OracleError::InvalidHttp),
        (&oversized_size_line, 64, OracleError::InvalidHttp),
        (&oversized_size_no_crlf, 64, OracleError::InvalidHttp),
        (&oversized_size_double_cr, 64, OracleError::InvalidHttp),
        (&oversized_trailer, 64, OracleError::InvalidHttp),
        (b"11\r\n", 16, OracleError::BodyTooLarge(16)),
        (
            b"a\r\n0123456789\r\n7\r\n",
            16,
            OracleError::BodyTooLarge(16),
        ),
        (b"1\r\na\r\n0\r\n\r\n", 0, OracleError::BodyTooLarge(0)),
    ];

    for &(wire, limit, expected_err) in bad_cases {
        assert_eq!(reference_decode_chunked(wire, limit), Err(expected_err));
        assert_matches_oracle_all_cadences(wire, limit);
    }

    // Immediate push()-time rejection of oversized chunk size lines before next_step().
    let mut dec = ChunkedDecoder::new(1024);
    assert!(matches!(
        dec.push(&[b'9'; 65]),
        Err(ProxyError::InvalidHttp(_))
    ));
    // Subsequent next_step() still fails closed on the same oversized buffer.
    assert!(matches!(dec.next_step(), Err(ProxyError::InvalidHttp(_))));

    // Exact budget boundary succeeds; budget + 1 fails immediately upon reading size line.
    assert_matches_oracle_all_cadences(b"a\r\n0123456789\r\n6\r\nabcdef\r\n0\r\n\r\n", 16);
}

#[test]
fn one_mib_small_chunks_decodes_linearly_and_matches_oracle() {
    const CHUNK_COUNT: usize = 16_384;
    const CHUNK_SIZE: usize = 64;
    const TOTAL_BYTES: usize = CHUNK_COUNT * CHUNK_SIZE;

    let mut expected_payload = Vec::with_capacity(TOTAL_BYTES);
    let mut wire = Vec::with_capacity(TOTAL_BYTES + CHUNK_COUNT * 8 + 64);

    for idx in 0..CHUNK_COUNT {
        let mut block = [0u8; CHUNK_SIZE];
        for (offset, slot) in block.iter_mut().enumerate() {
            let mixed = idx.wrapping_mul(31).wrapping_add(offset.wrapping_mul(17));
            *slot = u8::try_from(mixed & 0xFF).unwrap_or(0);
        }
        expected_payload.extend_from_slice(&block);
        wire.extend_from_slice(&encode_http_chunk(&block));
    }
    wire.extend_from_slice(b"0;done=1\r\nX-Count: 16384\r\n\r\n");

    let oracle = reference_decode_chunked(&wire, TOTAL_BYTES);
    assert_eq!(oracle, Ok(expected_payload.clone()));

    // 1. Whole-buffer push: previously O(N^2) with ~28 GiB of Vec::drain memmove.
    let start_whole = Instant::now();
    let decoded_whole = decode_with_cadence(&wire, TOTAL_BYTES, wire.len());
    let elapsed_whole = start_whole.elapsed();
    assert_eq!(decoded_whole, Ok(expected_payload.clone()));
    assert!(
        elapsed_whole < Duration::from_secs(2),
        "whole-buffer 1 MiB chunked decode took too long (possible O(N^2) regression): {elapsed_whole:?}"
    );

    // 2. Streaming 8 KiB reads (production framing::consume cadence).
    let start_stream = Instant::now();
    let decoded_stream = decode_with_cadence(&wire, TOTAL_BYTES, 8192);
    let elapsed_stream = start_stream.elapsed();
    assert_eq!(decoded_stream, Ok(expected_payload.clone()));
    assert!(
        elapsed_stream < Duration::from_secs(2),
        "8 KiB streaming 1 MiB chunked decode took too long: {elapsed_stream:?}"
    );

    // 3. Interleaved push/partial-drain cadence exercising compaction with non-empty unread tail.
    let mut dec = ChunkedDecoder::new(TOTAL_BYTES);
    let mut interleaved_out = Vec::with_capacity(TOTAL_BYTES);
    let mut completed = false;
    for part in wire.chunks(4093) {
        assert!(dec.push(part).is_ok());
        for _ in 0..32 {
            match dec.next_step() {
                Ok(ChunkStep::Data(bytes)) => interleaved_out.extend_from_slice(&bytes),
                Ok(ChunkStep::NeedMore) => break,
                Ok(ChunkStep::Complete) => {
                    completed = true;
                    break;
                }
                Err(err) => panic!("interleaved decode failed: {err:?}"),
            }
        }
        if completed {
            break;
        }
    }
    while !completed {
        match dec.next_step() {
            Ok(ChunkStep::Data(bytes)) => interleaved_out.extend_from_slice(&bytes),
            Ok(ChunkStep::Complete) => completed = true,
            other => panic!("unexpected step draining interleaved tail: {other:?}"),
        }
    }
    assert!(dec.finish().is_ok());
    assert_eq!(interleaved_out, expected_payload);

    // 4. 31-byte fragmented Read stream reusing a single read buffer (matching framing::consume).
    let start_31 = Instant::now();
    let decoded_31 = decode_from_reader(wire.as_slice(), TOTAL_BYTES, 31);
    let elapsed_31 = start_31.elapsed();
    assert_eq!(decoded_31, Ok(expected_payload));
    assert!(
        elapsed_31 < Duration::from_secs(2),
        "31-byte fragmented 1 MiB chunked decode took too long: {elapsed_31:?}"
    );
}

/// Mirrors `framing::consume`'s streaming read loop with a single reused buffer and strict EOF check.
fn decode_from_reader<R: Read>(
    mut reader: R,
    max_total_bytes: usize,
    buf_size: usize,
) -> Result<Vec<u8>, ProxyError> {
    let mut decoder = ChunkedDecoder::new(max_total_bytes);
    let mut read_buf = vec![0u8; buf_size.max(1)];
    let mut out = Vec::new();
    loop {
        let count = reader
            .read(&mut read_buf)
            .map_err(|err| ProxyError::Io(err.to_string()))?;
        if count == 0 {
            decoder.finish()?;
            return Ok(out);
        }
        let slice = read_buf.get(..count).unwrap_or(&[]);
        decoder.push(slice)?;
        loop {
            match decoder.next_step()? {
                ChunkStep::Complete => {
                    decoder.finish()?;
                    return Ok(out);
                }
                ChunkStep::Data(bytes) => out.extend_from_slice(&bytes),
                ChunkStep::NeedMore => break,
            }
        }
    }
}

#[test]
fn streaming_read_eof_fails_closed_in_every_decoder_state() {
    let full_wire: &[u8] = b"5;ext=1\r\nhello\r\n4\r\nTEST\r\n0\r\nX-A: 1\r\nX-B: 2\r\n\r\n";

    // Named cutpoints explicitly targeting every ChunkState transition boundary.
    let named_eof_cases: &[(&str, &[u8])] = &[
        ("size_line_empty", b""),
        ("size_line_partial_hex", b"5"),
        ("size_line_partial_ext", b"5;ext=1"),
        ("size_line_cr_without_lf", b"5;ext=1\r"),
        ("data_zero_payload", b"5;ext=1\r\n"),
        ("data_mid_chunk", b"5;ext=1\r\nhel"),
        ("data_crlf_missing_both", b"5;ext=1\r\nhello"),
        ("data_crlf_cr_without_lf", b"5;ext=1\r\nhello\r"),
        ("second_size_line_partial", b"5;ext=1\r\nhello\r\n4\r"),
        (
            "terminal_zero_without_crlf",
            b"5;ext=1\r\nhello\r\n4\r\nTEST\r\n0",
        ),
        (
            "terminal_zero_cr_without_lf",
            b"5;ext=1\r\nhello\r\n4\r\nTEST\r\n0\r",
        ),
        (
            "trailers_missing_final_crlf",
            b"5;ext=1\r\nhello\r\n4\r\nTEST\r\n0\r\n",
        ),
        (
            "trailers_mid_header",
            b"5;ext=1\r\nhello\r\n4\r\nTEST\r\n0\r\nX-A: 1",
        ),
        (
            "trailers_header_cr_only",
            b"5;ext=1\r\nhello\r\n4\r\nTEST\r\n0\r\nX-A: 1\r",
        ),
        (
            "trailers_after_header_no_end",
            b"5;ext=1\r\nhello\r\n4\r\nTEST\r\n0\r\nX-A: 1\r\n",
        ),
        (
            "trailers_final_cr_without_lf",
            b"5;ext=1\r\nhello\r\n4\r\nTEST\r\n0\r\nX-A: 1\r\n\r",
        ),
    ];

    for &(label, truncated) in named_eof_cases {
        for read_size in [1usize, 3, 31] {
            let mut reader = truncated;
            let mut decoder = ChunkedDecoder::new(1024);
            let mut read_buf = vec![0u8; read_size];
            let mut saw_complete = false;
            loop {
                let count = match reader.read(&mut read_buf) {
                    Ok(n) => n,
                    Err(err) => panic!("in-memory reader failed ({label}): {err}"),
                };
                if count == 0 {
                    break;
                }
                let slice = read_buf.get(..count).unwrap_or(&[]);
                assert!(
                    decoder.push(slice).is_ok(),
                    "valid prefix unexpectedly failed push ({label}, read_size={read_size})"
                );
                loop {
                    match decoder.next_step() {
                        Ok(ChunkStep::Data(_)) => {}
                        Ok(ChunkStep::NeedMore) => break,
                        Ok(ChunkStep::Complete) => {
                            saw_complete = true;
                            break;
                        }
                        Err(err) => panic!(
                            "valid prefix unexpectedly failed step ({label}, read_size={read_size}): {err:?}"
                        ),
                    }
                }
            }
            assert!(
                !saw_complete,
                "truncated stream falsely reported Complete ({label}, read_size={read_size})"
            );
            assert_eq!(
                decoder.next_step(),
                Ok(ChunkStep::NeedMore),
                "EOF decoder must stay NeedMore before finish ({label}, read_size={read_size})"
            );
            assert!(
                matches!(decoder.finish(), Err(ProxyError::InvalidHttp(_))),
                "EOF must fail closed in finish() ({label}, read_size={read_size})"
            );
            // Repeated finish() stays fail-closed.
            assert!(matches!(decoder.finish(), Err(ProxyError::InvalidHttp(_))));
        }
    }

    // Exhaustive strict-prefix EOF sweep across every byte offset in full_wire.
    for cut in 0..full_wire.len() {
        let prefix = full_wire.get(..cut).unwrap_or(&[]);
        for read_size in [1usize, 7, 31] {
            let res = decode_from_reader(prefix, 1024, read_size);
            assert!(
                matches!(res, Err(ProxyError::InvalidHttp(_))),
                "prefix cut={cut} read_size={read_size} must fail closed on EOF, got {res:?}"
            );
        }
    }

    // Complete stream succeeds identically at 1 B, 7 B, and 31 B reused-buffer reads.
    for read_size in [1usize, 7, 31] {
        let decoded = decode_from_reader(full_wire, 1024, read_size);
        assert_eq!(decoded, Ok(b"helloTEST".to_vec()));
    }
}

#[test]
fn buffer_growth_across_repeated_pushes_preserves_bytes() {
    let mut expected_payload = Vec::new();
    let mut wire = Vec::new();
    for idx in 0usize..128 {
        let len = (idx % 97) + 1;
        let payload: Vec<u8> = (0..len)
            .map(|j| {
                u8::try_from((idx.wrapping_mul(19).wrapping_add(j.wrapping_mul(7))) & 0xFF)
                    .unwrap_or(0)
            })
            .collect();
        expected_payload.extend_from_slice(&payload);
        wire.extend_from_slice(&encode_http_chunk(&payload));
    }
    wire.extend_from_slice(b"0\r\nX-Big: ");
    wire.extend(std::iter::repeat_n(b'k', 6000));
    wire.extend_from_slice(b"\r\n\r\n");

    let oracle = reference_decode_chunked(&wire, expected_payload.len());
    assert_eq!(oracle, Ok(expected_payload.clone()));

    // 1. Repeated pushes with escalating sizes BEFORE draining: forces repeated zeroizing growth.
    let mut dec_eager = ChunkedDecoder::new(expected_payload.len());
    let mut pos = 0usize;
    let mut step = 1usize;
    while pos < wire.len() {
        let end = pos.saturating_add(step).min(wire.len());
        let slice = wire.get(pos..end).unwrap_or(&[]);
        assert!(dec_eager.push(slice).is_ok());
        pos = end;
        step = step.saturating_mul(2).min(4096);
    }
    let mut out_eager = Vec::with_capacity(expected_payload.len());
    loop {
        match dec_eager.next_step() {
            Ok(ChunkStep::Data(bytes)) => out_eager.extend_from_slice(&bytes),
            Ok(ChunkStep::Complete) => break,
            other => panic!("unexpected step after eager growth pushes: {other:?}"),
        }
    }
    assert!(dec_eager.finish().is_ok());
    assert_eq!(out_eager, expected_payload);

    // 2. Growth while read_pos > 0 and scan_pos > 0 (partial drain + larger push triggering realloc).
    let mut dec_mid = ChunkedDecoder::new(expected_payload.len());
    let mut out_mid = Vec::with_capacity(expected_payload.len());
    let mut cursor = 0usize;
    let strides = [3usize, 11, 29, 73, 199, 509, 1301, 3511];
    let mut stride_idx = 0usize;
    let mut completed = false;
    while cursor < wire.len() {
        let stride = strides
            .get(stride_idx % strides.len())
            .copied()
            .unwrap_or(64);
        stride_idx = stride_idx.saturating_add(1);
        let end = cursor.saturating_add(stride).min(wire.len());
        let slice = wire.get(cursor..end).unwrap_or(&[]);
        assert!(dec_mid.push(slice).is_ok());
        cursor = end;
        // Take at most one step so read_pos stays > 0 with non-empty unread tail when next push grows.
        match dec_mid.next_step() {
            Ok(ChunkStep::Data(bytes)) => out_mid.extend_from_slice(&bytes),
            Ok(ChunkStep::NeedMore) => {}
            Ok(ChunkStep::Complete) => {
                completed = true;
                break;
            }
            Err(err) => panic!("unexpected error during mid-stream growth: {err:?}"),
        }
    }
    while !completed {
        match dec_mid.next_step() {
            Ok(ChunkStep::Data(bytes)) => out_mid.extend_from_slice(&bytes),
            Ok(ChunkStep::Complete) => completed = true,
            other => panic!("unexpected step draining mid-stream growth tail: {other:?}"),
        }
    }
    assert!(dec_mid.finish().is_ok());
    assert_eq!(out_mid, expected_payload);
}

#[test]
fn multi_chunk_parity_across_all_small_and_large_cadences() {
    const CADENCES: [usize; 9] = [1, 2, 3, 7, 15, 31, 32, 64, 8192];

    let mut expected_payload = Vec::new();
    let mut wire = Vec::new();
    for idx in 0usize..192 {
        let len = (idx.wrapping_mul(13) % 109) + 1;
        let mut payload = Vec::with_capacity(len);
        for offset in 0..len {
            let byte = if offset % 19 == 0 {
                b'\r'
            } else if offset % 19 == 1 {
                b'\n'
            } else {
                u8::try_from((idx.wrapping_mul(29).wrapping_add(offset.wrapping_mul(11))) & 0xFF)
                    .unwrap_or(0)
            };
            payload.push(byte);
        }
        expected_payload.extend_from_slice(&payload);
        let header = match idx % 4 {
            0 => format!("{len:x};ext=1\r\n"),
            1 => format!("  {len:X} ; ext=1;k=v \r\n"),
            2 => format!("{len:X};a=1;b=2\r\n"),
            _ => format!("{len:x}\r\n"),
        };
        wire.extend_from_slice(header.as_bytes());
        wire.extend_from_slice(&payload);
        wire.extend_from_slice(b"\r\n");
    }
    let body_end_before_terminal = wire.len();
    wire.extend_from_slice(b"0;ext=1\r\n");
    let after_terminal_size = wire.len();
    wire.extend_from_slice(b"X-Trailer-One: alpha\r\nX-Trailer-Two: beta\r\n");
    let before_final_crlf = wire.len();
    wire.extend_from_slice(b"\r\n");

    let exact_limit = expected_payload.len();
    assert!(exact_limit > 8192);
    assert_eq!(
        reference_decode_chunked(&wire, exact_limit),
        Ok(expected_payload.clone())
    );

    let mut wire_with_trailing_garbage = wire.clone();
    wire_with_trailing_garbage.extend_from_slice(b"GET /pipelined HTTP/1.1\r\nHost: x\r\n\r\n");

    for step in CADENCES {
        // Exact budget & budget + 1 must match expected payload byte-for-byte.
        assert_eq!(
            decode_with_cadence(&wire, exact_limit, step),
            Ok(expected_payload.clone()),
            "exact-budget mismatch at cadence={step}"
        );
        assert_eq!(
            decode_with_cadence(&wire, exact_limit.saturating_add(1), step),
            Ok(expected_payload.clone()),
            "budget+1 mismatch at cadence={step}"
        );
        assert_eq!(
            decode_from_reader(wire.as_slice(), exact_limit, step),
            Ok(expected_payload.clone()),
            "streaming reader mismatch at cadence={step}"
        );
        assert_eq!(
            decode_with_cadence(&wire_with_trailing_garbage, exact_limit, step),
            Ok(expected_payload.clone()),
            "trailing-garbage mismatch at cadence={step}"
        );
        // Budget - 1 (declared payload exceeds max_total_bytes by 1) must reject with BodyTooLarge.
        let under_limit = exact_limit.saturating_sub(1);
        assert_eq!(
            decode_with_cadence(&wire, under_limit, step),
            Err(ProxyError::BodyTooLarge { limit: under_limit }),
            "budget-1 must fail with BodyTooLarge at cadence={step}"
        );
    }

    // EOF truncation in every ChunkState across all required cadences.
    let eof_cuts: &[(&str, usize)] = &[
        ("size_line_mid", 2),
        ("data_mid", body_end_before_terminal.saturating_sub(12)),
        (
            "data_crlf_after_cr",
            body_end_before_terminal.saturating_sub(1),
        ),
        ("terminal_size_mid", after_terminal_size.saturating_sub(1)),
        ("trailers_before_final_crlf", before_final_crlf),
        ("trailers_after_final_cr", wire.len().saturating_sub(1)),
    ];

    for &(label, cut) in eof_cuts {
        let truncated = wire.get(..cut).unwrap_or(&[]);
        for step in CADENCES {
            let res = decode_from_reader(truncated, exact_limit.saturating_add(64), step);
            assert!(
                matches!(res, Err(ProxyError::InvalidHttp(_))),
                "EOF cut `{label}` (offset={cut}) must fail closed at cadence={step}, got {res:?}"
            );
        }
    }
}

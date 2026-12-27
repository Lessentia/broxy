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
    let cadences = [1usize, 7, 13, 64, wire.len().max(1)];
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
        (b"ffffffffffffffffffffffff\r\n", 64, OracleError::InvalidHttp),
        (b"ffffffffffffffff\r\n", 64, OracleError::BodyTooLarge(64)),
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
        (b"a\r\n0123456789\r\n7\r\n", 16, OracleError::BodyTooLarge(16)),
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
}

use super::{DetectedSpan, Left, RefKind, ScanPolicy, is_field_name};

/// Fast linear single-pass detector for SHA-256 (64 hex), SHA-512 (128 hex), SHA-1 (40 hex),
/// and RFC-4122 UUIDs (36 chars `8-4-4-4-12`).
pub(super) fn find_hashes_and_uuids(
    text: &str,
    cf: &[bool],
    policy: &ScanPolicy,
    left: Left,
    out: &mut Vec<DetectedSpan>,
) {
    let bytes = text.as_bytes();
    for run in crate::domain::runs::candidates(bytes, 36, |b| b.is_ascii_hexdigit() || b == b'-') {
        let mut at = run.start;
        while at < run.end {
            let start = at;
            while at < run.end && bytes.get(at).is_some_and(u8::is_ascii_hexdigit) {
                at += 1;
            }
            if at == start {
                at += 1;
                continue;
            }
            if let Some((end, kind)) = match_at((bytes, cf), left, (start, at), run.end) {
                push_hash_span(text, policy, (start, end), kind, out);
                at = end;
            } else if !cf.is_empty()
                && let Some((hit_start, end, kind)) =
                    match_cf_aligned((bytes, cf), left, (start, at), run.end)
            {
                push_hash_span(text, policy, (hit_start, end), kind, out);
                at = end;
            }
        }
    }
}

fn push_hash_span(
    text: &str,
    policy: &ScanPolicy,
    (start, end): (usize, usize),
    kind: RefKind,
    out: &mut Vec<DetectedSpan>,
) {
    let assignment = (kind != RefKind::Uuid && policy.secrets.is_enabled())
        .then(|| ambiguous_hex_assignment(&text[..start]))
        .flatten();
    let (kind, context_start) = assignment.map_or((kind, start), |key| (RefKind::Secret, key));
    out.push(DetectedSpan {
        start,
        end,
        context_start,
        kind,
    });
}

fn match_at(
    (bytes, cf): (&[u8], &[bool]),
    left: Left,
    (start, hex_end): (usize, usize),
    run_end: usize,
) -> Option<(usize, RefKind)> {
    if !left_ok(bytes, cf, left, start) {
        return None;
    }
    match hex_end - start {
        8 => {
            let end = match_uuid_at(bytes, start)?;
            (end <= run_end && right_ok(bytes, cf, end)).then_some((end, RefKind::Uuid))
        }
        64 => right_ok(bytes, cf, hex_end).then_some((hex_end, RefKind::Sha256)),
        40 | 128 => right_ok(bytes, cf, hex_end).then_some((hex_end, RefKind::Hash)),
        _ if !cf.is_empty() => match_cf_fixed_hex(cf, start, hex_end),
        _ => None,
    }
}

fn match_cf_fixed_hex(cf: &[bool], start: usize, hex_end: usize) -> Option<(usize, RefKind)> {
    for (len, kind) in [
        (128, RefKind::Hash),
        (64, RefKind::Sha256),
        (40, RefKind::Hash),
    ] {
        let Some(end) = start.checked_add(len) else {
            continue;
        };
        if end <= hex_end && cf.get(end).copied().unwrap_or(false) {
            return Some((end, kind));
        }
    }
    None
}

fn match_cf_aligned(
    (bytes, cf): (&[u8], &[bool]),
    left: Left,
    (start, hex_end): (usize, usize),
    run_end: usize,
) -> Option<(usize, usize, RefKind)> {
    for cand in (start + 1)..hex_end {
        if cf.get(cand).copied().unwrap_or(false)
            && let Some((end, kind)) = match_at((bytes, cf), left, (cand, hex_end), run_end)
        {
            return Some((cand, end, kind));
        }
    }
    None
}

fn left_ok(bytes: &[u8], cf: &[bool], left: Left, start: usize) -> bool {
    cf.get(start).copied().unwrap_or(false)
        || !(start == 0 && left.ascii_word()
            || start
                .checked_sub(1)
                .and_then(|i| bytes.get(i))
                .is_some_and(|&b| is_word_byte(b)))
}

fn right_ok(bytes: &[u8], cf: &[bool], end: usize) -> bool {
    cf.get(end).copied().unwrap_or(false) || !bytes.get(end).is_some_and(|&b| is_word_byte(b))
}

/// Clean digest handles include a preview. Only give a hash-shaped field value
/// that treatment when the field identifies it as a digest or Git object.
fn ambiguous_hex_assignment(prefix: &str) -> Option<usize> {
    let value = prefix
        .strip_suffix(['"', '\''])
        .unwrap_or(prefix)
        .trim_end();
    let name = value.strip_suffix(['=', ':'])?.trim_end();
    let left = name.strip_suffix(['"', '\'']).unwrap_or(name);
    let key = left
        .rsplit(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
        .next()?;
    let digest_labels = [
        "sha", "sha1", "sha256", "sha512", "hash", "digest", "checksum", "commit", "oid",
    ];
    if !is_field_name(key.as_bytes())
        || digest_labels
            .iter()
            .any(|label| key.eq_ignore_ascii_case(label))
    {
        return None;
    }
    Some(left.len() - key.len())
}

fn match_uuid_at(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start.checked_add(8)?) != Some(&b'-') {
        return None;
    }
    let end = start.checked_add(36)?;
    let slice = bytes.get(start..end)?;
    for (offset, &b) in slice.iter().enumerate() {
        let expect_dash = matches!(offset, 8 | 13 | 18 | 23);
        if expect_dash {
            if b != b'-' {
                return None;
            }
        } else if !b.is_ascii_hexdigit() {
            return None;
        }
    }
    Some(end)
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

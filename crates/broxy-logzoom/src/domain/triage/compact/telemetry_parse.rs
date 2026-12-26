//! Closed-world token parser for routine `INFO`/`DEBUG`/`TRACE` telemetry rows.
//!
//! Only explicitly typed volatile slots may vary across folded rows: timestamps, strict `+1`
//! or constant leading sequence numbers, routing indices, duration metrics, and correlation IDs.
//! Every other token (balances, statuses, expectations, waits, counts, warnings, source lines)
//! either stays exact-invariant or causes the row to remain literal.

use super::super::super::command::ReportMode;
use super::super::super::diagnostics::is_error_line;
use super::super::scrub::scrub_prose;
use super::fold::scrub_changed_content;
use super::metrics::{DurationUnit, parse_decimal_scaled, parse_duration_ns};
use super::prefix::{TelemetryLevel, split_routine_telemetry_prefix, strip_eol};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SlotTemplate {
    Exact(String),
    Index(String),
    Duration(String),
    Correlation(String),
}

pub(super) enum SlotValue {
    Exact,
    Index(u64),
    Duration { ns: u64, unit: DurationUnit },
    Correlation(String),
}

pub(super) struct TelemetryRow {
    pub row_idx: usize,
    pub timestamp: Option<String>,
    pub level: TelemetryLevel,
    pub seq: Option<(u64, usize)>,
    pub template: Vec<SlotTemplate>,
    pub values: Vec<SlotValue>,
    pub scrubbed: bool,
}

pub(super) fn parse_telemetry_row(row_idx: usize, raw: &str) -> Option<TelemetryRow> {
    let (timestamp, level, body) = split_routine_telemetry_prefix(raw)?;
    let line = strip_eol(raw)?;
    if body.contains("{{ref:")
        || body.contains(['"', '\'', '`'])
        || contains_source_location(body)
        || is_error_line(line)
    {
        return None;
    }
    let (safe, _) = scrub_prose(body, ReportMode::Agent);
    let scrubbed = scrub_changed_content(body, &safe);
    let cleaned = if scrubbed {
        safe.strip_suffix(" for <redacted>").unwrap_or(&safe)
    } else {
        safe.as_str()
    };

    let mut words = cleaned.split_whitespace().peekable();
    let seq = words.peek().copied().and_then(parse_seq_token);
    if seq.is_some() {
        let _ = words.next();
    }
    let mut template = Vec::new();
    let mut values = Vec::new();
    for tok in words {
        let (slot_t, slot_v) = classify_token(tok)?;
        template.push(slot_t);
        values.push(slot_v);
    }
    (!template.is_empty()).then_some(TelemetryRow {
        row_idx,
        timestamp: timestamp.map(str::to_owned),
        level,
        seq,
        template,
        values,
        scrubbed,
    })
}

fn parse_seq_token(tok: &str) -> Option<(u64, usize)> {
    if tok.is_empty() || tok.len() > 10 || !tok.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = tok.parse::<u64>().ok()?;
    Some((val, tok.len()))
}

fn classify_token(tok: &str) -> Option<(SlotTemplate, SlotValue)> {
    if contains_source_location(tok) {
        return None;
    }
    if let Some((key, val)) = tok.split_once('=')
        && !key.is_empty()
        && !val.is_empty()
        && is_safe_key(key)
    {
        return classify_kv(tok, key, val);
    }
    if is_forbidden_alert_word(tok) {
        return None;
    }
    Some((SlotTemplate::Exact(tok.to_owned()), SlotValue::Exact))
}

fn classify_kv(tok: &str, key: &str, val: &str) -> Option<(SlotTemplate, SlotValue)> {
    if is_zero_counter_key(key) {
        return (val == "0").then(|| (SlotTemplate::Exact(tok.to_owned()), SlotValue::Exact));
    }
    if is_forbidden_alert_word(key) || is_forbidden_alert_word(val) {
        return None;
    }
    if is_routing_index_key(key)
        && val.len() <= 10
        && val.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = val.parse::<u64>()
    {
        return Some((SlotTemplate::Index(key.to_owned()), SlotValue::Index(n)));
    }
    if let Some((ns, unit)) = parse_duration_kv(key, val) {
        return Some((
            SlotTemplate::Duration(key.to_owned()),
            SlotValue::Duration { ns, unit },
        ));
    }
    if is_correlation_key(key) && is_safe_correlation_val(val) {
        return Some((
            SlotTemplate::Correlation(key.to_owned()),
            SlotValue::Correlation(val.to_owned()),
        ));
    }
    Some((SlotTemplate::Exact(tok.to_owned()), SlotValue::Exact))
}

fn parse_duration_kv(key: &str, val: &str) -> Option<(u64, DurationUnit)> {
    if matches_any_ci(key, &["latency", "duration", "elapsed", "rtt", "took"]) {
        parse_duration_ns(val)
    } else if matches_any_ci(key, &["latency_ms", "duration_ms", "elapsed_ms", "rtt_ms"]) {
        parse_decimal_scaled(val, DurationUnit::Ms).map(|ns| (ns, DurationUnit::Ms))
    } else if matches_any_ci(key, &["latency_us", "duration_us"]) {
        parse_decimal_scaled(val, DurationUnit::Us).map(|ns| (ns, DurationUnit::Us))
    } else if matches_any_ci(key, &["latency_s", "duration_s"]) {
        parse_decimal_scaled(val, DurationUnit::Sec).map(|ns| (ns, DurationUnit::Sec))
    } else {
        None
    }
}

fn is_safe_key(key: &str) -> bool {
    key.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn is_safe_correlation_val(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= 64
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_zero_counter_key(key: &str) -> bool {
    const KEYS: &[&str] = &[
        "errors", "warnings", "retries", "dropped", "failed", "timeouts", "skipped", "rejected",
        "throttled", "leaks",
    ];
    matches_any_ci(key, KEYS)
}

fn is_routing_index_key(key: &str) -> bool {
    const KEYS: &[&str] = &[
        "worker", "shard", "slot", "thread", "tid", "pid", "core", "cpu", "replica", "partition",
        "conn", "conn_id",
    ];
    matches_any_ci(key, KEYS)
}

fn is_correlation_key(key: &str) -> bool {
    const KEYS: &[&str] = &[
        "req_id",
        "request_id",
        "trace_id",
        "span_id",
        "corr_id",
        "correlation_id",
    ];
    matches_any_ci(key, KEYS)
}

fn is_forbidden_alert_word(tok: &str) -> bool {
    const WORDS: &[&str] = &[
        "warn", "warning", "warnings", "deprecated", "retry", "retries", "retrying", "timeout",
        "timeouts", "slow", "stall", "stalled", "mismatch", "drift", "corrupt", "corrupted",
        "anomaly", "alert", "critical", "fatal", "panic", "abort", "aborted", "rollback",
        "denied", "rejected", "evicted", "throttled", "overflow", "underflow", "leak", "stale",
        "dropped", "skipped", "ignored", "missing", "diverged", "error", "errors", "fail",
        "failed", "failure",
    ];
    let clean = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    matches_any_ci(clean, WORDS)
}

fn matches_any_ci(word: &str, candidates: &[&str]) -> bool {
    candidates.iter().any(|c| word.eq_ignore_ascii_case(c))
}

fn contains_source_location(text: &str) -> bool {
    const EXTS: &[&str] = &[
        ".rs", ".py", ".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".c", ".cc", ".cpp",
        ".h", ".hpp", ".java", ".kt", ".rb", ".sh", ".sql", ".toml", ".yaml", ".yml", ".json",
    ];
    text.split_whitespace().any(|word| {
        let clean = word.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | ';'));
        let Some((path, rest)) = clean.split_once(':') else {
            return false;
        };
        let line_str = rest.split(':').next().unwrap_or("");
        !line_str.is_empty()
            && line_str.bytes().all(|b| b.is_ascii_digit())
            && EXTS.iter().any(|ext| path.ends_with(ext))
    })
}

#[cfg(test)]
mod tests {
    use super::{SlotTemplate, parse_telemetry_row};

    #[test]
    fn prefix_first_telemetry_parser_preserves_guards_and_ci_keys() {
        assert!(parse_telemetry_row(0, "ERROR boom\n").is_none());
        assert!(parse_telemetry_row(0, "INFO status=503 unavailable\n").is_none());
        assert!(parse_telemetry_row(0, "INFO failed src/main.rs:12\n").is_none());
        assert!(parse_telemetry_row(0, "INFO errors=1 status=200 ok\n").is_none());

        let parsed = parse_telemetry_row(
            0,
            "2026-01-01T00:00:00Z INFO Worker=3 Latency=12ms Req_Id=abc123 errors=0 status=200 ok\n",
        );
        assert!(parsed.is_some());
        if let Some(row) = parsed {
            assert_eq!(
                row.template,
                vec![
                    SlotTemplate::Index("Worker".to_owned()),
                    SlotTemplate::Duration("Latency".to_owned()),
                    SlotTemplate::Correlation("Req_Id".to_owned()),
                    SlotTemplate::Exact("errors=0".to_owned()),
                    SlotTemplate::Exact("status=200".to_owned()),
                    SlotTemplate::Exact("ok".to_owned()),
                ]
            );
        }
    }
}

use super::is_private_key;

pub(super) fn is_safe_metric_prefix(rest: &[&str]) -> bool {
    let Some(&first) = rest.first() else {
        return false;
    };
    if first.starts_with(['"', '\'', '`']) {
        return false;
    }
    let clean = first.trim_end_matches([',', ';', '.', ')', ']', '}']);
    if clean.contains([',', ';']) {
        return clean.split([',', ';']).all(is_safe_metric_pair);
    }
    if let Some((key, val)) = clean.split_once(['=', ':']) {
        if !val.is_empty() {
            return is_safe_metric_key(key) && is_safe_metric_value(val);
        }
        return rest
            .get(1)
            .is_some_and(|&v| is_safe_metric_key(key) && is_safe_metric_token(v));
    }
    rest.get(1).is_some_and(|w| matches!(*w, "=" | ":"))
        && rest
            .get(2)
            .is_some_and(|&v| is_safe_metric_key(clean) && is_safe_metric_token(v))
}

fn is_safe_metric_pair(part: &str) -> bool {
    let Some((key, val)) = part.split_once(['=', ':']) else {
        return false;
    };
    is_safe_metric_key(key) && is_safe_metric_value(val)
}

fn is_safe_metric_token(tok: &str) -> bool {
    !tok.starts_with(['"', '\'', '`'])
        && is_safe_metric_value(tok.trim_end_matches([',', ';', '.', ')', ']', '}']))
}

fn is_safe_metric_key(raw: &str) -> bool {
    const KEYS: &[&str] = &[
        "retries",
        "retry",
        "attempts",
        "attempt",
        "errors",
        "error_count",
        "warnings",
        "warning_count",
        "failures",
        "failed",
        "fails",
        "timeouts",
        "timeout",
        "dropped",
        "drops",
        "rejected",
        "skipped",
        "throttled",
        "leaks",
        "evictions",
        "evicted",
        "overflows",
        "underflows",
        "restarts",
        "reconnects",
        "disconnects",
        "missed",
        "stale",
        "balance",
        "delta",
        "diff",
        "expected",
        "actual",
        "count",
        "total",
        "rows",
        "items",
        "records",
        "entries",
        "bytes",
        "size",
        "len",
        "length",
        "limit",
        "quota",
        "cap",
        "capacity",
        "used",
        "free",
        "remaining",
        "available",
        "pending",
        "queued",
        "queue",
        "depth",
        "backlog",
        "inflight",
        "in_flight",
        "active",
        "idle",
        "open",
        "closed",
        "lag",
        "offset",
        "rate",
        "ratio",
        "pct",
        "percent",
        "score",
        "weight",
        "epoch",
        "seq",
        "step",
        "steps",
        "passed",
        "ok",
        "latency",
        "latency_ms",
        "latency_us",
        "latency_ns",
        "latency_s",
        "duration",
        "duration_ms",
        "duration_us",
        "duration_s",
        "elapsed",
        "elapsed_ms",
        "elapsed_s",
        "rtt",
        "rtt_ms",
        "wait",
        "wait_ms",
        "took",
        "timeout_ms",
        "timeout_s",
        "ttl",
        "ttl_ms",
        "ttl_s",
        "age_ms",
        "age_s",
        "interval",
        "interval_ms",
        "delay",
        "delay_ms",
        "backoff",
        "backoff_ms",
        "status",
        "status_code",
        "http_status",
        "exit_code",
        "exit",
        "rc",
        "cpu",
        "mem",
        "memory",
        "rss",
        "heap",
        "load",
        "qps",
        "rps",
        "tps",
        "iops",
        "throughput",
        "bandwidth",
        "workers",
        "worker",
        "threads",
        "conns",
        "connections",
        "sessions",
        "sockets",
        "fds",
        "shards",
        "replicas",
        "partitions",
    ];
    !raw.is_empty() && !is_private_key(raw) && KEYS.iter().any(|k| raw.eq_ignore_ascii_case(k))
}

fn is_safe_metric_value(val: &str) -> bool {
    const UNITS: &[&str] = &[
        "KiB", "MiB", "GiB", "ns", "us", "µs", "ms", "kb", "KB", "mb", "MB", "gb", "GB", "s", "m",
        "h", "%", "b", "B",
    ];
    if let Some((num, den)) = val.split_once('/') {
        return is_bounded_digits(num, 12) && is_bounded_digits(den, 12);
    }
    let unsigned = val.strip_prefix(['+', '-']).unwrap_or(val);
    let num = UNITS
        .iter()
        .find_map(|u| unsigned.strip_suffix(u))
        .unwrap_or(unsigned);
    match num.split_once('.') {
        Some((whole, frac)) => is_bounded_digits(whole, 12) && is_bounded_digits(frac, 6),
        None => is_bounded_digits(num, 12),
    }
}

fn is_bounded_digits(s: &str, max_len: usize) -> bool {
    !s.is_empty() && s.len() <= max_len && s.bytes().all(|b| b.is_ascii_digit())
}

//! Equivalence and prefilter regression tests for `diagnostics` and `diagnostics/http`.

use super::{
    DiagnosticKind, classify_line, codes, has_diagnostic_candidate, has_error_word, http,
    is_bare_path, is_error_line, is_progress_record, is_shell_error,
};

fn classify_line_unfiltered(line: &str) -> Option<DiagnosticKind> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_progress_record(trimmed) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let text = lower.as_str();
    if is_bare_path(text) {
        return None;
    }
    let has_err = is_shell_error(text) || has_error_word(text);
    let mut typed = codes::detect_typed_codes(trimmed, text, has_err).into_iter();
    if let Some(primary) = typed.next() {
        return Some(DiagnosticKind::Coded {
            primary,
            extra: typed.collect(),
        });
    }
    has_err.then_some(DiagnosticKind::Unclassified)
}

const MATRIX_CASES: &[(&str, Option<&str>)] = &[
    ("status=200", None),
    ("HTTP/1.1 200 OK", None),
    ("INFO 2026-01-01T00:00:00Z worker=3 latency=12ms status=200 ok", None),
    ("HTTP/2 204 No Content", None),
    ("status=399 ok", None),
    ("status=600 custom", None),
    ("status=404", Some("HTTP_404")),
    ("status=503", Some("HTTP_503")),
    ("HTTP/1.1 429", Some("HTTP_429")),
    ("exit status 1", None),
    ("exit status 0", None),
    ("status: failed", Some("UNCLASSIFIED")),
    ("status=error", Some("UNCLASSIFIED")),
    ("status=500", Some("HTTP_500")),
    ("http_status=502", Some("HTTP_502")),
    ("HTTP-STATUS: 400", Some("HTTP_400")),
    ("status_code=429", Some("HTTP_429")),
    ("status-code: 599", Some("HTTP_599")),
    ("http-code=401", Some("HTTP_401")),
    ("HTTP/2 504 Gateway", Some("HTTP_504")),
    ("status=(503)", Some("HTTP_503")),
    ("status: [404]", Some("HTTP_404")),
    ("status=\"502\"", Some("HTTP_502")),
    ("status 500 ms", None),
    ("status=500ms", None),
    ("INFO req=404 status=200 ok", None),
    ("0 status=500", None),
    ("status=500: 0", None),
    ("500 upstream status=503", Some("HTTP_503")),
    ("HTTP connection refused", Some("ECONNREFUSED")),
    ("http request timed out", Some("ETIMEDOUT")),
    ("exit status 1: permission denied", Some("EACCES")),
    ("status check panicked at src/main.rs:10:", Some("UNCLASSIFIED")),
    ("status: RuntimeError: boom", Some("RUNTIME_ERROR")),
    ("status=200 error[E0308]: mismatched types", Some("E0308")),
];

#[test]
fn http_and_status_matrix_matches_unfiltered_oracle() {
    for &(line, expected_tag) in MATRIX_CASES {
        let actual = classify_line(line);
        let oracle = classify_line_unfiltered(line);
        assert_eq!(actual, oracle, "classify_line mismatch on {line:?}");
        assert_eq!(is_error_line(line), oracle.is_some(), "is_error_line mismatch on {line:?}");

        let actual_tag = match &actual {
            None => None,
            Some(DiagnosticKind::Unclassified) => Some("UNCLASSIFIED"),
            Some(DiagnosticKind::Coded { primary, .. }) => Some(primary.code.as_str()),
        };
        assert_eq!(actual_tag, expected_tag, "unexpected verdict on {line:?}");
    }
}

#[test]
fn prefilter_rejects_benign_http_and_status_lines() {
    let benign = [
        "status=200",
        "HTTP/1.1 200 OK",
        "INFO 2026-01-01T00:00:00Z worker=3 latency=12ms status=200 ok",
        "HTTP/2 204 No Content",
        "status=301 moved",
        "status=399 ok",
        "status=600 custom",
        "exit status 1",
        "exit status 0",
    ];
    for line in benign {
        assert!(
            !has_diagnostic_candidate(line),
            "prefilter leaked on benign line: {line:?}"
        );
    }

    let candidates = [
        "status=404",
        "status=503",
        "HTTP/1.1 429",
        "http_status=502",
        "status: failed",
        "status=error",
        "exit status 1: permission denied",
    ];
    for line in candidates {
        assert!(
            has_diagnostic_candidate(line),
            "prefilter dropped candidate line: {line:?}"
        );
    }
}

#[test]
fn http_zero_alloc_key_and_label_matching() {
    let valid_keys = [
        "http",
        "HTTP",
        "Status",
        "http_status",
        "HTTP_STATUS",
        "http-status",
        "status_code",
        "Status-Code",
        "http_code",
        "HTTP-Code",
    ];
    for key in valid_keys {
        assert!(http::is_http_key(key), "expected http key: {key:?}");
        assert!(http::is_http_label(key), "expected http label: {key:?}");
    }

    let valid_protocols = ["http/1.0", "HTTP/1.1", "Http/2", "HTTP/2.0", "http/3"];
    for proto in valid_protocols {
        assert!(!http::is_http_key(proto), "protocol is not key: {proto:?}");
        assert!(http::is_http_label(proto), "expected protocol label: {proto:?}");
    }

    let invalid = ["", "https", "statuses", "http/4", "code", "http_status_2"];
    for bad in invalid {
        assert!(!http::is_http_key(bad), "unexpected http key: {bad:?}");
        assert!(!http::is_http_label(bad), "unexpected http label: {bad:?}");
    }
}

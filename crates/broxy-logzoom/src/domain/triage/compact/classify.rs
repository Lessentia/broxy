//! Closed-world, byte-accounting progress parsers for certified online folding.
//!
//! Every rule accounts for the entire line through EOL with zero ignored trailing tokens.
//! Open-ended rules (`✓ ...`, `[n/m] ...`, `PASS src.ts ...`, `file.py::f PASSED [any] extra`)
//! are intentionally excluded so arbitrary successful data can never be folded away.

use super::super::super::diagnostics::is_error_line;
use super::metrics::{DurationUnit, parse_decimal_scaled};
use super::prefix::strip_eol;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::domain) enum ProgressKind {
    Compile,
    Check,
    Download,
    Downloaded,
    Fresh,
    RustTestOk,
    RustTestIgnored,
    GoPkgOk,
    PytestOk,
    PytestSkipped,
    JsTestPass,
}

impl ProgressKind {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Compile => "Compiling",
            Self::Check => "Checking",
            Self::Download => "Downloading",
            Self::Downloaded => "Downloaded",
            Self::Fresh => "Fresh",
            Self::RustTestOk | Self::JsTestPass => "test ok",
            Self::RustTestIgnored => "test ignored",
            Self::GoPkgOk => "go pkg ok",
            Self::PytestOk => "pytest ok",
            Self::PytestSkipped => "pytest skipped",
        }
    }

    pub(in crate::domain) const fn bucket_id(self) -> u64 {
        match self {
            Self::Compile => 1,
            Self::Check => 2,
            Self::Download => 3,
            Self::Downloaded => 4,
            Self::Fresh => 5,
            Self::RustTestOk => 6,
            Self::RustTestIgnored => 7,
            Self::GoPkgOk => 8,
            Self::PytestOk => 9,
            Self::PytestSkipped => 10,
            Self::JsTestPass => 11,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::domain) struct ParsedProgress {
    pub kind: ProgressKind,
    pub duration_ns: Option<u64>,
}

pub(in crate::domain) fn go_run_name(raw: &str) -> Option<&str> {
    let line = strip_eol(raw)?;
    let after = line.strip_prefix("=== RUN")?;
    if !after.starts_with(' ') {
        return None;
    }
    let name = after.trim_start_matches(' ');
    if !is_safe_go_test_name(name) || line.contains("{{ref:") || is_error_line(line) {
        return None;
    }
    Some(name)
}

pub(super) fn go_pass_duration_ns(raw: &str, expected_name: &str) -> Option<u64> {
    let line = strip_eol(raw)?;
    let rest = line.strip_prefix("--- PASS: ")?;
    let (name, dur) = rest.split_once(' ')?;
    if name != expected_name {
        return None;
    }
    let inner = dur.strip_prefix('(')?.strip_suffix("s)")?;
    let duration_ns = parse_decimal_scaled(inner, DurationUnit::Sec)?;
    if line.contains("{{ref:") || is_error_line(line) {
        return None;
    }
    Some(duration_ns)
}

pub(in crate::domain) fn classify_progress(raw: &str) -> Option<ParsedProgress> {
    let line = strip_eol(raw)?;
    let parsed = classify_progress_syntax(line.trim_start_matches(' '))?;
    if line.contains("{{ref:") || is_error_line(line) {
        return None;
    }
    Some(parsed)
}

fn classify_progress_syntax(trimmed: &str) -> Option<ParsedProgress> {
    if let Some(kind) = classify_cargo_or_rust(trimmed) {
        return Some(ParsedProgress { kind, duration_ns: None });
    }
    if let Some(parsed) = classify_go_pkg_ok(trimmed) {
        return Some(parsed);
    }
    if let Some(kind) = classify_pytest(trimmed) {
        return Some(ParsedProgress { kind, duration_ns: None });
    }
    classify_js_test_pass(trimmed).map(|kind| ParsedProgress { kind, duration_ns: None })
}

fn classify_cargo_or_rust(trimmed: &str) -> Option<ProgressKind> {
    let (prefix, rest) = trimmed.split_once(' ')?;
    let valid_ident = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
    let kind = match prefix {
        "Compiling" => ProgressKind::Compile,
        "Checking" => ProgressKind::Check,
        "Downloading" => ProgressKind::Download,
        "Downloaded" => ProgressKind::Downloaded,
        "Fresh" => ProgressKind::Fresh,
        "test" => return classify_rust_test(rest, valid_ident),
        _ => return None,
    };
    let (name, version) = rest.split_once(" v")?;
    if name.is_empty() || !name.bytes().all(valid_ident) {
        return None;
    }
    let mut parts = version.split('.');
    for _ in 0..3 {
        let n = parts.next()?;
        if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    parts.next().is_none().then_some(kind)
}

fn classify_rust_test(rest: &str, valid_ident: impl Fn(u8) -> bool) -> Option<ProgressKind> {
    if let Some(name) = rest.strip_suffix(" ... ok") {
        return (!name.is_empty() && name.bytes().all(|b| valid_ident(b) || b == b':'))
            .then_some(ProgressKind::RustTestOk);
    }
    if let Some(name) = rest.strip_suffix(" ... ignored") {
        return (!name.is_empty() && name.bytes().all(|b| valid_ident(b) || b == b':'))
            .then_some(ProgressKind::RustTestIgnored);
    }
    None
}

fn classify_go_pkg_ok(trimmed: &str) -> Option<ParsedProgress> {
    let mut fields = trimmed.split_whitespace();
    let (Some("ok"), Some(pkg), Some(time), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return None;
    };
    if !is_safe_go_pkg_path(pkg) {
        return None;
    }
    if time == "(cached)" {
        return Some(ParsedProgress { kind: ProgressKind::GoPkgOk, duration_ns: None });
    }
    let duration_ns = parse_decimal_scaled(time.strip_suffix('s')?, DurationUnit::Sec)?;
    Some(ParsedProgress {
        kind: ProgressKind::GoPkgOk,
        duration_ns: Some(duration_ns),
    })
}

fn classify_pytest(trimmed: &str) -> Option<ProgressKind> {
    let (nodeid, rest) = trimmed.split_once(' ')?;
    let (path, func) = nodeid.split_once("::")?;
    if !is_safe_rel_path(path) || !path.ends_with(".py") || !is_safe_pytest_node(func) {
        return None;
    }
    let after = rest.trim_start_matches(' ');
    let (kind, tail) = if let Some(t) = after.strip_prefix("PASSED") {
        (ProgressKind::PytestOk, t)
    } else {
        let t = after.strip_prefix("SKIPPED")?;
        (ProgressKind::PytestSkipped, t)
    };
    if tail.is_empty() {
        return Some(kind);
    }
    tail.starts_with(' ')
        .then(|| is_pytest_percent_tail(tail.trim_start_matches(' ')))
        .filter(|&ok| ok)
        .map(|_| kind)
}

fn is_pytest_percent_tail(tail: &str) -> bool {
    let Some(inner) = tail.strip_prefix('[').and_then(|s| s.strip_suffix("%]")) else {
        return false;
    };
    let spaces = inner.bytes().take_while(|&b| b == b' ').count();
    let digits = inner.get(spaces..).unwrap_or("");
    spaces <= 2
        && !digits.is_empty()
        && digits.len() <= 3
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits.parse::<u8>().is_ok_and(|pct| pct <= 100)
}

fn classify_js_test_pass(trimmed: &str) -> Option<ProgressKind> {
    let path = trimmed.strip_prefix("PASS ")?.trim_start_matches(' ');
    if path.is_empty() || path.contains(char::is_whitespace) || !is_safe_rel_path(path) {
        return None;
    }
    const SUFFIXES: &[&str] = &[
        ".test.ts", ".test.tsx", ".test.js", ".test.jsx", ".test.mjs", ".test.cjs",
        ".spec.ts", ".spec.tsx", ".spec.js", ".spec.jsx", ".spec.mjs", ".spec.cjs",
    ];
    SUFFIXES.iter().any(|ext| path.ends_with(ext)).then_some(ProgressKind::JsTestPass)
}

fn is_safe_go_test_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains("..")
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b'.'))
}

fn is_safe_go_pkg_path(pkg: &str) -> bool {
    is_safe_rel_path(pkg) && (pkg.contains('/') || pkg.contains('.') || pkg == "command-line-arguments")
}

fn is_safe_rel_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains("..")
        && path.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b'.'))
}

fn is_safe_pytest_node(node: &str) -> bool {
    !node.is_empty()
        && !node.contains("..")
        && node.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::{ProgressKind, classify_progress, go_pass_duration_ns, go_run_name};

    #[test]
    fn prefix_first_classification_preserves_error_and_ref_guards() {
        assert_eq!(go_run_name("=== RUN   TestLedger\n"), Some("TestLedger"));
        assert_eq!(go_run_name("=== RUN   TestFatalError\n"), None);
        assert_eq!(go_run_name("INFO status=200 ok\n"), None);
        assert_eq!(go_pass_duration_ns("--- PASS: TestLedger (0.12s)\n", "TestLedger"), Some(120_000_000));
        assert_eq!(go_pass_duration_ns("--- PASS: TestError (0.12s)\n", "TestError"), None);

        assert_eq!(
            classify_progress("Compiling serde v1.0.210\n").map(|p| p.kind),
            Some(ProgressKind::Compile)
        );
        assert_eq!(
            classify_progress("test domain::smoke ... ok\n").map(|p| p.kind),
            Some(ProgressKind::RustTestOk)
        );
        assert_eq!(classify_progress("tests/a.py::test_error PASSED\n"), None);
        assert_eq!(classify_progress("INFO worker=1 status=200 ok\n"), None);
    }
}

use super::is_error_line;

pub(in super::super::super) fn is_js_test_continuation(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "● ",
        "× ",
        "✕ ",
        "❯ ",
        "expect(",
        "Expected:",
        "Received:",
        "Expected substring:",
        "Expected value:",
        "- Expected",
        "+ Received",
        "AssertionError",
        "at ",
    ];
    if PREFIXES.iter().any(|p| trimmed.starts_with(p)) || is_js_code_frame_line(line) {
        return true;
    }
    (line.starts_with("- ")
        || line.starts_with("+ ")
        || line.starts_with("  - ")
        || line.starts_with("  + "))
        && !trimmed.starts_with("--- ")
        && !trimmed.starts_with("+++ ")
}

pub(super) fn is_js_test_fail_head(trimmed: &str, next: Option<&str>) -> bool {
    (trimmed.starts_with("FAIL ") || trimmed.starts_with("FAIL\t"))
        && next
            .is_some_and(|n| n.trim().is_empty() || is_js_test_continuation(n) || is_error_line(n))
}

fn is_js_code_frame_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    let rest = trimmed.strip_prefix("> ").map_or(trimmed, str::trim_start);
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits > 0 {
        let after = rest.get(digits..).unwrap_or("").trim_start_matches(' ');
        return after == "|" || after.starts_with("| ");
    }
    (line.starts_with("  ") || line.starts_with('\t'))
        && (trimmed == "|" || trimmed.starts_with("| "))
}

use regex_automata::meta::BuildError;

use super::LogZoomError;

// regex-automata exposes the syntax error but does not re-export the enum needed to
// match its AST/HIR variants. Its formatter ends with the parser's own cause.
// Keep that cause and numeric marker coordinates only, never the annotated source.
pub(in crate::domain) fn pattern_error(error: &BuildError, pattern: &str) -> LogZoomError {
    let Some(syntax) = error.syntax_error() else {
        let message = match error.size_limit() {
            Some(limit) => format!("compiled regex exceeds the {limit}-byte limit"),
            None => "regex compilation failed".to_string(),
        };
        return LogZoomError::InvalidPattern(message);
    };
    if pattern.len() > 8192 {
        return LogZoomError::InvalidPattern(
            "regex syntax error in a long pattern; check smaller subexpressions".into(),
        );
    }
    let report = syntax.to_string();
    let Some((annotated, cause)) = report.rsplit_once("\nerror: ") else {
        return LogZoomError::InvalidPattern("invalid regex syntax".into());
    };
    let cause = if cause.len() <= 120 && !cause.contains(char::is_control) {
        cause
    } else {
        "invalid regex syntax"
    };
    let message = match marker_position(annotated, pattern) {
        Some((line, column)) => format!("{cause} at line {line}, column {column}"),
        None => cause.to_string(),
    };
    LogZoomError::InvalidPattern(message)
}

fn marker_position(annotated: &str, pattern: &str) -> Option<(usize, usize)> {
    let mut lines = annotated.lines();
    lines.next()?; // "regex parse error:"
    if !pattern.contains('\n') {
        lines.next()?; // the literal input, potentially containing carets itself
        let marker = lines.next()?.strip_prefix("    ")?;
        return Some((1, marker.find('^')? + 1));
    }
    lines.next()?; // divider before numbered input lines
    let mut numbered = lines.peekable();
    for (index, _) in pattern.lines().enumerate() {
        let (number, _) = numbered.next()?.split_once(": ")?;
        let marker = numbered.peek()?;
        if marker.trim_start().starts_with('^') {
            let padding = number.len() + 2;
            return Some((index + 1, marker.get(padding..)?.find('^')? + 1));
        }
    }
    None
}

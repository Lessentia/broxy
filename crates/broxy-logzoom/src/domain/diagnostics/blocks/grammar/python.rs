pub(super) fn parse_python_exception_head(s: &str, allow_pytest_outcome: bool) -> Option<&str> {
    let (head, tail_ok) = match s.split_once(':') {
        Some((h, rest)) => (h, rest.is_empty() || rest.starts_with(' ')),
        None => (s, true),
    };
    (tail_ok && is_python_exception_typename(head, allow_pytest_outcome)).then_some(head)
}

pub(super) fn py_file_line_tail(trimmed: &str) -> Option<(&str, usize, &str)> {
    let (path, rest) = trimmed.split_once(':')?;
    let stem = path.strip_suffix(".py")?;
    if stem.is_empty()
        || stem.ends_with(['/', '.'])
        || path.starts_with('-')
        || path.contains(char::is_whitespace)
    {
        return None;
    }
    let (digits, tail) = rest.split_once(':')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let line_no = digits.parse::<usize>().ok().filter(|&n| n > 0)?;
    let after_space = tail.strip_prefix(' ')?.trim();
    (!after_space.is_empty()).then_some((path, line_no, after_space))
}

pub(super) fn is_python_exception_typename(head: &str, allow_pytest_outcome: bool) -> bool {
    if head.is_empty() || head.contains(char::is_whitespace) {
        return false;
    }
    let (mut has_dot, mut last) = (false, "");
    for part in head.split('.') {
        let mut bytes = part.bytes();
        let valid = bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !valid {
            return false;
        }
        has_dot |= !last.is_empty();
        last = part;
    }
    is_python_exception_class(last, has_dot, allow_pytest_outcome)
}

fn is_python_exception_class(
    name: &str,
    has_module_prefix: bool,
    allow_pytest_outcome: bool,
) -> bool {
    if !name.as_bytes().first().is_some_and(u8::is_ascii_uppercase) {
        return false;
    }
    let err = name.ends_with("Error") && (name.len() > "Error".len() || has_module_prefix);
    let warn = name.ends_with("Warning") && (name.len() > "Warning".len() || has_module_prefix);
    let outcome = allow_pytest_outcome && matches!(name, "Failed" | "Skipped" | "XFailed");
    err || warn
        || outcome
        || name.ends_with("Exception")
        || name.ends_with("ExceptionGroup")
        || name.ends_with("Interrupt")
        || name.ends_with("Exit")
        || matches!(name, "StopIteration" | "StopAsyncIteration")
}

pub(super) fn parse_pytest_nodeid(s: &str) -> Option<(&str, &str)> {
    let (path, after_sep) = s.split_once("::")?;
    let stem = path.strip_suffix(".py")?;
    let valid_path = !stem.is_empty()
        && !stem.ends_with(['/', '.'])
        && !path.starts_with('-')
        && !path.contains(':')
        && path
            .bytes()
            .all(|b| !b.is_ascii_whitespace() && !b.is_ascii_control());
    if !valid_path
        || !after_sep
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    let (mut depth, mut end) = (0usize, after_sep.len());
    for (idx, ch) in after_sep.char_indices() {
        match ch {
            '[' => depth = depth.checked_add(1)?,
            ']' => depth = depth.checked_sub(1)?,
            c if c.is_ascii_whitespace() && depth == 0 => {
                end = idx;
                break;
            }
            c if c.is_control() => return None,
            _ => {}
        }
    }
    (depth == 0 && end > 0).then(|| (path, after_sep.get(end..).unwrap_or("")))
}

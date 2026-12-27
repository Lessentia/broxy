use super::*;

pub(super) fn devices(text: &str) -> impl Iterator<Item = std::ops::Range<usize>> + '_ {
    let mut consumed = 0;
    text.match_indices(['-', '\'', '’'])
        .filter_map(move |(at, _)| {
            if at < consumed {
                return None;
            }
            let range = device(text, at)?;
            consumed = range.end;
            Some(range)
        })
}

fn device(text: &str, at: usize) -> Option<std::ops::Range<usize>> {
    // Bound both directions even for a line of punctuation.
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-');
    if text[at..].starts_with("--") {
        return None;
    }
    let left = &text[text.ceil_char_boundary(at.saturating_sub(96))..at];
    let right = &text[at..text.floor_char_boundary((at + 128).min(text.len()))];
    let prefix = left.trim_end_matches(part);
    let owner = &left[prefix.len()..];
    if owner.is_empty() || !owner.chars().any(char::is_alphanumeric) {
        return None;
    }
    let tail = if let Some(rest) = right.strip_prefix('-') {
        let tail = rest.trim_start_matches(part);
        let id = &rest[..rest.len() - tail.len()];
        let factory = ["desktop", "laptop"]
            .iter()
            .any(|s| owner.eq_ignore_ascii_case(s))
            && id.len() >= 5
            && id.bytes().all(|b| b.is_ascii_alphanumeric())
            && (id.bytes().any(|b| b.is_ascii_digit())
                || id.bytes().all(|b| b.is_ascii_uppercase()));
        // Model names must occupy a complete edge of the hostname. A word in
        // the middle of a branch slug gives no evidence of a machine.
        let base = id
            .rsplit_once('-')
            .filter(|(_, n)| (1..=2).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
            .map_or(id, |(prefix, _)| prefix);
        let mac = [
            "macbook",
            "macbook-air",
            "macbook-pro",
            "imac",
            "mac-mini",
            "mac-studio",
        ]
        .iter()
        .any(|model| {
            base.eq_ignore_ascii_case(model)
                || model.contains('-')
                    && owner.eq_ignore_ascii_case(model)
                    && !id.contains('-')
                    && id.chars().any(char::is_alphabetic)
        });
        if !factory && !mac {
            return None;
        }
        tail
    } else {
        let rest = right
            .strip_prefix("'s ")
            .or_else(|| right.strip_prefix("’s "))?;
        [
            "MacBook Pro",
            "MacBook Air",
            "MacBook",
            "Mac mini",
            "Mac Studio",
            "iMac",
            "Mac Pro",
        ]
        .iter()
        .find_map(|model| rest.strip_prefix(model).filter(|s| !s.starts_with(part)))?
    };
    Some(at - owner.len()..at + right.len() - tail.len())
}

pub(super) fn prose(
    text: &str,
    handles: &[(usize, usize)],
    ends: &mut Ends,
    emit: &mut impl FnMut(Lexeme),
) {
    // Require a role and a name-shaped value. Never consume an adjacent line or a diagnostic predicate.
    for word in text.split_ascii_whitespace() {
        let role = word.trim_end_matches(':');
        if !matches!(
            role,
            "tenant"
                | "customer"
                | "client"
                | "organization"
                | "org"
                | "user"
                | "owner"
                | "account"
                | "email"
                | "contact"
                | "author"
                | "maintainer"
                | "cluster"
                | "peer"
                | "host"
                | "server"
                | "пользователя"
                | "клиента"
                | "пользователь"
                | "владельца"
        ) {
            continue;
        }
        let Some(range) = text.substr_range(word) else {
            continue;
        };
        let Some(tail) = text.get(range.end..) else {
            continue;
        };
        let tail = tail.trim_start_matches([' ', '\t']);
        let at = text.len() - tail.len();
        let Some(&first) = tail.as_bytes().first() else {
            continue;
        };
        let token = match first {
            b'"' => Token::Double { escaped: false },
            b'\'' => Token::Single { escaped: false },
            _ => Token::Bare,
        };
        let start = at + token.open_len();
        let mut end = ends.value(token, text, start, handles);
        if token == Token::Bare {
            let Some(name) = text.get(start..end) else {
                continue;
            };
            let assigned = text
                .get(..range.start)
                .is_some_and(|s| s.ends_with("for ") || s.ends_with("для "));
            let predicate = role == word
                && (assigned && name == "in"
                    || !assigned
                        && matches!(
                            (role, name),
                            ("client" | "server" | "peer", "TLS" | "HTTP" | "TCP")
                                | ("owner" | "user" | "tenant", "policy" | "permissions")
                        ));
            // In network diagnostics a bare terminal OS status after server: is a predicate.
            // Quoted values, assignments, role arguments and longer names remain private.
            if !assigned
                && word == "server:"
                && matches!(name, "ECONNREFUSED" | "ECONNRESET" | "ETIMEDOUT")
                && text.get(end..).is_some_and(|s| {
                    let rest = s.trim_start_matches([' ', '\t']);
                    rest.is_empty() || rest.starts_with(['\r', '\n'])
                })
            {
                continue;
            }
            if predicate
                || name.is_empty()
                || name.starts_with(['=', ':', '{', '['])
                || name.contains('=')
                || matches!(
                    name.trim_end_matches(':'),
                    "INFO" | "WARN" | "DEBUG" | "FATAL" | "TRACE" | "ERROR"
                )
                || (!assigned
                    && !name.starts_with(char::is_uppercase)
                    && !matches!(
                        role,
                        "tenant" | "customer" | "owner" | "contact" | "maintainer" | "author"
                    ))
                || matches!(
                    name,
                    "not"
                        | "is"
                        | "of"
                        | "missing"
                        | "unavailable"
                        | "failed"
                        | "timeout"
                        | "HTTP"
                        | "ID"
                )
            {
                continue;
            }
            let next = text
                .get(end..)
                .and_then(|s| s.strip_prefix(' '))
                .unwrap_or("");
            if name.starts_with(char::is_uppercase)
                && let Some(last) = next.split_ascii_whitespace().next()
                && next.starts_with(last)
                && last.starts_with(char::is_uppercase)
                && last.chars().skip(1).all(char::is_lowercase)
                && last.chars().count() > 1
            {
                end += 1 + last.len();
            }
        }
        if role == "host" {
            let Some(part) = text.get(start..end).and_then(host_range) else {
                continue;
            };
            end = start + part.end;
        }
        if end > start {
            emit(Lexeme::value(
                range.start,
                start..end,
                RefKind::Secret,
                token,
                true,
            ));
        }
    }
}

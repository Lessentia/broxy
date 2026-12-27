//! Personal identifiers use opaque, session-scoped handles, including on raw pipes.
use super::{Ends, FieldKind, Lead, Lexeme, Space, Token, ValueIntro};
use crate::domain::fingerprint::{
    bare_colon_identity, environment_marker, host_key, host_range, identity_key, sensitive_key,
};
use broxy_vault::RefKind;

pub(in crate::domain) fn identities(
    text: &str,
    handles: &[(usize, usize)],
    secrets: bool,
    fingerprint: bool,
    mut emit: impl FnMut(Lexeme),
) {
    let mut ends = Ends::default();
    if secrets {
        super::database::records(text, &mut emit);
    }
    let has_unicode = secrets && text.contains("\\u");
    if fingerprint || has_unicode {
        for (sep, _) in text.match_indices([':', '=']) {
            if let Some(hit) = field(text, sep, handles, fingerprint, has_unicode, &mut ends) {
                emit(hit);
            }
        }
    }
    if fingerprint && let Some(hit) = incomplete(text, handles, &mut ends) {
        emit(hit);
    }
    if fingerprint {
        prose(text, handles, &mut ends, &mut emit);
        for range in devices(text) {
            emit(Lexeme::value(
                range.start,
                range,
                RefKind::Secret,
                Token::Bare,
                true,
            ));
        }
    }
}

fn key_before(
    head: &str,
    fingerprint: bool,
    has_unicode: bool,
) -> Option<(usize, std::borrow::Cow<'_, str>, bool)> {
    let (name, quoted) = if let Some(s) = head.strip_suffix("\\\"") {
        (s, true)
    } else if let Some(s) = head.strip_suffix(['"', '\'']) {
        (s, true)
    } else {
        (head, false)
    };
    let left =
        name.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '\\'));
    let raw_key = name[left.len()..].trim_start_matches('-');
    let escaped = raw_key.len() <= 120 && raw_key.contains("\\u");
    let key = if escaped {
        let mut parts = raw_key.split("\\u");
        let mut decoded = parts.next()?.to_owned();
        for part in parts {
            let (hex, rest) = part.split_at_checked(4)?;
            decoded.push(char::from(u8::from_str_radix(hex, 16).ok()?));
            decoded.push_str(rest);
        }
        std::borrow::Cow::Owned(decoded)
    } else {
        std::borrow::Cow::Borrowed(raw_key)
    };
    if fingerprint && (identity_key(&key) || key.eq_ignore_ascii_case("label"))
        || has_unicode && escaped && sensitive_key(&key)
    {
        return Some((left.len(), key, quoted));
    }
    None
}

// The key and value may arrive in separate frames with arbitrary JSON whitespace.
fn incomplete(text: &str, handles: &[(usize, usize)], ends: &mut Ends) -> Option<Lexeme> {
    let head = text.trim_end_matches([' ', '\t', '\r', '\n']);
    let (before_sep, has_sep) = match head.strip_suffix([':', '=']) {
        Some(before) => (before.trim_end_matches([' ', '\t', '\r', '\n']), true),
        None => (head, false),
    };
    let (context, _, quoted) = key_before(before_sep, true, false)?;
    let space = if quoted {
        Space::Json
    } else {
        Space::Horizontal
    };
    if !quoted && text.get(context..)?.contains(['\r', '\n']) {
        return None;
    }
    let lead = if has_sep {
        Lead::Value(ValueIntro::Field(space, FieldKind::Short))
    } else {
        Lead::Separator(space, FieldKind::Short)
    };
    lead.read(text, context, text.len(), handles, ends)
}

fn is_uri_login(left: &str) -> bool {
    let Some(before) = left.strip_suffix("://") else {
        return false;
    };
    let prefix = before
        .trim_end_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    let scheme = left[prefix.len()..].to_ascii_lowercase();
    matches!(scheme.as_str(), "http://" | "https://" | "ws://" | "wss://")
        || super::RULES
            .iter()
            .any(|(rule, names)| *rule == super::Rule::Uri && names.contains(&scheme.as_str()))
}

fn field(
    text: &str,
    sep: usize,
    handles: &[(usize, usize)],
    fingerprint: bool,
    has_unicode: bool,
    ends: &mut Ends,
) -> Option<Lexeme> {
    let head_all = text[..sep].trim_end_matches([' ', '\t', '\r', '\n']);
    let (mut context, key, quoted) = key_before(head_all, fingerprint, has_unicode)?;
    if !quoted && text[head_all.len()..sep].contains(['\r', '\n']) {
        return None;
    }
    let key = key.as_ref();
    let left = &head_all[..context];
    // A URI login named "user" or "host" must not start a second field that eats the host.
    // Limit this to protocols with their own credential grammar and the colon separator.
    if !quoted && text.as_bytes().get(sep) == Some(&b':') && is_uri_login(left) {
        return None;
    }
    let after_sep = &text[sep + 1..];
    let tail = if quoted {
        after_sep.trim_start_matches([' ', '\t', '\r', '\n'])
    } else {
        after_sep.trim_start_matches([' ', '\t'])
    };
    let layout = if quoted {
        Space::Json
    } else {
        Space::Horizontal
    };
    let intro = ValueIntro::Field(layout, FieldKind::Short);
    if tail == "\\" {
        return Lead::Value(intro).read(text, context, text.len() - 1, handles, ends);
    }
    if !quoted
        && tail
            .strip_prefix('"')
            .is_some_and(|s| s.trim_start().starts_with([',', '}', ']']))
    {
        return None;
    }
    let at = text.len() - tail.len();
    let token = super::field::pick_token(intro, text, at)?;
    if token == Token::Bare
        && (quoted
            || key.eq_ignore_ascii_case("label")
            || !(text[sep..].starts_with('=')
                || bare_colon_identity(key)
                || key.eq_ignore_ascii_case("user") && head_all.len() == sep && at == sep + 1))
    {
        return None;
    }
    let start = at + token.open_len();
    let mut end = ends.value(token, text, start, handles);
    if token == Token::Bare {
        let raw = text.get(start..end)?;
        let cut = raw.find(['&', ')', '>', '`']).unwrap_or(raw.len());
        let trimmed = raw.get(..cut)?.trim_end_matches(['.', ':', '?', '!']);
        end = start + trimmed.len();
    }
    if start == text.len() {
        return Some(Lexeme::value(
            context,
            start..start,
            RefKind::Secret,
            token,
            false,
        ));
    }
    let (start, end) = if host_key(key) {
        let raw = text.get(start..end)?;
        let range = host_range(raw)?;
        // Address literals already have an exact span and a session-local alias.
        if key.eq_ignore_ascii_case("peer")
            && raw.get(range.clone())?.parse::<core::net::IpAddr>().is_ok()
        {
            return None;
        }
        (start + range.start, start + range.end)
    } else {
        (start, end)
    };
    if end <= start {
        return None;
    }
    // Keep tentative labels through the end of the string so a later sibling
    // can identify the record. Never borrow a marker from another object.
    const NEAR: usize = super::FRAME - 64;
    let mut private = true;
    if key.eq_ignore_ascii_case("label") {
        let edge = ['{', '}', '[', ']'];
        let prefix = &left[left.ceil_char_boundary(left.len().saturating_sub(NEAR))..];
        let before = prefix.rsplit(edge).next()?;
        let suffix = &text[end..text.floor_char_boundary((end + NEAR).min(text.len()))];
        if environment(before) {
            context -= before.len();
        } else {
            private = following_marker(suffix) || devices(&text[start..end]).next().is_some();
        }
    }
    Some(Lexeme::value(
        context,
        start..end,
        RefKind::Secret,
        token,
        private,
    ))
}

fn following_marker(suffix: &str) -> bool {
    let Some(rest) = suffix.strip_prefix(['"', '\'']) else {
        return false;
    };
    let mut depth = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    for (i, c) in rest.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' && quoted {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if !quoted {
            if matches!(c, '{' | '[') {
                depth += 1;
            } else if matches!(c, '}' | ']') && depth > 0 {
                depth -= 1;
            } else if depth == 0 && matches!(c, ',' | '}' | ']') {
                if environment(&rest[start..i]) {
                    return true;
                }
                if c != ',' {
                    return false;
                }
                start = i + 1;
            }
        }
    }
    depth == 0 && !quoted && environment(&rest[start..])
}

fn environment(neighbors: &str) -> bool {
    neighbors.split(',').any(|pair| {
        let Some((key, value)) = pair.split_once(':') else {
            return false;
        };
        environment_marker(
            key.trim().trim_matches('"'),
            Some(value.trim().trim_matches('"')),
        )
    })
}

mod natural_text;
use natural_text::{devices, prose};

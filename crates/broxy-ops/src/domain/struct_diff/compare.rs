use super::{Change, MAX_CHANGES, Tree};

pub(super) fn compare_trees(
    path: &str,
    key: &str,
    a: &Tree,
    b: &Tree,
    out: &mut Vec<Change>,
    total: &mut usize,
) {
    if a == b {
        return;
    }
    // Do not descend into credentials. Child names and numbers can be secrets too.
    if matches!(a, Tree::Map(_) | Tree::Seq(_)) && secret_group(&normalized(key)) {
        return push_change(path, key, None, Some(a), Some(b), out, total);
    }
    match (a, b) {
        (Tree::Map(ma), Tree::Map(mb)) => {
            for (k, va) in ma {
                let child = join_path(path, &safe_key(k));
                match mb.get(k) {
                    Some(vb) => compare_trees(&child, k, va, vb, out, total),
                    None => push_change(&child, k, Some("removed"), Some(va), None, out, total),
                }
            }
            for (k, vb) in mb {
                if !ma.contains_key(k) {
                    push_change(
                        &join_path(path, &safe_key(k)),
                        k,
                        Some("added"),
                        None,
                        Some(vb),
                        out,
                        total,
                    );
                }
            }
        }
        (Tree::Seq(sa), Tree::Seq(sb)) => {
            for (i, (va, vb)) in sa.iter().zip(sb.iter()).enumerate() {
                compare_trees(&format!("{path}[{i}]"), key, va, vb, out, total);
            }
            for (i, v) in sa.iter().enumerate().skip(sb.len()) {
                push_change(
                    &format!("{path}[{i}]"),
                    key,
                    Some("removed"),
                    Some(v),
                    None,
                    out,
                    total,
                );
            }
            for (i, v) in sb.iter().enumerate().skip(sa.len()) {
                push_change(
                    &format!("{path}[{i}]"),
                    key,
                    Some("added"),
                    None,
                    Some(v),
                    out,
                    total,
                );
            }
        }
        _ => {
            let op =
                (std::mem::discriminant(a) != std::mem::discriminant(b)).then_some("type_changed");
            push_change(path, key, op, Some(a), Some(b), out, total);
        }
    }
}

fn push_change(
    path: &str,
    key: &str,
    op: Option<&'static str>,
    old: Option<&Tree>,
    new: Option<&Tree>,
    out: &mut Vec<Change>,
    total: &mut usize,
) {
    *total += 1;
    if out.len() >= MAX_CHANGES {
        return;
    }
    let sensitive = is_private_key(key);
    let safe_old = old.and_then(|v| safe_scalar(v, sensitive));
    let safe_new = new.and_then(|v| safe_scalar(v, sensitive));
    let redacted =
        sensitive || (old.is_some() && safe_old.is_none()) || (new.is_some() && safe_new.is_none());
    out.push(Change {
        path: if path.is_empty() {
            "$".into()
        } else {
            path.to_owned()
        },
        op,
        old: safe_old,
        new: safe_new,
        redacted: redacted.then_some(true),
    });
}

fn safe_scalar(v: &Tree, sensitive: bool) -> Option<Tree> {
    if sensitive {
        return None;
    }
    match v {
        Tree::Null | Tree::Bool(_) | Tree::Int(_) => Some(v.clone()),
        Tree::Float(f) if f.is_finite() => Some(Tree::Float(*f)),
        Tree::Str(s) if is_safe_str(s) => Some(Tree::Str(s.clone())),
        Tree::Float(_) | Tree::Str(_) | Tree::Seq(_) | Tree::Map(_) => None,
    }
}

fn is_safe_str(s: &str) -> bool {
    if matches!(s, "localhost" | "127.0.0.1" | "0.0.0.0" | "::1" | "::") {
        return true;
    }
    let mut p = s.strip_prefix('v').unwrap_or(s).split('.');
    if let (Some(a), Some(b), Some(c), None) = (p.next(), p.next(), p.next(), p.next())
        && [a, b, c]
            .iter()
            .all(|x| !x.is_empty() && x.len() <= 5 && x.bytes().all(|d| d.is_ascii_digit()))
    {
        return true;
    }
    matches!(
        s.to_ascii_lowercase().as_str(),
        "ok" | "healthy"
            | "unhealthy"
            | "failed"
            | "degraded"
            | "reachable"
            | "unreachable"
            | "online"
            | "offline"
            | "enabled"
            | "disabled"
            | "true"
            | "false"
            | "strict"
            | "dev"
            | "minimal"
            | "info"
            | "warn"
            | "error"
            | "debug"
            | "trace"
            | "http"
            | "https"
            | "tcp"
            | "udp"
            | "grpc"
            | "always"
            | "never"
            | "ifnotpresent"
            | "rollingupdate"
            | "recreate"
            | "get"
            | "post"
            | "put"
            | "delete"
            | "json"
            | "toml"
            | "yaml"
            | "sql"
    )
}

fn normalized(key: &str) -> String {
    key.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn secret_group(norm: &str) -> bool {
    const SECRETS: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "token",
        "apikey",
        "key",
        "pin",
        "otp",
        "auth",
        "cookie",
        "credential",
        "private",
    ];
    SECRETS.iter().any(|p| norm.contains(p))
}

fn is_private_key(key: &str) -> bool {
    let norm = normalized(key);
    const PATTERNS: &[&str] = &[
        "user",
        "login",
        "owner",
        "email",
        "mail",
        "phone",
        "author",
        "maintainer",
        "contact",
        "host",
        "node",
        "peer",
        "server",
        "endpoint",
        "url",
        "uri",
        "dsn",
        "addr",
        "ip",
        "image",
        "registry",
        "tenant",
        "customer",
        "client",
        "org",
        "cluster",
        "workdir",
        "path",
        "dir",
        "home",
        "note",
        "comment",
        "message",
        "account",
        "session",
        "device",
        "machine",
        "computer",
        "subject",
        "issuer",
    ];
    secret_group(&norm) || PATTERNS.iter().any(|p| norm.contains(p))
}

fn safe_key(key: &str) -> String {
    if key.is_empty()
        || key.len() > 48
        || key.contains(['@', '/', '\\', ' ', '\t', '\n', ':'])
        || key.parse::<core::net::IpAddr>().is_ok()
    {
        "<opaque_key>".to_owned()
    } else {
        key.to_owned()
    }
}

fn join_path(parent: &str, segment: &str) -> String {
    if parent.is_empty() {
        segment.to_owned()
    } else {
        format!("{parent}.{segment}")
    }
}

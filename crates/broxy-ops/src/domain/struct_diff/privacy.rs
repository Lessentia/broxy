//! Privacy redaction policy, bounded change accumulator, and lazy path formatting.
use super::{MAX_CHANGES, Tree};
use serde::Serialize;

#[derive(Clone, Copy)]
pub(super) enum PathSeg<K> {
    Key(K),
    Index(usize),
}

#[derive(Serialize)]
pub(super) struct Change {
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    op: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    old: Option<Tree>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new: Option<Tree>,
    #[serde(skip_serializing_if = "Option::is_none")]
    redacted: Option<bool>,
}

#[derive(Default)]
pub(super) struct Changes {
    items: Vec<Change>,
    total: usize,
}

impl Changes {
    pub(super) fn into_parts(self) -> (Vec<Change>, usize) {
        (self.items, self.total)
    }

    pub(super) fn has_room(&self, pending: usize) -> bool {
        self.items.len() + pending < MAX_CHANGES
    }

    pub(super) fn record_overflow(&mut self) {
        self.total += 1;
    }

    pub(super) fn push(
        &mut self,
        path: &[PathSeg<&str>],
        key: &str,
        op: Option<&'static str>,
        old: Option<&Tree>,
        new: Option<&Tree>,
    ) {
        self.total += 1;
        if self.items.len() >= MAX_CHANGES {
            return;
        }
        let sensitive = is_private_key(key);
        let safe_old = old.and_then(|v| safe_scalar(v, sensitive));
        let safe_new = new.and_then(|v| safe_scalar(v, sensitive));
        let redacted = sensitive
            || (old.is_some() && safe_old.is_none())
            || (new.is_some() && safe_new.is_none());
        self.items.push(Change {
            path: format_path(path),
            op,
            old: safe_old,
            new: safe_new,
            redacted: redacted.then_some(true),
        });
    }
}

fn format_path(segs: &[PathSeg<&str>]) -> String {
    if segs.is_empty() {
        return "$".into();
    }
    let mut out = String::new();
    for &seg in segs {
        match seg {
            PathSeg::Key(k) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(safe_key(k));
            }
            PathSeg::Index(i) => {
                out.push('[');
                out.push_str(&i.to_string());
                out.push(']');
            }
        }
    }
    out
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

pub(super) fn is_secret_key(key: &str) -> bool {
    let mut buf = [0u8; 64];
    let mut len = 0usize;
    for b in key.bytes().filter(u8::is_ascii_alphanumeric) {
        let Some(slot) = buf.get_mut(len) else {
            return secret_group(&normalized(key));
        };
        *slot = b.to_ascii_lowercase();
        len += 1;
    }
    buf.get(..len)
        .and_then(|s| core::str::from_utf8(s).ok())
        .is_some_and(secret_group)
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

fn safe_key(key: &str) -> &str {
    if key.is_empty()
        || key.len() > 48
        || key.contains(['@', '/', '\\', ' ', '\t', '\n', ':'])
        || key.parse::<core::net::IpAddr>().is_ok()
    {
        "<opaque_key>"
    } else {
        key
    }
}

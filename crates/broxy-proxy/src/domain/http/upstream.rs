use super::ProxyError;

/// Upstream transport scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

/// Validated upstream base URL (`http://host:port/base` or `https://host:port/base`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUpstream {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub base_path: String,
}

impl ParsedUpstream {
    /// Parses an upstream base URL such as `https://api.openai.com` or `http://127.0.0.1:9000`.
    pub fn parse(raw: &str) -> Result<Self, ProxyError> {
        let trimmed = raw.trim();
        let (scheme, rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") {
            (Scheme::Https, r, 443u16)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (Scheme::Http, r, 80u16)
        } else {
            return Err(ProxyError::InvalidUpstream(String::new()));
        };

        let (authority, tail) = match rest.find(['/', '?', '#']) {
            Some(idx) => (
                rest.get(..idx).unwrap_or(""),
                rest.get(idx..).unwrap_or(""),
            ),
            None => (rest, ""),
        };
        let base_path = if tail.starts_with('/') {
            let path_end = tail.find(['?', '#']).unwrap_or(tail.len());
            tail.get(..path_end)
                .unwrap_or("")
                .trim_end_matches('/')
                .to_string()
        } else {
            String::new()
        };

        if authority.is_empty() {
            return Err(ProxyError::InvalidUpstream(String::new()));
        }
        let (host, port) = parse_host_port(authority, default_port)
            .ok_or_else(|| ProxyError::InvalidUpstream(String::new()))?;

        Ok(Self {
            scheme,
            host,
            port,
            base_path,
        })
    }

    /// Formats `host` or `host:port` for the HTTP/1.1 `Host` header.
    #[must_use]
    pub fn host_header(&self) -> String {
        let is_default = matches!(
            (self.scheme, self.port),
            (Scheme::Http, 80) | (Scheme::Https, 443)
        );
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if is_default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// Combines upstream `base_path` with incoming request `path`.
    #[must_use]
    pub fn join_path(&self, req_path: &str) -> String {
        if self.base_path.is_empty() {
            req_path.to_string()
        } else if req_path.starts_with('/') {
            format!("{}{req_path}", self.base_path)
        } else {
            format!("{}/{req_path}", self.base_path)
        }
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if authority.is_empty()
        || authority.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '@' | '?' | '#' | '/' | '\\')
        })
    {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        host.parse::<core::net::Ipv6Addr>().ok()?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().ok().filter(|&n| n > 0)?,
            None if tail.is_empty() => default_port,
            None => return None,
        };
        return Some((host.to_string(), port));
    }
    if authority.contains(['[', ']']) {
        return None;
    }
    match authority.rsplit_once(':') {
        Some((host, port_str)) if is_valid_host(host) && !host.contains(':') => {
            let port = port_str.parse::<u16>().ok().filter(|&n| n > 0)?;
            Some((host.to_string(), port))
        }
        Some(_) => None,
        None if is_valid_host(authority) => Some((authority.to_string(), default_port)),
        None => None,
    }
}

fn is_valid_host(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

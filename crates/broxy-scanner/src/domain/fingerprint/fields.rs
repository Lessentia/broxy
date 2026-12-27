//! Canonical credential, identity, host, and query-parameter field name predicates.

pub(in crate::domain) const CREDENTIALS: &[&str] = &[
    "password", "passwd", "passphrase", "passcode", "cvv", "cvc", "otp", "totp", "secret",
    "secret_key", "api_key", "x_api_key", "access_key", "access_token", "auth_token", "session_token",
    "csrf_token", "client_secret", "private_key", "token", "authorization", "bearer_token", "refresh_token",
    "id_token", "signing_key", "webhook_secret", "bot_token", "cookie", "set_cookie", "hmac_key",
    "encryption_key", "master_key", "x_auth_token", "aws_secret_access_key", "aws_session_token", "aws_access_key_id",
    "pin", "dsn", "connection_string", "database_url", "redis_url",
];

const HOST_MAX_LEN: usize = 13;
const SENSITIVE_MAX_LEN: usize = 18;

const HOST_LAST_MASK: u32 = letter_mask(b"eprst");
const IDENTITY_LAST_MASK: u32 = letter_mask(b"delnprst");
const BARE_COLON_LAST_MASK: u32 = letter_mask(b"elnprst");
const SENSITIVE_LAST_MASK: u32 = letter_mask(b"cdeglnptvy");
const QUERY_LAST_MASK: u32 = letter_mask(b"cdeghlnprstvy");

const fn letter_mask(mut letters: &[u8]) -> u32 {
    let mut mask = 0u32;
    while let [byte, rest @ ..] = letters {
        if byte.is_ascii_lowercase() {
            mask |= 1u32 << (*byte - b'a');
        }
        letters = rest;
    }
    mask
}

#[inline]
const fn in_letter_mask(mask: u32, byte: u8) -> bool {
    let lower = byte.to_ascii_lowercase();
    lower.is_ascii_lowercase() && (mask & (1u32 << (lower - b'a'))) != 0
}

#[inline]
const fn is_boundary(prev: u8, curr: u8) -> bool {
    !matches!(curr, b'_' | b'-')
        && (matches!(prev, b'_' | b'-' | b'.')
            || prev.is_ascii_lowercase() && curr.is_ascii_uppercase())
}

#[inline]
fn trim_trailing_seps(bytes: &[u8]) -> usize {
    let mut pos = bytes.len();
    while let Some(next) = pos.checked_sub(1)
        && matches!(bytes.get(next), Some(b'_' | b'-'))
    {
        pos = next;
    }
    pos
}

/// Yields the previous virtual byte of `field_name(key)` without allocation.
/// UTF-8 leading bytes (`0xC5`, `0xE2`) never occur as continuation bytes, so
/// `[0xC5, 0xBF]` and `[0xE2, 0x84, 0xAA]` uniquely identify `'ſ'` and `'K'`.
#[inline]
fn prev_folded_byte(bytes: &[u8], pos: &mut usize) -> Option<u8> {
    let next = pos.checked_sub(1)?;
    let byte = *bytes.get(next)?;
    if byte < 0x80 {
        *pos = next;
        return Some(byte);
    }
    if byte == 0xBF
        && let Some(prev) = next.checked_sub(1)
        && bytes.get(prev) == Some(&0xC5)
    {
        *pos = prev;
        return Some(b's');
    }
    if byte == 0xAA
        && let Some(start) = next.checked_sub(2)
        && bytes.get(start..next) == Some([0xE2, 0x84].as_slice())
    {
        *pos = start;
        return Some(b'k');
    }
    *pos = next;
    Some(byte)
}

#[inline]
fn scan_key<const MAX_LEN: usize>(
    key: &str,
    last_mask: u32,
    is_exact: impl Fn(&[u8]) -> bool,
    is_suffix: impl Fn(&[u8]) -> bool,
) -> bool {
    let bytes = key.as_bytes();
    let mut pos = trim_trailing_seps(bytes);
    let Some(last) = prev_folded_byte(bytes, &mut pos) else {
        return false;
    };
    if !in_letter_mask(last_mask, last) {
        return false;
    }

    let mut buf = [0u8; MAX_LEN];
    let Some(slot) = buf.get_mut(MAX_LEN - 1) else {
        return false;
    };
    *slot = last.to_ascii_lowercase();
    let mut len = 1usize;
    let mut curr = last;

    while let Some(prev) = prev_folded_byte(bytes, &mut pos) {
        if is_boundary(prev, curr)
            && len >= 2
            && buf.get(MAX_LEN - len..).is_some_and(&is_suffix)
        {
            return true;
        }
        if matches!(prev, b'_' | b'-') {
            curr = prev;
        } else if prev.is_ascii_alphabetic() {
            if len == MAX_LEN {
                return false;
            }
            len += 1;
            let Some(slot) = buf.get_mut(MAX_LEN - len) else {
                return false;
            };
            *slot = prev.to_ascii_lowercase();
            curr = prev;
        } else {
            return false;
        }
    }
    len >= 2 && buf.get(MAX_LEN - len..).is_some_and(is_exact)
}

#[inline]
fn is_host_suffix(s: &[u8]) -> bool {
    matches!(
        s,
        b"ip" | b"host" | b"hostname" | b"ipaddress" | b"remoteaddr" | b"remoteaddress"
    )
}

#[inline]
fn is_host_exact(s: &[u8]) -> bool {
    is_host_suffix(s)
        || matches!(
            s,
            b"peer" | b"peerip" | b"clientip" | b"sourceip" | b"remoteip" | b"serverip"
                | b"servername"
        )
}

#[inline]
fn is_identity(s: &[u8]) -> bool {
    matches!(
        s,
        b"user" | b"mail" | b"owner" | b"login" | b"email" | b"phone"
            | b"tenant" | b"author" | b"userid" | b"account" | b"contact" | b"logname"
            | b"surname" | b"customer" | b"username" | b"fullname" | b"lastname"
            | b"firstname" | b"accountid" | b"sessionid" | b"maintainer" | b"devicename"
            | b"phonenumber" | b"displayname" | b"machinename" | b"organization"
            | b"computername"
    )
}

#[inline]
fn is_bare_colon_extra(s: &[u8]) -> bool {
    matches!(s, b"email" | b"login" | b"phone" | b"username")
}

#[inline]
fn is_sensitive_suffix(s: &[u8]) -> bool {
    matches!(
        s,
        b"dsn" | b"token" | b"passwd" | b"secret" | b"apikey" | b"cookie"
            | b"idtoken" | b"hmackey" | b"password" | b"passcode" | b"bottoken"
            | b"redisurl" | b"secretkey" | b"accesskey" | b"authtoken" | b"csrftoken"
            | b"masterkey" | b"passphrase" | b"privatekey" | b"signingkey"
            | b"accesstoken" | b"bearertoken" | b"databaseurl" | b"sessiontoken"
            | b"refreshtoken" | b"authorization" | b"webhooksecret" | b"encryptionkey"
            | b"connectionstring"
    )
}

#[inline]
fn is_sensitive_exact(s: &[u8]) -> bool {
    is_sensitive_suffix(s)
        || matches!(
            s,
            b"cvv" | b"cvc" | b"otp" | b"pin" | b"totp" | b"xapikey" | b"setcookie"
                | b"xauthtoken" | b"clientsecret" | b"awsaccesskeyid" | b"awssessiontoken"
                | b"awssecretaccesskey"
        )
}

#[inline]
fn is_query_exact(s: &[u8]) -> bool {
    matches!(
        s,
        b"key" | b"sig" | b"auth" | b"signature" | b"xamzsignature" | b"xamzcredential"
            | b"xamzsecuritytoken"
    )
}

// Use the same two Unicode equivalents as the literal grammar, only for comparisons.
// Spans and the bytes retained by the vault always refer to the original input.
pub(in crate::domain) fn field_name(key: &str) -> std::borrow::Cow<'_, str> {
    if key.is_ascii() {
        std::borrow::Cow::Borrowed(key)
    } else {
        std::borrow::Cow::Owned(key.replace('ſ', "s").replace('K', "k"))
    }
}

/// Returns true for host or IP address field names (exact or word-boundary suffix).
pub fn host_key(key: &str) -> bool {
    scan_key::<HOST_MAX_LEN>(key, HOST_LAST_MASK, is_host_exact, is_host_suffix)
}

/// Canonical credential field predicate shared by scanner and JSON/HTTP wrappers.
pub fn sensitive_key(key: &str) -> bool {
    scan_key::<SENSITIVE_MAX_LEN>(
        key,
        SENSITIVE_LAST_MASK,
        is_sensitive_exact,
        is_sensitive_suffix,
    )
}

/// A direct personal identifier, independent of the surrounding object.
pub fn identity_key(key: &str) -> bool {
    scan_key::<HOST_MAX_LEN>(
        key,
        IDENTITY_LAST_MASK,
        |s| is_host_exact(s) || is_identity(s),
        |s| is_host_suffix(s) || is_identity(s),
    )
}

pub(in crate::domain) fn bare_colon_identity(key: &str) -> bool {
    scan_key::<HOST_MAX_LEN>(
        key,
        BARE_COLON_LAST_MASK,
        |s| is_host_exact(s) || is_bare_colon_extra(s),
        |s| is_host_suffix(s) || is_bare_colon_extra(s),
    )
}

/// Credential or personal parameter in a URL query string.
pub(in crate::domain) fn query_sensitive_key(key: &str) -> bool {
    scan_key::<SENSITIVE_MAX_LEN>(
        key,
        QUERY_LAST_MASK,
        |s| is_query_exact(s) || is_sensitive_exact(s) || is_host_exact(s) || is_identity(s),
        |s| is_sensitive_suffix(s) || is_host_suffix(s) || is_identity(s),
    )
}

#[cfg(test)]
mod tests;

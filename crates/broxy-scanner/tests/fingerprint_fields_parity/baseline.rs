pub(super) const BASELINE_HOST_EXACT: &[&str] = &[
    "peer",
    "host",
    "hostname",
    "clientip",
    "ip",
    "ipaddress",
    "remoteaddr",
    "remoteaddress",
    "servername",
    "sourceip",
    "remoteip",
    "peerip",
    "serverip",
];
pub(super) const BASELINE_HOST_SUFFIXES: &[&str] = &[
    "host",
    "hostname",
    "ip",
    "ipaddress",
    "remoteaddr",
    "remoteaddress",
];
pub(super) const BASELINE_IDENTITY: &[&str] = &[
    "account",
    "tenant",
    "customer",
    "organization",
    "author",
    "maintainer",
    "contact",
    "username",
    "owner",
    "login",
    "logname",
    "user",
    "email",
    "mail",
    "phone",
    "phonenumber",
    "fullname",
    "displayname",
    "firstname",
    "lastname",
    "surname",
    "userid",
    "accountid",
    "sessionid",
    "devicename",
    "computername",
    "machinename",
];
pub(super) const BASELINE_CREDENTIALS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "cvv",
    "cvc",
    "otp",
    "totp",
    "secret",
    "secret_key",
    "api_key",
    "x_api_key",
    "access_key",
    "access_token",
    "auth_token",
    "session_token",
    "csrf_token",
    "client_secret",
    "private_key",
    "token",
    "authorization",
    "bearer_token",
    "refresh_token",
    "id_token",
    "signing_key",
    "webhook_secret",
    "bot_token",
    "cookie",
    "set_cookie",
    "hmac_key",
    "encryption_key",
    "master_key",
    "x_auth_token",
    "aws_secret_access_key",
    "aws_session_token",
    "aws_access_key_id",
    "pin",
    "dsn",
    "connection_string",
    "database_url",
    "redis_url",
];
pub(super) const BASELINE_SENSITIVE_SUFFIXES: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "secret",
    "secretkey",
    "apikey",
    "accesskey",
    "accesstoken",
    "authtoken",
    "sessiontoken",
    "csrftoken",
    "privatekey",
    "token",
    "authorization",
    "bearertoken",
    "refreshtoken",
    "idtoken",
    "signingkey",
    "webhooksecret",
    "bottoken",
    "cookie",
    "hmackey",
    "encryptionkey",
    "masterkey",
    "dsn",
    "connectionstring",
    "databaseurl",
    "redisurl",
];

fn baseline_folded(key: &str) -> impl Iterator<Item = u8> + '_ {
    key.bytes()
        .filter(|b| !matches!(b, b'_' | b'-'))
        .map(|b| b.to_ascii_lowercase())
}

fn baseline_field_name(key: &str) -> std::borrow::Cow<'_, str> {
    if key.is_ascii() {
        std::borrow::Cow::Borrowed(key)
    } else {
        std::borrow::Cow::Owned(key.replace('ſ', "s").replace('K', "k"))
    }
}

fn baseline_matches_field(key: &str, exact: &[&str], suffixes: &[&str]) -> bool {
    let folded_key = baseline_field_name(key);
    let key = folded_key.as_ref();
    if exact
        .iter()
        .any(|t| baseline_folded(key).eq(baseline_folded(t)))
    {
        return true;
    }
    key.as_bytes().windows(2).enumerate().any(|(i, pair)| {
        let [prev, curr] = pair else { return false };
        let split = matches!(prev, b'_' | b'-' | b'.')
            || prev.is_ascii_lowercase() && curr.is_ascii_uppercase();
        split
            && !matches!(curr, b'_' | b'-')
            && key
                .get(i + 1..)
                .is_some_and(|tail| suffixes.iter().any(|t| baseline_folded(tail).eq(t.bytes())))
    })
}

pub(super) fn baseline_host_key(key: &str) -> bool {
    baseline_matches_field(key, BASELINE_HOST_EXACT, BASELINE_HOST_SUFFIXES)
}

pub(super) fn baseline_sensitive_key(key: &str) -> bool {
    baseline_matches_field(key, BASELINE_CREDENTIALS, BASELINE_SENSITIVE_SUFFIXES)
}

pub(super) fn baseline_identity_key(key: &str) -> bool {
    baseline_host_key(key) || baseline_matches_field(key, BASELINE_IDENTITY, BASELINE_IDENTITY)
}

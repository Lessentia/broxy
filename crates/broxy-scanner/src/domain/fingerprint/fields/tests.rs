use super::{
    CREDENTIALS, bare_colon_identity, field_name, host_key, identity_key, query_sensitive_key,
    sensitive_key,
};

const BASELINE_HOST_EXACT: &[&str] = &[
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
const BASELINE_HOST_SUFFIXES: &[&str] = &[
    "host",
    "hostname",
    "ip",
    "ipaddress",
    "remoteaddr",
    "remoteaddress",
];
const BASELINE_IDENTITY: &[&str] = &[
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
const BASELINE_SENSITIVE_SUFFIXES: &[&str] = &[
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
const BASELINE_BARE_COLON: &[&str] = &["email", "username", "login", "phone"];
const BASELINE_QUERY_EXACT: &[&str] = &[
    "key",
    "auth",
    "sig",
    "signature",
    "xamzsignature",
    "xamzcredential",
    "xamzsecuritytoken",
];

fn baseline_folded(key: &str) -> impl Iterator<Item = u8> + '_ {
    key.bytes()
        .filter(|b| !matches!(b, b'_' | b'-'))
        .map(|b| b.to_ascii_lowercase())
}

fn baseline_matches_field(key: &str, exact: &[&str], suffixes: &[&str]) -> bool {
    let folded_key = field_name(key);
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

fn baseline_host(key: &str) -> bool {
    baseline_matches_field(key, BASELINE_HOST_EXACT, BASELINE_HOST_SUFFIXES)
}

fn baseline_sensitive(key: &str) -> bool {
    baseline_matches_field(key, CREDENTIALS, BASELINE_SENSITIVE_SUFFIXES)
}

fn baseline_identity(key: &str) -> bool {
    baseline_host(key) || baseline_matches_field(key, BASELINE_IDENTITY, BASELINE_IDENTITY)
}

fn baseline_bare_colon(key: &str) -> bool {
    baseline_host(key) || baseline_matches_field(key, BASELINE_BARE_COLON, BASELINE_BARE_COLON)
}

fn baseline_query(key: &str) -> bool {
    baseline_matches_field(key, BASELINE_QUERY_EXACT, &[])
        || baseline_sensitive(key)
        || baseline_identity(key)
}

fn assert_all_parity(key: &str) {
    assert_eq!(
        host_key(key),
        baseline_host(key),
        "host_key mismatch for {key:?}"
    );
    assert_eq!(
        sensitive_key(key),
        baseline_sensitive(key),
        "sensitive_key mismatch for {key:?}"
    );
    assert_eq!(
        identity_key(key),
        baseline_identity(key),
        "identity_key mismatch for {key:?}"
    );
    assert_eq!(
        bare_colon_identity(key),
        baseline_bare_colon(key),
        "bare_colon mismatch for {key:?}"
    );
    assert_eq!(
        query_sensitive_key(key),
        baseline_query(key),
        "query mismatch for {key:?}"
    );
}

#[test]
fn internal_predicates_match_baseline_on_exact_suffix_and_unicode_cases() {
    let long_a = "a".repeat(200);
    let long_u = "_".repeat(200);
    let static_cases = [
        "",
        "_",
        "---",
        ".",
        "._",
        "2026-12-26T10",
        "00",
        "req",
        "msg",
        "worker",
        "key",
        "KEY",
        "_key_",
        "my_key",
        "myKey",
        "Key",
        "_Key",
        "my_Key",
        "aKHost",
        "ſig",
        "ſignature",
        "x_amz_credential",
        "_x_amz_credential",
        "a_x_amz_credential",
        "x_amz_security_token",
        "aws_secret_access_key",
        "___aws_secret_access_key",
        "x_aws_access_key_id",
        "paſſword",
        "hoſt",
        "ſHost",
        "İHost",
        "İ_email",
        "привет_login",
        "¿host",
        "ÿhost",
        "ªkey",
        "🔥_phone",
        "HTTPServer",
        "getIPAddress",
        "a.b.cHost",
    ];
    for case in static_cases {
        assert_all_parity(case);
    }
    for word in BASELINE_HOST_EXACT
        .iter()
        .chain(BASELINE_IDENTITY)
        .chain(CREDENTIALS)
        .chain(BASELINE_QUERY_EXACT)
    {
        assert_all_parity(word);
        for variant in [
            word.to_ascii_uppercase(),
            format!("prefix_{word}"),
            format!("prefix.{word}"),
            format!("_{word}_"),
            format!("{long_a}_{word}"),
            format!("{long_u}{word}"),
            format!("{word}{long_u}"),
        ] {
            assert_all_parity(&variant);
        }
    }
}

//! Exact parity oracle against the 40d33fc baseline for `host_key`, `identity_key`,
//! and `sensitive_key`.

use broxy_scanner::domain::fingerprint::{host_key, identity_key, sensitive_key};
use proptest::prelude::*;

const BASELINE_HOST_EXACT: &[&str] = &[
    "peer", "host", "hostname", "clientip", "ip", "ipaddress", "remoteaddr", "remoteaddress",
    "servername", "sourceip", "remoteip", "peerip", "serverip",
];
const BASELINE_HOST_SUFFIXES: &[&str] = &[
    "host", "hostname", "ip", "ipaddress", "remoteaddr", "remoteaddress",
];
const BASELINE_IDENTITY: &[&str] = &[
    "account", "tenant", "customer", "organization", "author", "maintainer", "contact",
    "username", "owner", "login", "logname", "user", "email", "mail", "phone", "phonenumber",
    "fullname", "displayname", "firstname", "lastname", "surname",
    "userid", "accountid", "sessionid", "devicename", "computername", "machinename",
];
const BASELINE_CREDENTIALS: &[&str] = &[
    "password", "passwd", "passphrase", "passcode", "cvv", "cvc", "otp", "totp", "secret",
    "secret_key", "api_key", "x_api_key", "access_key", "access_token", "auth_token", "session_token",
    "csrf_token", "client_secret", "private_key", "token", "authorization", "bearer_token", "refresh_token",
    "id_token", "signing_key", "webhook_secret", "bot_token", "cookie", "set_cookie", "hmac_key",
    "encryption_key", "master_key", "x_auth_token", "aws_secret_access_key", "aws_session_token", "aws_access_key_id",
    "pin", "dsn", "connection_string", "database_url", "redis_url",
];
const BASELINE_SENSITIVE_SUFFIXES: &[&str] = &[
    "password", "passwd", "passphrase", "passcode", "secret", "secretkey", "apikey",
    "accesskey", "accesstoken", "authtoken", "sessiontoken", "csrftoken", "privatekey",
    "token", "authorization", "bearertoken", "refreshtoken", "idtoken", "signingkey",
    "webhooksecret", "bottoken", "cookie", "hmackey", "encryptionkey", "masterkey",
    "dsn", "connectionstring", "databaseurl", "redisurl",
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
    if exact.iter().any(|t| baseline_folded(key).eq(baseline_folded(t))) {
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

fn baseline_host_key(key: &str) -> bool {
    baseline_matches_field(key, BASELINE_HOST_EXACT, BASELINE_HOST_SUFFIXES)
}

fn baseline_sensitive_key(key: &str) -> bool {
    baseline_matches_field(key, BASELINE_CREDENTIALS, BASELINE_SENSITIVE_SUFFIXES)
}

fn baseline_identity_key(key: &str) -> bool {
    baseline_host_key(key)
        || baseline_matches_field(key, BASELINE_IDENTITY, BASELINE_IDENTITY)
}

fn assert_parity(key: &str) {
    assert_eq!(
        host_key(key),
        baseline_host_key(key),
        "host_key diverged on {key:?}"
    );
    assert_eq!(
        identity_key(key),
        baseline_identity_key(key),
        "identity_key diverged on {key:?}"
    );
    assert_eq!(
        sensitive_key(key),
        baseline_sensitive_key(key),
        "sensitive_key diverged on {key:?}"
    );
}

fn title_case(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn alternating_case(s: &str) -> String {
    s.chars()
        .enumerate()
        .map(|(i, c)| if i % 2 == 0 { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() })
        .collect()
}

fn split_every_char(s: &str, sep: char) -> String {
    s.chars()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(&sep.to_string())
}

#[test]
fn parity_across_all_known_fields_cases_separators_and_long_prefixes() {
    let long_alpha = "a".repeat(200);
    let long_underscores = "_".repeat(200);
    let long_hyphens = "-".repeat(200);

    let all_targets: Vec<&str> = BASELINE_HOST_EXACT
        .iter()
        .chain(BASELINE_HOST_SUFFIXES)
        .chain(BASELINE_IDENTITY)
        .chain(BASELINE_CREDENTIALS)
        .chain(BASELINE_SENSITIVE_SUFFIXES)
        .copied()
        .collect();

    for target in all_targets {
        let titled = title_case(target);
        let upper = target.to_ascii_uppercase();
        let alt = alternating_case(target);
        let under_split = split_every_char(target, '_');
        let dash_split = split_every_char(target, '-');
        let long_s = target.replace('s', "ſ");
        let kelvin = target.replace('k', "K");

        assert_parity(target);
        let variants = [
            format!("_{target}"),
            format!("{target}_"),
            format!("___{target}___"),
            format!("---{target}---"),
            format!(".{target}"),
            format!(".__{target}"),
            format!("{target}."),
            format!("{target}1"),
            format!("1{target}"),
            format!("1_{target}"),
            format!("1.{target}"),
            format!("foo_{target}"),
            format!("foo-{target}"),
            format!("foo.{target}"),
            format!("foo__{target}"),
            format!("foo--{target}"),
            format!("foo..{target}"),
            format!("foo_{upper}"),
            format!("foo_{under_split}_"),
            format!("foo{titled}"),
            format!("my{titled}"),
            format!("HTTP{titled}"),
            format!("HTTP{upper}"),
            format!("a.b.c{titled}"),
            format!("x-y_{target}"),
            format!("{long_alpha}_{target}"),
            format!("{long_alpha}-{target}"),
            format!("{long_alpha}.{target}"),
            format!("{long_alpha}{titled}"),
            format!("{long_underscores}{target}"),
            format!("{long_hyphens}{target}"),
            format!("{target}{long_underscores}"),
            format!("{target}{long_hyphens}"),
            format!("foo_{long_s}"),
            format!("foo_{kelvin}"),
            format!("ſ{titled}"),
            format!("K{titled}"),
            format!("привет_{target}"),
            format!("🔥_{target}"),
            upper,
            titled,
            alt,
            under_split,
            dash_split,
            long_s,
            kelvin,
        ];

        for variant in &variants {
            assert_parity(variant);
        }
    }
}

#[test]
fn parity_on_unicode_acronyms_log_tokens_and_adversarial_edge_cases() {
    let long_200 = "a".repeat(200);
    let cases = [
        "",
        "_",
        "-",
        ".",
        "___---",
        "...",
        "._.",
        "2026-12-26T10",
        "00",
        "000001",
        "INFO",
        "worker",
        "req",
        "msg",
        "label",
        "status",
        "level",
        "timestamp",
        "myHostName",
        "x-user_id",
        "a.b.cHost",
        "HTTPServer",
        "HTTPServerName",
        "HTTPRequestHost",
        "getIPAddress",
        "getIP",
        "userID",
        "my_userID",
        "fooUser_name",
        "fooUser-Name-",
        "my_hOst",
        "myH_ost",
        "foo.h_o_s_t",
        "foo.h.ost",
        "a_peer",
        ".peer",
        "._peer",
        "_peer_",
        "---peer---",
        "x_aws_secret_access_key",
        "___aws_secret_access_key___",
        "x_aws_access_key_id",
        "___aws_access_key_id___",
        // Unicode foldings: long-s ('ſ' -> 's'), kelvin ('K' -> 'k'), dotted I ('İ' NOT folded)
        "ſ",
        "K",
        "İ",
        "_ſ_",
        "ſK",
        "hoſt",
        "hoſtName",
        "x_hoſtName",
        "paſſword",
        "fooPaſſword",
        "foo_ſecret",
        "fooſecret",
        "myſHost",
        "AſHost",
        "Aſhost",
        "ſHost",
        "KHost",
        "ipaddreſſ",
        "ipaddreſſ_",
        "api_Key",
        "x_api_Key",
        "a_api_Key",
        "İp",
        "İP",
        "İHost",
        "İ_host",
        "a_İp",
        "userİd",
        "İ_username",
        // Non-ASCII UTF-8 bytes sharing trailing 0xBF or 0xAA with 'ſ' / 'K'
        "¿host",
        "ÿhost",
        "Ŀhost",
        "ƿhost",
        "host¿",
        "hostÿ",
        "ªtoken",
        "tokenª",
        "\u{202A}host",
        "\u{216A}host",
        "хост",
        "привет",
        "привет_host",
        "ЖHost",
        "Ж_host",
        "🔥",
        "🔥_username",
        "🔥Host",
        "host🔥",
        "a_b_c_d_e_f_g_h_i_j_k_l_m_n_o_p_q_r_s_t",
    ];

    for case in cases {
        assert_parity(case);
    }

    let long_cases = [
        format!("{long_200}_username"),
        format!("{long_200}UserName"),
        format!("{long_200}_remoteaddress"),
        format!("{long_200}RemoteAddress"),
        format!("{long_200}_connection_string"),
        format!("{long_200}ConnectionString"),
        format!("{long_200}_peer"),
        format!("{long_200}z"),
        format!("{long_200}r"),
    ];
    for case in &long_cases {
        assert_parity(case);
    }
}

const SPECIAL_FRAGMENTS: &[&str] = &[
    "", "_", "-", ".", "ſ", "K", "İ", "¿", "ª", "Ж", "🔥",
];

fn key_fragment_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        proptest::sample::select(SPECIAL_FRAGMENTS).prop_map(str::to_owned),
        proptest::sample::select(BASELINE_HOST_EXACT).prop_map(str::to_owned),
        proptest::sample::select(BASELINE_IDENTITY).prop_map(str::to_owned),
        proptest::sample::select(BASELINE_CREDENTIALS).prop_map(str::to_owned),
        proptest::sample::select(BASELINE_HOST_EXACT).prop_map(title_case),
        proptest::sample::select(BASELINE_IDENTITY).prop_map(title_case),
        proptest::sample::select(BASELINE_CREDENTIALS).prop_map(title_case),
        "[a-zA-Z0-9_.-]{1,12}",
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn proptest_composed_keys_match_baseline(
        parts in proptest::collection::vec(key_fragment_strategy(), 0..6)
    ) {
        let key = parts.concat();
        assert_parity(&key);
    }

    #[test]
    fn proptest_arbitrary_unicode_keys_match_baseline(
        chars in proptest::collection::vec(any::<char>(), 0..48)
    ) {
        let key: String = chars.into_iter().collect();
        assert_parity(&key);
    }
}

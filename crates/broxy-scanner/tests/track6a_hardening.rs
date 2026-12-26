//! Track 6A regression tests for Items 1 and 4 in `broxy-scanner`:
//! - Item 1: Unclosed `{{ref:x` before EOF never suspends parsing of the remaining stream
//!   (including formatted numbers, whole and chunked), while valid handles stay intact.
//! - Item 4: Unified NBSP/Unicode horizontal spaces, Unicode `Cf`, non-Latin script &
//!   comment boundaries, continuous structured tokens across chunk cuts, exact boundaries.

use broxy_scanner::{
    RehydratePolicy, ScanPolicy, ScannerEngine, StreamRehydrator, StreamScanner, redact_text,
    rehydrate_text,
};
use broxy_vault::{CleanResolveCap, RefKind, SessionSalt, Vault, VaultConfig};
use std::error::Error;
use std::sync::OnceLock;

type TestResult = Result<(), Box<dyn Error>>;

const OPAQUE: &str = "Zp2wAa9mFh7rVk4uSc6jYt0eNg8lBx";
const AWS_SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const STRIPE: &str = concat!("sk_live_", "0123456789abcdefghijklmnop");
const SK_PROJ: &str = concat!("sk-proj-", "AbCdEfGhIjKlMnOpQrStUvWx");
const GHP: &str = concat!("ghp_", "0123456789abcdefghijklmnop");
const AKIA: &str = concat!("AKIA", "IOSFODNN7EXAMPLE");
const UUID: &str = "550e8400-e29b-41d4-a716-446655440000";

fn engine() -> &'static ScannerEngine {
    static ENGINE: OnceLock<ScannerEngine> = OnceLock::new();
    ENGINE.get_or_init(|| ScannerEngine::new().expect("compile scanner"))
}

fn fresh_vault() -> Vault {
    Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([41; 32]))
}

fn stream_redact(input: &str, chunk_size: usize) -> Result<String, Box<dyn Error>> {
    let policy = ScanPolicy::default();
    let mut vault = fresh_vault();
    let mut store = |kind, raw: &[u8]| vault.put(kind, raw, 1);
    let mut scanner = StreamScanner::new();
    let mut out = String::new();
    for chunk in input.as_bytes().chunks(chunk_size) {
        out.push_str(&scanner.push_bytes(chunk, engine(), &policy, &mut store)?);
    }
    out.push_str(&scanner.flush(engine(), &policy, &mut store)?);
    Ok(out)
}

fn verify_exact(parts: &[(&str, Option<RefKind>)]) -> TestResult {
    let mut input = String::new();
    let mut expected = String::new();
    let mut oracle = fresh_vault();
    for &(raw, kind) in parts {
        input.push_str(raw);
        if let Some(kind) = kind {
            expected.push_str(oracle.put(kind, raw.as_bytes(), 1)?.as_str());
        } else {
            expected.push_str(raw);
        }
    }
    let policy = ScanPolicy::default();
    let whole = redact_text(engine(), &policy, &mut fresh_vault(), &input, 1)?;
    assert_eq!(whole, expected, "whole mismatch for input: {input:?}");
    for width in [1, 7, 13] {
        let streamed = stream_redact(&input, width)?;
        assert_eq!(
            streamed, expected,
            "chunk({width}) mismatch for input: {input:?}"
        );
    }
    Ok(())
}

#[test]
fn item1_unclosed_ref_x_does_not_suspend_stream_rehydrator_or_scanner() -> TestResult {
    let mut vault = fresh_vault();
    let uuid_handle = vault.put(RefKind::Uuid, UUID.as_bytes(), 1)?;
    let sec_handle = vault.put(RefKind::Secret, b"super-secret-value", 1)?;

    // 1. StreamRehydrator must NOT suspend on `{{ref:x` or `{{ref:x-123-45-67` before EOF.
    let mut rehydrator = StreamRehydrator::new(RehydratePolicy::CleanOnly);
    let mut resolve = |h: &broxy_vault::RefHandle| {
        let cap = CleanResolveCap::try_new(h.clone())?;
        vault.resolve_clean(cap, 1).map(<[u8]>::to_vec)
    };
    let part1 = rehydrator.push_bytes(b"prefix {{ref:x", &mut resolve)?;
    assert_eq!(
        part1, "prefix {{ref:x",
        "unclosed {{{{ref:x must be emitted immediately, not held back until EOF"
    );
    let part2 = rehydrator.push_bytes(b"-112-233-445-95 ", &mut resolve)?;
    assert_eq!(
        part2, "-112-233-445-95 ",
        "formatted number following {{{{ref:x must not be held back"
    );
    let h_str = uuid_handle.as_str();
    let split = 9;
    let p3 = rehydrator.push_bytes(&h_str.as_bytes()[..split], &mut resolve)?;
    let p4 = rehydrator.push_bytes(&h_str.as_bytes()[split..], &mut resolve)?;
    let p5 = rehydrator.flush(&mut resolve)?;
    assert_eq!(
        format!("{p3}{p4}{p5}"),
        UUID,
        "valid split clean handle after {{{{ref:x must still rehydrate"
    );

    // 2. Valid partial handles MUST still be held back and rehydrated across every 1-byte split.
    for valid_handle in [uuid_handle.as_str(), sec_handle.as_str()] {
        let mut r = StreamRehydrator::new(RehydratePolicy::AllowAll);
        let mut res = |h: &broxy_vault::RefHandle| {
            if h == &uuid_handle {
                Ok(UUID.as_bytes().to_vec())
            } else if h == &sec_handle {
                Ok(b"super-secret-value".to_vec())
            } else {
                Err(broxy_vault::VaultError::NotFound(h.lookup_key()))
            }
        };
        let wrapped = format!("before {valid_handle} after");
        let mut out = String::new();
        for b in wrapped.as_bytes().chunks(1) {
            out.push_str(&r.push_bytes(b, &mut res)?);
        }
        out.push_str(&r.flush(&mut res)?);
        let expected = if valid_handle == uuid_handle.as_str() {
            format!("before {UUID} after")
        } else {
            "before super-secret-value after".to_owned()
        };
        assert_eq!(out, expected);
    }

    // 3. Scanner whole & chunked with unclosed `{{ref:x` followed by formatted numbers,
    //    secrets, and valid handles (both immediately and past 256-byte frame boundaries).
    for pad in [0usize, 240, 250, 255] {
        let prefix = " ".repeat(pad);
        verify_exact(&[
            (&prefix, None),
            ("{{ref:x ", None),
            (UUID, Some(RefKind::Uuid)),
            (" phone=", None),
            ("+7-916-555-12-34", Some(RefKind::Secret)),
            (" addr ", None),
            ("192.168.50.10", Some(RefKind::Env)),
            (" ip=", None),
            ("10.0.0.8", Some(RefKind::Secret)),
            (" ", None),
            (SK_PROJ, Some(RefKind::Secret)),
            (" ", None),
            (sec_handle.as_str(), None),
            (" ", None),
            (uuid_handle.as_str(), None),
        ])?;
    }

    // 4. Rehydrating CleanOnly preserves valid tainted handle & unclosed `{{ref:x`.
    let clean = rehydrate_text(
        RehydratePolicy::CleanOnly,
        &mut vault,
        &format!("{{{{ref:x {} {}", sec_handle.as_str(), uuid_handle.as_str()),
        1,
    )?;
    assert_eq!(clean, format!("{{{{ref:x {} {UUID}", sec_handle.as_str()));
    Ok(())
}

#[test]
fn item4_unicode_cf_and_nbsp_boundaries_and_obfuscation() -> TestResult {
    // 1. NBSP and Unicode horizontal spaces around assignments and Bearer auth.
    for sp in ["\u{00A0}", "\u{2002}", "\u{2009}", "\u{202F}", "\u{3000}"] {
        verify_exact(&[
            (&format!("password{sp}={sp}"), None),
            ("mylowpass123", Some(RefKind::Secret)),
            (&format!("{sp}ok"), None),
        ])?;
        verify_exact(&[
            (&format!("Authorization:{sp}Bearer{sp}"), None),
            ("shorttok123456", Some(RefKind::Secret)),
            (&format!("{sp}done"), None),
        ])?;
        verify_exact(&[
            (&format!("username:{sp}"), None),
            ("alice_ops", Some(RefKind::Secret)),
            (&format!("{sp}ok"), None),
        ])?;
    }

    // 2. Unicode Cf characters at boundaries (including ZWNJ/ZWJ/ZWSP/LRM/RLO/ALM/BOM/SHY).
    for cf in [
        "\u{200B}", "\u{200C}", "\u{200D}", "\u{2060}", "\u{FEFF}", "\u{00AD}", "\u{200E}",
        "\u{200F}", "\u{202E}", "\u{061C}",
    ] {
        // Fixed-length tokens surrounded by Cf + ASCII words preserve exact outer boundaries.
        verify_exact(&[
            (&format!("word{cf}"), None),
            (AKIA, Some(RefKind::Secret)),
            (&format!("{cf}tail"), None),
        ])?;
        verify_exact(&[
            (&format!("word{cf}"), None),
            (UUID, Some(RefKind::Uuid)),
            (&format!("{cf}tail"), None),
        ])?;
        verify_exact(&[
            (&format!("word{cf}"), None),
            ("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", Some(RefKind::Sha256)),
            (&format!("{cf}dead"), None),
        ])?;
        verify_exact(&[
            (&format!("num1{cf}"), None),
            ("192.168.50.10", Some(RefKind::Env)),
            (&format!("{cf}99"), None),
        ])?;
        // Variable-length tokens stop cleanly at real delimiters after Cf while anti-obfuscation
        // fails closed across Cf-separated ASCII tails.
        verify_exact(&[
            (&format!("word{cf}"), None),
            (SK_PROJ, Some(RefKind::Secret)),
            (&format!("{cf} ok"), None),
        ])?;
        verify_exact(&[
            (&format!("word{cf}"), None),
            (&format!("{SK_PROJ}{cf}tail"), Some(RefKind::Secret)),
        ])?;
        let pw_eq = concat!("pass", "word=");
        verify_exact(&[
            (&format!("word{cf}{pw_eq}"), None),
            (concat!("sec", "retVal99"), Some(RefKind::Secret)),
            (" ok", None),
        ])?;
    }

    // 3. Unicode Cf inserted INSIDE keywords, structured tokens, UUIDs, and IPs.
    let split_sk = "sk\u{200B}-proj-AbCdEfGh\u{200C}IjKlMnOpQrStUvWx";
    verify_exact(&[("prefix ", None), (split_sk, Some(RefKind::Secret)), (" ok", None)])?;

    let split_pw_val = "sec\u{200D}retVal99";
    verify_exact(&[
        ("pass\u{200B}word=", None),
        (split_pw_val, Some(RefKind::Secret)),
        (" ok", None),
    ])?;

    let split_akia = "AK\u{200E}IAIOSFODNN7\u{2060}EXAMPLE";
    verify_exact(&[("id=", None), (split_akia, Some(RefKind::Secret)), (" ok", None)])?;

    let split_uuid = "550e8400-\u{200B}e29b-41d4-a716-446655440000";
    verify_exact(&[("u=", None), (split_uuid, Some(RefKind::Uuid)), (" ok", None)])?;

    let split_ip = "192.168.\u{200B}50.10";
    verify_exact(&[("addr ", None), (split_ip, Some(RefKind::Env)), (" ok", None)])?;

    Ok(())
}

#[test]
fn item4_non_latin_script_and_comment_exact_boundaries() -> TestResult {
    // 1. Non-Latin script boundaries around structured tokens (Cyrillic, Greek, Arabic, Hebrew, CJK).
    for (left, right) in [
        ("ключ", "конец"),
        ("κλειδί", "τέλος"),
        ("مفتاح", "نهاية"),
        ("מפתח", "סוף"),
        ("トークン", "です"),
    ] {
        verify_exact(&[(left, None), (SK_PROJ, Some(RefKind::Secret)), (right, None)])?;
        verify_exact(&[(left, None), (GHP, Some(RefKind::Secret)), (right, None)])?;
        verify_exact(&[(left, None), (AKIA, Some(RefKind::Secret)), (right, None)])?;
    }
    // Non-Latin script around IPv4 at frame boundary (streaming parity).
    let pad = " ".repeat(250);
    verify_exact(&[
        (&pad, None),
        ("адрес", None),
        ("10.0.0.5", Some(RefKind::Env)),
        ("тут", None),
    ])?;
    // Existing contract preserved: `πpassword=lowentropy` must NOT trigger a key match.
    verify_exact(&[("πpassword=lowentropy", None)])?;

    // 2. Comment boundaries: block /*...*/, line //..., HTML <!--...-->, SQL --..., hash #...
    let pw = concat!("pass", "word=");
    let sec_val = concat!("sec", "ret12345");
    verify_exact(&[
        (&format!("/*{pw}"), None),
        (sec_val, Some(RefKind::Secret)),
        ("*/", None),
    ])?;
    verify_exact(&[
        ("/*", None),
        (OPAQUE, Some(RefKind::Secret)),
        ("*/", None),
    ])?;
    verify_exact(&[
        ("/*", None),
        (SK_PROJ, Some(RefKind::Secret)),
        ("*/", None),
    ])?;
    verify_exact(&[
        (&format!("//{pw}"), None),
        (sec_val, Some(RefKind::Secret)),
        ("\n", None),
    ])?;
    verify_exact(&[
        ("//", None),
        (AWS_SECRET, Some(RefKind::Secret)),
        ("\n", None),
    ])?;
    verify_exact(&[
        (concat!("tok", "en="), None),
        (sec_val, Some(RefKind::Secret)),
        ("//comment\n", None),
    ])?;
    verify_exact(&[
        (concat!("tok", "en="), None),
        (sec_val, Some(RefKind::Secret)),
        ("/*comment*/", None),
    ])?;
    verify_exact(&[
        (&format!("<!--{pw}"), None),
        (sec_val, Some(RefKind::Secret)),
        ("-->", None),
    ])?;
    verify_exact(&[
        ("<!--Bearer ", None),
        ("mySecretToken1234567890", Some(RefKind::Secret)),
        ("-->", None),
    ])?;
    // RFC 6750 Bearer values allow `/` including `//` (e.g. base64 tokens), while real
    // comment delimiters (`/*`, `*/`, `-->`, and space-separated `//`) still bound them.
    let b64_slashes = concat!("abcdef123456", "//", "ghijkl789012");
    verify_exact(&[
        ("Authorization: Bearer ", None),
        (b64_slashes, Some(RefKind::Secret)),
        (" ok", None),
    ])?;
    verify_exact(&[
        ("Bearer ", None),
        (b64_slashes, Some(RefKind::Secret)),
        (" ok", None),
    ])?;
    verify_exact(&[
        ("/*Authorization: Bearer ", None),
        ("mySecretToken1234567890", Some(RefKind::Secret)),
        ("*/", None),
    ])?;
    verify_exact(&[
        ("Authorization: Bearer ", None),
        ("mySecretToken1234567890", Some(RefKind::Secret)),
        ("/*comment*/", None),
    ])?;
    verify_exact(&[
        ("Authorization: Bearer ", None),
        ("mySecretToken1234567890", Some(RefKind::Secret)),
        (" //comment\n", None),
    ])?;
    verify_exact(&[
        ("//Authorization: Bearer ", None),
        ("mySecretToken1234567890", Some(RefKind::Secret)),
        ("\n", None),
    ])?;
    verify_exact(&[
        ("<!--", None),
        (SK_PROJ, Some(RefKind::Secret)),
        ("-->", None),
    ])?;
    verify_exact(&[
        ("<!--", None),
        (OPAQUE, Some(RefKind::Secret)),
        ("-->", None),
    ])?;
    verify_exact(&[
        ("--", None),
        (OPAQUE, Some(RefKind::Secret)),
        ("\n", None),
    ])?;
    verify_exact(&[
        (&format!("#{pw}"), None),
        (sec_val, Some(RefKind::Secret)),
        ("\n", None),
    ])?;
    verify_exact(&[
        (
            concat!("postgres://", "user:", "myPass123", "@db.example/app"),
            Some(RefKind::Secret),
        ),
        (" ", None),
        (STRIPE, Some(RefKind::Secret)),
    ])?;
    verify_exact(&[
        ("https://", None),
        (concat!("user:", "myPass123"), Some(RefKind::Secret)),
        ("@example.com/path ", None),
        (STRIPE, Some(RefKind::Secret)),
    ])?;
    Ok(())
}

#[test]
fn item4_continuous_structured_tokens_survive_trailing_dash_at_frame_boundary() -> TestResult {
    // Align the 256-byte FRAME boundary directly after `-` inside structured tokens.
    let long_sk = concat!("sk-proj-", "AbCdEfGhIjKlMnOpQrStUvWx-moreSecretSuffix99");
    let dash_idx = long_sk
        .rfind('-')
        .ok_or("expected dash in structured token")?;
    let pad_sk = " ".repeat(256 - (dash_idx + 1));
    verify_exact(&[
        (&pad_sk, None),
        (long_sk, Some(RefKind::Secret)),
        (" end", None),
    ])?;

    let long_slack = concat!("xoxb-", "123456789012-987654321098-SecretSlackTokenTail");
    let slack_dash = long_slack
        .rfind('-')
        .ok_or("expected dash in slack token")?;
    let pad_slack = " ".repeat(256 - (slack_dash + 1));
    verify_exact(&[
        (&pad_slack, None),
        (long_slack, Some(RefKind::Secret)),
        (" end", None),
    ])?;

    let long_jwt = concat!("eyJ", "aaaaaaaaaa.eyJ", "bbbbbbbbbb.cccccccccc-tailSignature99");
    let jwt_dash = long_jwt.rfind('-').ok_or("expected dash in jwt")?;
    let pad_jwt = " ".repeat(256 - (jwt_dash + 1));
    verify_exact(&[
        (&pad_jwt, None),
        (long_jwt, Some(RefKind::Jwt)),
        (" end", None),
    ])?;

    // Conversely, a real trailing dash before a comment closer `-->` or space MUST backtrack cleanly.
    let pad_close = " ".repeat(256 - (SK_PROJ.len() + 2));
    verify_exact(&[
        (&pad_close, None),
        (SK_PROJ, Some(RefKind::Secret)),
        ("-->", None),
    ])?;
    Ok(())
}

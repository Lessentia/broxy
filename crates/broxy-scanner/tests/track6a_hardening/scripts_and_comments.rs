use super::*;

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
        verify_exact(&[
            (left, None),
            (SK_PROJ, Some(RefKind::Secret)),
            (right, None),
        ])?;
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
    verify_exact(&[("/*", None), (OPAQUE, Some(RefKind::Secret)), ("*/", None)])?;
    verify_exact(&[("/*", None), (SK_PROJ, Some(RefKind::Secret)), ("*/", None)])?;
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
    verify_exact(&[("--", None), (OPAQUE, Some(RefKind::Secret)), ("\n", None)])?;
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

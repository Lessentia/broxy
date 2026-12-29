//! Soundness tests for unified literal tracking across kept lines, containers, prefixes,
//! language-ambiguous escapes/interpolations, and oversized streaming lines.

use broxy_proxy::{
    JsonRecovery, OversizedJsonPolicy, ProxyError, StreamRedactor, shell::redaction::Surface,
};
use broxy_scanner::{ScanPolicy, ScannerEngine};
use broxy_vault::{SessionSalt, Vault, VaultConfig};

const CANARY: &str = "fixtureHidden";

fn stream(input: &str, width: usize) -> Result<String, ProxyError> {
    let mut redactor = StreamRedactor::new(
        OversizedJsonPolicy::FailClosed,
        JsonRecovery::IsolateMixedLines,
    );
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([51; 32]));
    let mut out = String::new();
    let mut rest = input;
    loop {
        let cut = rest.ceil_char_boundary(rest.len().min(width));
        let (head, tail) = rest.split_at(cut);
        out.push_str(&redactor.push(
            (!head.is_empty()).then_some(head),
            &engine,
            &policy,
            &mut vault,
            &mut |v, kind, bytes| v.put(kind, bytes, 1),
            &mut |v, json| Surface::Local.content(&engine, &policy, v, json, 1),
        )?);
        if head.is_empty() {
            return Ok(out);
        }
        rest = tail;
    }
}

#[test]
fn kept_line_containers_never_close_splice_or_cancel_escapes() -> Result<(), ProxyError> {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([52; 32]));
    let bad = r#"{"token": NaN}"#;
    let cases = [
        format!("log\nx = ('''a{{\"b\": \"'''\"}}\") ; y = '''\n{bad}\n{CANARY}\n'''\n"),
        format!("log\nconst x = [`a{{\"b\": \"`,\"}}`]; const y = `\n{bad}\n{CANARY}\n`;\n"),
        format!(
            "log\nlet x = m!(r#\"a{{\"b\": \"x\\\"#\"}}\"); let y = r#\"#\n{bad}\n{CANARY}\n\"#;\n"
        ),
        format!("log\nx = '''a'{{\"n\":1}}''\n{bad}\n{CANARY}\n'''\n"),
        format!("log\nx = \"\"\"a\"{{\"n\":1}}\"\"\n{bad}\n{CANARY}\n\"\"\"\n"),
        format!("log\nlet x = r#\"a\"{{\"n\":1}}#\n{bad}\n{CANARY}\n\"#;\n"),
        format!("log\nx = '''a\\{{\"n\":1}}\\'''\n{bad}\n{CANARY}\n'''\n"),
    ];
    for (idx, input) in cases.iter().enumerate() {
        assert!(
            Surface::Local
                .redact_mixed_transcript(&engine, &policy, &mut vault, input, 1)
                .is_err(),
            "local case {idx}"
        );
        for width in [1, 7, input.len()] {
            assert!(stream(input, width).is_err(), "stream case {idx} w={width}");
        }
    }
    Ok(())
}

#[test]
fn prefixed_single_quotes_raw_ambiguous_escapes_and_js_interp_fail_closed() -> Result<(), ProxyError>
{
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([53; 32]));
    let bad = r#"{"token": NaN}"#;
    let cases = [
        format!("log\nx = r'a{{\"token\": NaN, \"b\": \"' ; y = '''\"}}\n{CANARY}\n'''\n"),
        format!("log\nx = r'a' ; y = '''{bad}\n{CANARY}\n'''\n"),
        format!("log\nd = {{\"token\": NaN, \"b\": r'a' + '''}}\n{CANARY}\n'''}}\n"),
        format!("log\nx = f'a' ; y = '''\n{bad}\n{CANARY}\n'''\n"),
        format!("log\nx = b'a' ; y = '''\n{bad}\n{CANARY}\n'''\n"),
        format!("log\nx = u'a' ; y = '''\n{bad}\n{CANARY}\n'''\n"),
        format!("log\nx = rf'a' ; y = '''\n{bad}\n{CANARY}\n'''\n"),
        format!("log\nlet a = r\"\\\" ; let b = \" {bad}\n{CANARY}\n\";\n"),
        format!("log\nlet d = {{\"token\": NaN, \"b\": r\"\\\" + \"}}\n{CANARY}\n\"}};\n"),
        format!("log\nlet a = r\"\\\" ; let b = \"\n{bad}\n{CANARY}\n\";\n"),
        format!("log\nlet a = cr#\"\\\"# ; let b = cr#\"\n{bad}\n{CANARY}\n\"#;\n"),
        format!("log\nconst x = `a${{1 + \"`\" /* \" */}}\n{bad}\n{CANARY}\n`;\n"),
        format!("log\nconst x = `a${{1 + \"`\" /* \" {{ */}} {bad}\n{CANARY}\n`;\n"),
    ];
    for (idx, input) in cases.iter().enumerate() {
        assert!(
            Surface::Local
                .redact_mixed_transcript(&engine, &policy, &mut vault, input, 1)
                .is_err(),
            "local case {idx}"
        );
        for width in [1, 7, input.len()] {
            assert!(stream(input, width).is_err(), "stream case {idx} w={width}");
        }
    }
    Ok(())
}

#[test]
fn oversized_lines_stay_strict_across_all_chunk_boundaries() -> Result<(), ProxyError> {
    let pad = " ".repeat(65_536);
    let bad = r#"{"token": NaN}"#;
    let cases = [
        format!("log\n{pad}x = '''a'\n{bad}\n{CANARY}\n'''\n"),
        format!("log\n{pad}x = \"\"\"a\"\n{bad}\n{CANARY}\n\"\"\"\n"),
        format!("log\n{pad}let x = r#\"a\"\n{bad}\n{CANARY}\n\"#;\n"),
        format!("log\n{{\"a\":\n1}} x = '''a'\n{bad}\n{CANARY}\n'''\n"),
    ];
    for (idx, input) in cases.iter().enumerate() {
        for width in [1, 1024, input.len()] {
            assert!(
                stream(input, width).is_err(),
                "oversized case {idx} w={width}"
            );
        }
    }
    Ok(())
}

#[test]
fn container_js_interp_keyword_quotes_fstrings_and_raw_escapes_fail_closed()
-> Result<(), ProxyError> {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([54; 32]));
    let bad = r#"{"token": NaN}"#;
    let cases = [
        format!(
            "log\nconst x = `a{{\"k\": \"${{\"}} + \"`\" /* \" */ }}`; const y = `\n{bad}\n{CANARY}\n`;\n"
        ),
        format!(
            "log\nconst x = `a{{\"token\": NaN, \"k\": \"${{\"}} + \"`\" /* \" {{ */ }}`; const y = `\n{CANARY}\n`;\n"
        ),
        format!("log\nconst x = `a${{\"k\": 1}} + \"`\"`; const y = `\n{bad}\n{CANARY}\n`;\n"),
        format!("log\nx = 'a'or'b' ; y = '''\n{bad}\n{CANARY}\n'''\n"),
        format!("log\nd = {{\"token\": NaN, \"msg\": 'a'or'b' + '''}}\n{CANARY}\n'''}}\n"),
        format!("log\nfunction f(){{return'a';}} const y = `'\n{bad}\n{CANARY}\n`;\n"),
        format!("log\nfunction f(){{return'a\"b\"c';}} const y = '''\n{bad}\n{CANARY}\n'''\n"),
        format!("log\ntypeof'a'; const y = `{bad}'\n{CANARY}\n`;\n"),
        format!("log\nx = f\"\"\"a{{ '\"\"\"' }}\"\"\" ; y = \"\"\"'\n{bad}\n{CANARY}\n\"\"\"\n"),
        format!("log\nx = f'''a{{ \"'''\" }}''' ; y = '''\"\n{bad}\n{CANARY}\n'''\n"),
        format!("log\nx = f\"\"\"a{{ '\"\"\"' }}\"\"\" ; y = \"\"\"{bad}'\n{CANARY}\n\"\"\"\n"),
        format!("log\na = '''\\''' ; b = '''\n{bad}\n{CANARY}\n'''\n"),
        format!("log\nval a = \"\"\"\\\"\"\" ; val b = \"\"\"\n{bad}\n{CANARY}\n\"\"\"\n"),
        format!("log\na='\\' ; b='\n{bad}\n{CANARY}\n'\n"),
    ];
    for (idx, input) in cases.iter().enumerate() {
        assert!(
            Surface::Local
                .redact_mixed_transcript(&engine, &policy, &mut vault, input, 1)
                .is_err(),
            "local case {idx}"
        );
        for width in [1, 7, input.len()] {
            assert!(stream(input, width).is_err(), "stream case {idx} w={width}");
        }
    }
    Ok(())
}

#[test]
fn apostrophe_strict_return_and_quad_quotes_fail_closed() -> Result<(), ProxyError> {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([55; 32]));
    let bad = r#"{"token": NaN}"#;
    let cases = [
        format!("log\nfunction f(){{return'a\"';}} const y = `x\"\n{bad}\n{CANARY}\n`;\n"),
        format!("log\nx = 'a'or'b\"'; y = '''x\"\n{bad}\n{CANARY}\n'''\n"),
        format!("log\nd = {{\"token\": NaN, \"msg\": 'a'or'b\"' + '''x\"}}\n{CANARY}\n'''}}\n"),
        format!(
            "log\nfunction f(){{return'a{{\"k\": \"'}} ; const y = `\"}}\n{bad}\n{CANARY}\n`;\n"
        ),
        format!("log\nd = {{'x': 'a'or'b{{\"k\": \"'}} ; y = '''\"}}\n{bad}\n{CANARY}\n'''\n"),
        format!("log\nval a = \"\"\"x\"\"\"\"; val b = \"\"\"\n{bad}\n{CANARY}\n\"\"\"\n"),
        format!("log\nvar a = \"\"\"\"hello\"\"\"\n{bad}\n{CANARY}\n\"\"\"\"\n"),
        format!("log\nvar a = ''''hello'''\n{bad}\n{CANARY}\n''''\n"),
        format!("log\n{{\"aaaaaaaaaaaaaaaa\":\n1}} \"bare_key\":\n\n{bad}\n"),
        format!("log\nx = tr'a\\' ; y = '\n{bad}\n{CANARY}\n'\n"),
    ];
    for (idx, input) in cases.iter().enumerate() {
        assert!(
            Surface::Local
                .redact_mixed_transcript(&engine, &policy, &mut vault, input, 1)
                .is_err(),
            "local case {idx}"
        );
        for width in [1, 7, 21, 42, input.len()] {
            assert!(stream(input, width).is_err(), "stream case {idx} w={width}");
        }
    }
    let benign = format!("can't read FILE\n{{\"ok\": 1}}\n{bad}\n");
    assert!(
        Surface::Local
            .redact_mixed_transcript(&engine, &policy, &mut vault, &benign, 1)
            .is_ok()
    );
    assert!(stream(&benign, 7).is_ok());
    Ok(())
}

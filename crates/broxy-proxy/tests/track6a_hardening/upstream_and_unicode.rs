use super::*;

#[test]
fn item3_parsed_upstream_extracts_authority_host_excluding_query_and_fragment() -> TestResult {
    let policy = RuEgressPolicy::RuSovereign {
        allow_hosts: Vec::new(),
    };

    // Query and fragment spoofing `.sbercloud.ru` MUST extract host `evil.com` and be DENIED.
    for spoof in [
        "https://evil.com?foo=.sbercloud.ru",
        "https://evil.com#.sbercloud.ru",
        "https://evil.com:443?foo=.sbercloud.ru",
        "https://evil.com:8443#.sbercloud.ru",
        "https://evil.com/?foo=.sbercloud.ru",
        "https://evil.com/#.sbercloud.ru",
    ] {
        let parsed = ParsedUpstream::parse(spoof)?;
        assert_eq!(parsed.host, "evil.com", "wrong host for {spoof}");
        assert_eq!(parsed.base_path, "", "unexpected base_path for {spoof}");
        assert!(
            policy.check_egress_host(&parsed.host).is_err(),
            "sovereign policy must refuse spoofed upstream {spoof}"
        );
    }

    // Legitimate localhost with query or IPv6 with query extracts clean host & passes sovereign policy.
    let local_q = ParsedUpstream::parse("http://localhost?example=1")?;
    assert_eq!(local_q.scheme, Scheme::Http);
    assert_eq!(local_q.host, "localhost");
    assert_eq!(local_q.port, 80);
    assert_eq!(local_q.base_path, "");
    assert!(policy.check_egress_host(&local_q.host).is_ok());

    let local_path_q = ParsedUpstream::parse("http://127.0.0.1:8000/v1/?foo=.sbercloud.ru#frag")?;
    assert_eq!(local_path_q.host, "127.0.0.1");
    assert_eq!(local_path_q.port, 8000);
    assert_eq!(local_path_q.base_path, "/v1");

    let v6_q = ParsedUpstream::parse("https://[::1]:8443?foo=.sbercloud.ru")?;
    assert_eq!(v6_q.host, "::1");
    assert_eq!(v6_q.port, 8443);
    assert_eq!(v6_q.base_path, "");
    assert!(policy.check_egress_host(&v6_q.host).is_ok());

    // Malformed authority (userinfo, backslash, empty, spaces) MUST fail closed.
    for bad in [
        "http://user:topsecret@127.0.0.1:8000",
        "https://evil.com\\@127.0.0.1",
        "https://?foo=.sbercloud.ru",
        "https://#.sbercloud.ru",
        "https://bad host.local:8000",
        "https://127.0.0.1:0",
    ] {
        assert!(
            matches!(
                ParsedUpstream::parse(bad),
                Err(ProxyError::InvalidUpstream(_))
            ),
            "expected InvalidUpstream for {bad}"
        );
    }

    // Defense in depth: check_egress_host itself rejects query/fragment/userinfo characters.
    for raw_host in [
        "evil.com?foo=.sbercloud.ru",
        "evil.com#.sbercloud.ru",
        "user@127.0.0.1",
        "evil.com/path.sbercloud.ru",
    ] {
        assert!(
            policy.check_egress_host(raw_host).is_err(),
            "check_egress_host must reject raw host {raw_host}"
        );
    }
    Ok(())
}

#[test]
fn item4_ru_guard_normalizes_nbsp_and_unicode_cf_consistently() -> TestResult {
    let mut actor = RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::AllowAfterGate1Ack,
            wire_micro_tokens: ContourToggle::Off,
            dictionary_entities: vec![
                (RuEntityKind::EmployeeName, "Иванов Иван Иванович".into()),
                (RuEntityKind::OrgOoo, "ООО Ромашка".into()),
            ],
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )?;
    let client = actor.client();

    let strip_validated_handles = |text: &str| -> (usize, String) {
        let mut count = 0usize;
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for h in broxy_vault::iter_handles(text) {
            if let Some(prefix) = text.get(cursor..h.start) {
                out.push_str(prefix);
            }
            count += 1;
            cursor = h.end;
        }
        if let Some(tail) = text.get(cursor..) {
            out.push_str(tail);
        }
        (count, out)
    };

    let nbsp_cases = [
        ("СНИЛС\u{00A0}112-233-445\u{00A0}95", "112-233-445"),
        ("Тел:\u{00A0}+7\u{00A0}916\u{00A0}555-12-34", "916"),
        (
            "Карта\u{00A0}2200\u{00A0}7001\u{00A0}1234\u{00A0}5674",
            "2200",
        ),
        ("Клиент\u{00A0}Иванов\u{00A0}Иван\u{00A0}Иванович", "Иванов"),
        ("Договор\u{202F}ООО\u{202F}Ромашка", "Ромашка"),
    ];
    for (input, forbidden) in nbsp_cases {
        let out_text = String::from_utf8(client.redact_outbound_text(input.as_bytes().to_vec())?)?;
        let (text_handles, text_residual) = strip_validated_handles(&out_text);
        assert!(
            text_handles >= 1 && !text_residual.contains(forbidden),
            "NBSP PII not redacted cleanly in outbound text (`{input}`): handles={text_handles} residual={text_residual:?}"
        );
        let payload = json!({ "note": input }).to_string();
        let out_json: Value =
            serde_json::from_slice(&client.redact_outbound_json(payload.into_bytes())?)?;
        let note = out_json["note"].as_str().ok_or("note string")?;
        let (json_handles, json_residual) = strip_validated_handles(note);
        assert!(
            json_handles >= 1 && !json_residual.contains(forbidden),
            "NBSP PII not redacted cleanly in outbound JSON (`{input}`): handles={json_handles} residual={json_residual:?}"
        );
    }

    let cf_cases = [
        ("ИНН 7707\u{200E}083893", "7707"),
        ("СНИЛС 112-\u{202E}233-445 95", "233"),
        ("Ива\u{061C}нов Иван Иванович", "Иван"),
    ];
    for (input, forbidden) in cf_cases {
        let out = String::from_utf8(client.redact_outbound_text(input.as_bytes().to_vec())?)?;
        let (handles, residual) = strip_validated_handles(&out);
        assert!(
            handles >= 1 && !residual.contains(forbidden),
            "Unicode Cf PII not redacted cleanly (`{input}`): handles={handles} residual={residual:?}"
        );
    }

    for split_payload in [
        json!({"parts": [{"text": "112-233-445"}, {"text": "\u{00A0}95"}]}),
        json!({"parts": [{"text": "ИНН 7707"}, {"text": "\u{200E}083893"}]}),
    ] {
        let res = client.redact_outbound_json(split_payload.to_string().into_bytes());
        assert!(
            matches!(res, Err(ProxyError::ResidualPii)),
            "expected ResidualPii for {split_payload}, got {res:?}"
        );
    }

    let benign = "Норма\u{00A0}3.9–5.5\u{00A0}ммоль/л";
    let benign_out = String::from_utf8(client.redact_outbound_text(benign.as_bytes().to_vec())?)?;
    assert_eq!(benign_out, benign);

    // Unified predicates shared with broxy-scanner preserve proxy's ASCII distinction.
    assert!(broxy_scanner::is_horizontal_space(' '));
    assert!(broxy_scanner::is_horizontal_space('\t'));
    assert!(!is_non_ascii_horizontal_space(' '));
    assert!(!is_non_ascii_horizontal_space('\t'));
    assert!(is_non_ascii_horizontal_space('\u{00A0}'));
    assert!(is_non_ascii_horizontal_space('\u{202F}'));
    assert!(is_unicode_format_char('\u{200E}'));
    assert!(broxy_scanner::is_format_char('\u{200E}'));

    actor.shutdown();
    Ok(())
}

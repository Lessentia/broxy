use super::*;

#[test]
fn item2_safe_preserved_module_name_and_doc_number_identical_across_all_4_json_modes() -> TestResult
{
    let tmp = TestTempDir::new("g2")?;
    let sock = tmp.path().join("gate2.sock");
    let _g2 = MockGate2::spawn(sock.clone(), "Петров")?;

    let payload_prose = json!({
        "module_name": "МодульПетровСекрет",
        "НомерДокумента": "Акт Петров",
        "ДатаДокумента": "2026-01-15T10:20:30 Петров",
        "ДатаПроводки": "2026-01-15T10:20:30ZПетров"
    });
    let payload_dict = json!({
        "module_name": "Модуль ООО Ромашка",
        "НомерДокумента": "ООО Ромашка",
        "ДатаДокумента": "2026-01-15T10:20:30 ООО Ромашка"
    });
    let payload_valid = json!({
        "module_name": "Процедура",
        "НомерДокумента": "0000-000123",
        "Дата": "15.01.2026",
        "ДатаДокумента": "2026-01-15T10:20:30",
        "ДатаПроводки": "2026-01-15T10:20:30+03:00",
        "ДатаОперации": "2026-01-15T10:20:30.250Z",
        "Период": "2026-01-15",
        "Валюта": "RUB",
        "СчетДт": "60.01",
        "СтавкаНДС": "20%"
    });

    // Direct strict document-date unit check: exact dates/RFC3339 pass; trailing suffixes fail.
    for valid_date in [
        "15.01.2026",
        "2026-01-15",
        "2026-01-15T10:20:30",
        "2026-01-15T10:20:30Z",
        "2026-01-15T10:20:30+03:00",
        "2026-01-15T10:20:30.123456Z",
        "2026-01-15T10:20:30.5-05:00",
    ] {
        assert!(
            is_strict_safe_field_value(SafeFieldReason::DocumentMetadata, valid_date),
            "valid document date must pass strict SafePreserved check: {valid_date}"
        );
    }
    for spoofed_date in [
        "2026-01-15T10:20:30 Петров",
        "2026-01-15T10:20:30Петров",
        "2026-01-15T10:20:30Z Петров",
        "2026-01-15T10:20:30+03:00 extra",
        "2026-01-15T10:20:30.",
        "2026-01-15T10:20:30.123abc",
        "2026-01-15T25:00:00",
        "2026-01-15T10:20:30+25:00",
        "15.01.2026 Петров",
    ] {
        assert!(
            !is_strict_safe_field_value(SafeFieldReason::DocumentMetadata, spoofed_date),
            "spoofed document date with trailing text must NOT pass SafePreserved: {spoofed_date}"
        );
    }

    // Modes 1 & 4a: StrictDrop on BOTH CloudEgress and ContourResponse.
    let mut strict_actor = RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::StrictDrop,
            wire_micro_tokens: ContourToggle::Off,
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )?;
    let strict = strict_actor.client();
    let cloud_strict: Value = serde_json::from_slice(
        &strict.redact_outbound_json(payload_prose.to_string().into_bytes())?,
    )?;
    let contour_strict: Value = serde_json::from_slice(
        &strict.redact_contour_json(payload_prose.to_string().into_bytes())?,
    )?;
    assert_eq!(cloud_strict["module_name"], DROPPED_FREE_TEXT_MARKER);
    assert_eq!(cloud_strict["НомерДокумента"], DROPPED_FREE_TEXT_MARKER);
    assert_eq!(cloud_strict["ДатаДокумента"], DROPPED_FREE_TEXT_MARKER);
    assert_eq!(cloud_strict["ДатаПроводки"], DROPPED_FREE_TEXT_MARKER);
    assert_eq!(
        contour_strict, cloud_strict,
        "ContourResponse must match CloudEgress for SafePreserved StrictDrop"
    );

    // Valid closed-set & structured numeric values remain preserved in both surfaces.
    let cloud_valid: Value = serde_json::from_slice(
        &strict.redact_outbound_json(payload_valid.to_string().into_bytes())?,
    )?;
    let contour_valid: Value = serde_json::from_slice(
        &strict.redact_contour_json(payload_valid.to_string().into_bytes())?,
    )?;
    assert_eq!(cloud_valid, payload_valid);
    assert_eq!(contour_valid, payload_valid);
    strict_actor.shutdown();

    // Modes 2 & 4b: Gate2UnixSocket on BOTH CloudEgress and ContourResponse.
    let mut g2_actor = RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::Gate2UnixSocket(sock),
            wire_micro_tokens: ContourToggle::Off,
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )?;
    let g2c = g2_actor.client();
    let cloud_g2: Value =
        serde_json::from_slice(&g2c.redact_outbound_json(payload_prose.to_string().into_bytes())?)?;
    let contour_g2: Value =
        serde_json::from_slice(&g2c.redact_contour_json(payload_prose.to_string().into_bytes())?)?;
    for (label, val) in [("cloud", &cloud_g2), ("contour", &contour_g2)] {
        let m = val["module_name"].as_str().ok_or("module_name")?;
        let d = val["НомерДокумента"].as_str().ok_or("НомерДокумента")?;
        let dt = val["ДатаДокумента"].as_str().ok_or("ДатаДокумента")?;
        let dp = val["ДатаПроводки"].as_str().ok_or("ДатаПроводки")?;
        assert!(
            !m.contains("Петров") && m.contains("{{ref:"),
            "{label} Gate2 must redact module_name: {m}"
        );
        assert!(
            !d.contains("Петров") && d.contains("{{ref:"),
            "{label} Gate2 must redact НомерДокумента: {d}"
        );
        assert!(
            !dt.contains("Петров") && dt.contains("{{ref:"),
            "{label} Gate2 must redact trailing text in ДатаДокумента: {dt}"
        );
        assert!(
            !dp.contains("Петров") && dp.contains("{{ref:"),
            "{label} Gate2 must redact trailing text in ДатаПроводки: {dp}"
        );
    }
    assert_eq!(cloud_g2, contour_g2);
    g2_actor.shutdown();

    // Modes 3 & 4c: AllowAfterGate1Ack on BOTH CloudEgress and ContourResponse.
    let mut ack_actor = RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::AllowAfterGate1Ack,
            wire_micro_tokens: ContourToggle::Off,
            dictionary_entities: vec![(RuEntityKind::OrgOoo, "ООО Ромашка".into())],
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )?;
    let ack = ack_actor.client();
    let cloud_ack: Value =
        serde_json::from_slice(&ack.redact_outbound_json(payload_dict.to_string().into_bytes())?)?;
    let contour_ack: Value =
        serde_json::from_slice(&ack.redact_contour_json(payload_dict.to_string().into_bytes())?)?;
    for (label, val) in [("cloud", &cloud_ack), ("contour", &contour_ack)] {
        let m = val["module_name"].as_str().ok_or("module_name")?;
        let d = val["НомерДокумента"].as_str().ok_or("НомерДокумента")?;
        let dt = val["ДатаДокумента"].as_str().ok_or("ДатаДокумента")?;
        assert!(
            !m.contains("Ромашка") && m.contains("{{ref:"),
            "{label} AllowAfterGate1Ack must redact module_name: {m}"
        );
        assert!(
            !d.contains("Ромашка") && d.contains("{{ref:"),
            "{label} AllowAfterGate1Ack must redact НомерДокумента: {d}"
        );
        assert!(
            !dt.contains("Ромашка") && dt.contains("{{ref:"),
            "{label} AllowAfterGate1Ack must redact trailing text in ДатаДокумента: {dt}"
        );
    }
    assert_eq!(cloud_ack, contour_ack);
    ack_actor.shutdown();
    Ok(())
}

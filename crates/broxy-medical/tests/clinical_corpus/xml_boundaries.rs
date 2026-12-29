use super::*;

#[test]
fn semd_xml_namespaces_quotes_and_self_closing_oracle() -> TestResult {
    use broxy_medical::domain::semd_xml::strip_semd_headers_and_times;
    use broxy_medical::looks_like_semd_xml;

    let anchor = TimelineAnchor::new(ClinicalDate::new(2026, 1, 1)?);
    let xml = concat!(
        "<hl7:ClinicalDocument xmlns:hl7=\"urn:hl7-org:v3\" xmlns:cda=\"urn:hl7-org:v3\" xmlns:xsi='http://www.w3.org/2001/XMLSchema-instance'>",
        "<hl7:recordTarget xsi:type='PatientRole'><hl7:patient><hl7:name>Иванова</hl7:name><hl7:effectiveTime value='20240229'/></hl7:patient></hl7:recordTarget>",
        "<hl7:author xsi:type='AssignedAuthor' id=\"a1\"/>",
        "<cda:custodian xsi:type=\"Custodian\" code='c1' />",
        "<xsi:participant xsi:nil=\"true\"/>",
        "<cda:legalAuthenticator xsi:type=\"LegalAuthenticator\"><cda:assignedEntity>Петров</cda:assignedEntity></cda:legalAuthenticator>",
        "<cda:effectiveTime xsi:type=\"TS\" value=\"20251231\"/>",
        "<hl7:effectiveTime xsi:type='TS' value='20260101'/>",
        "<xsi:effectiveTime xsi:type='IVL_TS' value='2024-02-29'/>",
        "<effectiveTime xsi:type=\"IVL_TS\" value='01.01.2026' />",
        "<effectiveTime displayValue=\"ignored\" value='2025-12-31'/>",
        "<effectiveTime value='not-a-date'/>",
        "<cda:component><cda:text>Диагноз J18.9, CRP 84, 500 мг. Даты: (01.01.2026), \"2026-12-31\", 01.01.2026., дата:29.02.2024; числа 1.2.3.4, 99.99.9999, 12345-01-01.</cda:text></cda:component>",
        "</hl7:ClinicalDocument>",
    );

    assert!(looks_like_semd_xml(xml));
    let (rewritten, stripped, shifted) = strip_semd_headers_and_times(xml, anchor)?;
    assert_eq!(
        stripped, 5,
        "expected 5 stripped namespaced/self-closing header blocks"
    );
    assert_eq!(
        shifted, 5,
        "expected 5 shifted effectiveTime attributes across single & double quotes"
    );
    assert!(rewritten.contains("<cda:effectiveTime xsi:type=\"TS\" value=\"T-1d\"/>"));
    assert!(rewritten.contains("<hl7:effectiveTime xsi:type='TS' value='T+0d'/>"));
    assert!(rewritten.contains("<xsi:effectiveTime xsi:type='IVL_TS' value='T-672d'/>"));
    assert!(rewritten.contains("<effectiveTime xsi:type=\"IVL_TS\" value='T+0d' />"));
    assert!(rewritten.contains("<effectiveTime displayValue=\"ignored\" value='T-1d'/>"));
    assert!(rewritten.contains("<effectiveTime value='not-a-date'/>"));

    for forbidden in [
        "Иванова",
        "Петров",
        "20240229",
        "20251231",
        "20260101",
        "2024-02-29",
        "2025-12-31",
    ] {
        assert!(
            !rewritten.contains(forbidden),
            "leaked `{forbidden}` in {rewritten}"
        );
    }

    let report = scrub_semd_xml(xml, anchor)?;
    assert!(
        report.preservation.is_fully_preserved(),
        "missing: {:?}",
        report.preservation
    );
    assert_eq!(report.risk.decision, QuasiIdDecision::Low);
    assert!(report.scrubbed.contains("(T+0d)"));
    assert!(report.scrubbed.contains("\"T+364d\""));
    assert!(report.scrubbed.contains("T+0d."));
    assert!(report.scrubbed.contains("дата:T-672d"));
    assert!(report.scrubbed.contains("1.2.3.4"));
    assert!(report.scrubbed.contains("99.99.9999"));
    assert!(report.scrubbed.contains("12345-01-01"));
    assert!(!report.scrubbed.contains("01.01.2026"));
    assert!(!report.scrubbed.contains("2026-12-31"));
    assert!(!report.scrubbed.contains("29.02.2024"));
    Ok(())
}

#[test]
fn semd_xml_strict_attribute_parser_matrix() -> TestResult {
    use broxy_medical::domain::semd_xml::strip_semd_headers_and_times;

    let anchor = TimelineAnchor::new(ClinicalDate::new(2024, 5, 1)?);

    let shifted_cases = [
        (
            "<effectiveTime value=\"20240501\"/>",
            "<effectiveTime value=\"T+0d\"/>",
            1,
        ),
        (
            "<effectiveTime value='20240503'/>",
            "<effectiveTime value='T+2d'/>",
            1,
        ),
        (
            "<effectiveTime value = \"20240501\"/>",
            "<effectiveTime value = \"T+0d\"/>",
            1,
        ),
        (
            "<effectiveTime value = '20240430'/>",
            "<effectiveTime value = 'T-1d'/>",
            1,
        ),
        (
            "<hl7:effectiveTime value\t=\n\r \"20240501\" />",
            "<hl7:effectiveTime value\t=\n\r \"T+0d\" />",
            1,
        ),
        (
            "<cda:effectiveTime\n\txsi:type = 'TS'\n\tvalue\r\n\t=\t'2024-05-03'/>",
            "<cda:effectiveTime\n\txsi:type = 'TS'\n\tvalue\r\n\t=\t'T+2d'/>",
            1,
        ),
        (
            "<effectiveTime displayName=\"Дата value='20240501'\" value = \"20240503\"/>",
            "<effectiveTime displayName=\"Дата value='20240501'\" value = \"T+2d\"/>",
            1,
        ),
        (
            "<effectiveTime code='a value=\"20240501\"' value='20240430'/>",
            "<effectiveTime code='a value=\"20240501\"' value='T-1d'/>",
            1,
        ),
        (
            "<effectiveTime myvalue='20240501' oldvalue = \"20240501\" value = '20240503'/>",
            "<effectiveTime myvalue='20240501' oldvalue = \"20240501\" value = 'T+2d'/>",
            1,
        ),
        (
            "<effectiveTime value=\"not-a-date\" value = '20240501'/>",
            "<effectiveTime value=\"not-a-date\" value = 'T+0d'/>",
            1,
        ),
        (
            "<hl7:effectiveTime xsi:type = \"TS\" value = \"20240501\"/>",
            "<hl7:effectiveTime xsi:type = \"TS\" value = \"T+0d\"/>",
            1,
        ),
        (
            "<hl7:effectiveTime xsi:type = 'IVL_TS' value = '20240503'><hl7:low value=\"20240501\"/></hl7:effectiveTime>",
            "<hl7:effectiveTime xsi:type = 'IVL_TS' value = 'T+2d'><hl7:low value=\"20240501\"/></hl7:effectiveTime>",
            1,
        ),
        (
            "<hl7:effectiveTime value=\"20240501\"><hl7:effectiveTime value = '20240503'/></hl7:effectiveTime>",
            "<hl7:effectiveTime value=\"T+0d\"><hl7:effectiveTime value = 'T+2d'/></hl7:effectiveTime>",
            2,
        ),
    ];

    for (input, expected, expected_shifted) in shifted_cases {
        let (out, stripped, shifted) = strip_semd_headers_and_times(input, anchor)?;
        assert_eq!(stripped, 0, "unexpected strip on `{input}`");
        assert_eq!(
            shifted, expected_shifted,
            "shift count mismatch on `{input}`"
        );
        assert_eq!(out, expected, "output mismatch on `{input}`");
    }

    let untouched_cases = [
        "<effectiveTime displayName=\"x value='20240501'\"/>",
        "<effectiveTime code='x value=\"20240501\"'/>",
        "<effectiveTime oldvalue=\"20240501\"/>",
        "<effectiveTime myvalue = '20240501'/>",
        "<effectiveTime value=\"not-a-date\"/>",
        "<effectiveTime value=20240501/>",
        "<effectiveTime value=\"20240501/>",
        "<effectiveTime flag value=\"20240501\"/>",
        "<effectiveTime code=\"a\"value=\"20240501\"/>",
        "<effectiveTime code=x value=\"20240501\"/>",
    ];

    for input in untouched_cases {
        let (out, stripped, shifted) = strip_semd_headers_and_times(input, anchor)?;
        assert_eq!(stripped, 0, "unexpected strip on `{input}`");
        assert_eq!(shifted, 0, "unexpected shift on `{input}` -> `{out}`");
        assert_eq!(
            out, input,
            "expected fail-safe unchanged output on `{input}`"
        );
    }

    Ok(())
}

#[test]
fn semd_xml_quote_gt_and_unicode_attr_regression_matrix() -> TestResult {
    use broxy_medical::domain::semd_xml::strip_semd_headers_and_times;

    let anchor = TimelineAnchor::new(ClinicalDate::new(2024, 5, 1)?);

    // 6 attribute families x 4 quote/spacing forms = 24 cases (covers all 20 colab-23 matrix
    // cells plus combined Unicode/diacritic/combining-mark/quoted `/>` cases).
    let attr_families = [
        ("ascii", "code=\"x\" xsi:type='TS'"),
        ("note_gt_dq", "note=\"a > b\""),
        ("note_gt_sq", "note='a > b'"),
        ("note_selfclose", "note='x/>y'"),
        ("local_cyr", "метка=\"x\" дата='y'"),
        (
            "local_uni",
            "étiquette=\"x\" ns:метка='z' e\u{0301}t·1=\"ok\"",
        ),
    ];
    let value_forms = [
        ("value=\"20240501\"", "value=\"T+0d\""),
        ("value='20240501'", "value='T+0d'"),
        ("value = \"2024-05-01\"", "value = \"T+0d\""),
        ("value\t=\n\r '20240501'", "value\t=\n\r 'T+0d'"),
    ];

    for (family_name, prefix_attrs) in attr_families {
        for (raw_val_attr, expected_val_attr) in value_forms {
            let xml = format!(
                "<hl7:ClinicalDocument xmlns:hl7=\"urn:hl7-org:v3\">\
                 <hl7:recordTarget note=\"a > b\"><hl7:name>Иванов</hl7:name></hl7:recordTarget>\
                 <hl7:author note=\"x/>y\"><hl7:author note=\"a > b\"/>СекретВрач</hl7:author>\
                 <hl7:effectiveTime {prefix_attrs} {raw_val_attr}/>\
                 <hl7:text>Диагноз J18.9, CRP 84, 500 мг.</hl7:text>\
                 </hl7:ClinicalDocument>"
            );
            let (out, stripped, shifted) = strip_semd_headers_and_times(&xml, anchor)?;
            assert_eq!(
                stripped, 2,
                "header strip failed for {family_name} / {raw_val_attr}"
            );
            assert_eq!(
                shifted, 1,
                "date shift failed for {family_name} / {raw_val_attr}: {out}"
            );
            assert!(
                out.contains(expected_val_attr),
                "expected `{expected_val_attr}` for {family_name}, got: {out}"
            );
            for forbidden in ["Иванов", "СекретВрач", "20240501", "2024-05-01"] {
                assert!(
                    !out.contains(forbidden),
                    "leaked `{forbidden}` for {family_name} / {raw_val_attr} in {out}"
                );
            }

            let report = scrub_semd_xml(&xml, anchor)?;
            assert!(
                report.preservation.is_fully_preserved(),
                "missing signals for {family_name}: {:?}",
                report.preservation
            );
            assert_eq!(report.risk.decision, QuasiIdDecision::Low);
        }
    }

    // Decoy `value='20240501'` inside a quoted attribute containing `>` must stay untouched,
    // while the real `value` attribute after it is shifted.
    let decoy_xml = concat!(
        "<hl7:ClinicalDocument xmlns:hl7=\"urn:hl7-org:v3\">",
        "<мед:recordTarget метка=\"а > б\"><мед:name>Сидоров</мед:name></мед:recordTarget>",
        "<мед:effectiveTime note=\"a > b value='20240501'\" метка = 'тест' value = \"20240503\"/>",
        "</hl7:ClinicalDocument>",
    );
    let (decoy_out, decoy_stripped, decoy_shifted) =
        strip_semd_headers_and_times(decoy_xml, anchor)?;
    assert_eq!(decoy_stripped, 1);
    assert_eq!(decoy_shifted, 1);
    assert!(!decoy_out.contains("Сидоров"));
    assert!(decoy_out.contains("note=\"a > b value='20240501'\""));
    assert!(decoy_out.contains("value = \"T+2d\""));

    // An unclosed attribute must never swallow the next tag, even outside a header.
    let broken_attributes = [
        "<hl7:ClinicalDocument><hl7:recordTarget note=\"unclosed><hl7:name>Иванов</hl7:name></hl7:recordTarget></hl7:ClinicalDocument>",
        "<hl7:ClinicalDocument><hl7:author><hl7:author note='unclosed>Секрет</hl7:author></hl7:author></hl7:ClinicalDocument>",
        "<hl7:ClinicalDocument><hl7:effectiveTime note=\"unclosed><hl7:recordTarget><hl7:name>Иванов</hl7:name></hl7:recordTarget></hl7:ClinicalDocument>",
    ];
    for broken in broken_attributes {
        let err = strip_semd_headers_and_times(broken, anchor);
        assert!(
            matches!(err, Err(MedicalError::MalformedXml(_))),
            "expected fail-closed MalformedXml on `{broken}`, got `{err:?}`"
        );
    }

    Ok(())
}

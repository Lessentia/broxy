use super::*;

#[test]
fn semd_xml_single_pass_equivalence_and_edge_cases() -> TestResult {
    use broxy_medical::domain::semd_xml::strip_semd_headers_and_times;

    let anchor = anchor_2026_02_03()?;

    // Plain text without `<` takes the zero-scan fast path.
    let (plain_out, plain_stripped, plain_shifted) =
        strip_semd_headers_and_times("Диагноз J18.9 CRP 84 без тегов", anchor)?;
    assert_eq!(plain_out, "Диагноз J18.9 CRP 84 без тегов");
    assert_eq!(plain_stripped, 0);
    assert_eq!(plain_shifted, 0);

    // Mixed namespaces (`cda:`, `hl7:`, unprefixed), self-closing stripped tags, nested same-name
    // tags, nested distinct strip tags, and `effectiveTime` before/between/inside/after headers.
    let xml = concat!(
        "<cda:ClinicalDocument xmlns:cda=\"urn:hl7-org:v3\" xmlns:hl7=\"urn:hl7-org:v3\">",
        "<cda:effectiveTime value=\"20260201\"/>",
        "<cda:recordTarget>",
        "<cda:effectiveTime value=\"20260205\"/>",
        "<cda:patientRole><cda:name>ПациентСекрет</cda:name></cda:patientRole>",
        "<cda:providerOrganization>СкрытаяКлиника</cda:providerOrganization>",
        "</cda:recordTarget>",
        "<hl7:author/>",
        "<informant attr=\"1\" />",
        "<hl7:effectiveTime value=\"2026-02-05\"/>",
        "<author><author id=\"inner\">ВнутреннийВрач</author><author/>ВнешнийВрач</author>",
        "<cda:participant><cda:participant>УчастникВнутри</cda:participant>УчастникСнаружи</cda:participant>",
        "<effectiveTime value=\"20260210120000+0300\"/>",
        "<effectiveTime/>",
        "<effectiveTime value=\"not-a-date\"/>",
        "<cda:component><cda:text>Диагноз J18.9, CRP 84, Амоксициллин 500 мг</cda:text></cda:component>",
        "</cda:ClinicalDocument>",
    );

    let (rewritten, stripped, shifted) = strip_semd_headers_and_times(xml, anchor)?;
    assert_eq!(stripped, 5, "expected 5 top-level stripped header blocks");
    assert_eq!(
        shifted, 3,
        "expected 3 effectiveTime shifts outside stripped blocks"
    );
    assert!(rewritten.contains("<cda:effectiveTime value=\"T-2d\"/>"));
    assert!(rewritten.contains("<hl7:effectiveTime value=\"T+2d\"/>"));
    assert!(rewritten.contains("<effectiveTime value=\"T+7d\"/>"));
    assert!(rewritten.contains("<effectiveTime/>"));
    assert!(rewritten.contains("<effectiveTime value=\"not-a-date\"/>"));
    assert!(rewritten.contains("J18.9"));
    assert!(rewritten.contains("CRP 84"));
    for forbidden in [
        "ПациентСекрет",
        "СкрытаяКлиника",
        "ВнутреннийВрач",
        "ВнешнийВрач",
        "УчастникВнутри",
        "УчастникСнаружи",
        "20260201",
        "20260205",
        "2026-02-05",
        "20260210",
    ] {
        assert!(
            !rewritten.contains(forbidden),
            "leaked `{forbidden}` in {rewritten}"
        );
    }

    // Fail-closed malformed / unclosed XML variants.
    let malformed_cases = [
        "<cda:ClinicalDocument><cda:author>Доктор</cda:ClinicalDocument>",
        "<cda:ClinicalDocument><cda:recordTarget>Иванов</recordTarget></cda:ClinicalDocument>",
        "<ClinicalDocument><author><author>Внутри</author></ClinicalDocument>",
        "<ClinicalDocument><custodian>Клиника</custodian",
    ];
    for broken in malformed_cases {
        let err = strip_semd_headers_and_times(broken, anchor);
        assert!(
            matches!(err, Err(MedicalError::MalformedXml(_))),
            "expected MalformedXml for `{broken}`, got `{err:?}`"
        );
    }

    Ok(())
}

#[test]
fn semd_xml_large_100kib_document_single_pass() -> TestResult {
    use broxy_medical::domain::semd_xml::strip_semd_headers_and_times;
    use std::fmt::Write as _;

    let anchor = anchor_2026_02_03()?;
    let mut xml = String::with_capacity(130_000);
    xml.push_str("<cda:ClinicalDocument xmlns:cda=\"urn:hl7-org:v3\">\n");
    xml.push_str("<cda:recordTarget><cda:patientRole><cda:name>СекретныйПациент</cda:name></cda:patientRole></cda:recordTarget>\n");
    xml.push_str(
        "<cda:author><cda:assignedAuthor>СекретныйВрач</cda:assignedAuthor></cda:author>\n",
    );
    xml.push_str("<cda:custodian><cda:name>СекретнаяКлиника</cda:name></cda:custodian>\n");
    xml.push_str("<cda:component><cda:structuredBody>\n");

    let section_count = 600usize;
    for idx in 0..section_count {
        let _ = writeln!(
            xml,
            "<cda:section id=\"s{idx}\"><cda:effectiveTime value=\"20260205\"/><cda:text>Эпизод {idx}: диагноз J18.9, терапия Амоксициллин 500 мг, контроль CRP 84 от 05.02.2026, АД 120/80, SpO2 97%.</cda:text></cda:section>"
        );
    }
    xml.push_str("</cda:structuredBody></cda:component>\n</cda:ClinicalDocument>");
    assert!(
        xml.len() >= 100 * 1024,
        "expected >= 100 KiB document, got {} bytes",
        xml.len()
    );

    let (stripped_xml, stripped_headers, shifted_times) =
        strip_semd_headers_and_times(&xml, anchor)?;
    assert_eq!(stripped_headers, 3);
    assert_eq!(shifted_times, section_count);
    assert!(!stripped_xml.contains("СекретныйПациент"));
    assert!(!stripped_xml.contains("СекретныйВрач"));
    assert!(!stripped_xml.contains("СекретнаяКлиника"));
    assert!(!stripped_xml.contains("20260205"));
    assert!(stripped_xml.contains("value=\"T+2d\""));

    let report = scrub_semd_xml(&xml, anchor)?;
    assert!(
        report.preservation.is_fully_preserved(),
        "missing: {:?}",
        report.preservation
    );
    assert_eq!(report.risk.decision, QuasiIdDecision::Low);
    assert_eq!(report.dates_shifted, section_count * 2);
    assert!(!report.scrubbed.contains("05.02.2026"));
    assert!(!report.scrubbed.contains("20260205"));
    assert!(!report.scrubbed.contains("СекретныйПациент"));
    Ok(())
}

#[test]
fn json_key_binary_search_matches_full_legacy_lists() {
    use broxy_medical::domain::clinical_scrub::{
        is_shift_date_json_key, is_strip_json_key, normalize_json_key,
    };

    let legacy_strip_keys = [
        "фио",
        "пациент",
        "фамилия",
        "имя",
        "отчество",
        "родственник",
        "полисомс",
        "омс",
        "снилс",
        "паспорт",
        "адрес",
        "телефон",
        "email",
        "местоработы",
        "местоучебы",
        "должность",
        "профессия",
        "номеркарты",
        "номериб",
        "историяболезни",
        "врач",
        "лечащийврач",
        "исполнитель",
        "медсестра",
        "организация",
        "клиника",
        "отделение",
        "палата",
        "койка",
        "населенныйпункт",
        "район",
        "город",
        "name",
        "patientname",
        "identifier",
        "telecom",
        "address",
        "contact",
        "managingorganization",
        "generalpractitioner",
        "practitioner",
        "organization",
        "location",
        "snils",
        "oms",
        "passport",
        "workplace",
        "occupation",
        "ward",
        "bed",
        "medicalrecordnumber",
        "cardnumber",
        "clinic",
        "department",
        "fullurl",
        "patient",
        "performer",
        "author",
        "requester",
        "asserter",
        "recorder",
        "participant",
        "custodian",
        "attester",
        "beneficiary",
        "recipient",
        "encounter",
        "individual",
    ];
    let legacy_date_keys = [
        "дата",
        "датаприема",
        "датапоступления",
        "датавыписки",
        "датаанализа",
        "датаисследования",
        "effectivedatetime",
        "onsetdatetime",
        "recordeddate",
        "authoredon",
        "issued",
        "date",
        "admissiondate",
        "dischargedate",
    ];

    for key in legacy_strip_keys {
        assert!(
            is_strip_json_key(key),
            "legacy strip key `{key}` was not matched"
        );
    }
    for key in legacy_date_keys {
        assert!(
            is_shift_date_json_key(key),
            "legacy date key `{key}` was not matched"
        );
    }

    for non_key in [
        "",
        "diagnosis",
        "диагноз",
        "icd10",
        "crp",
        "value",
        "zzz",
        "яяя",
        "patient_name",
    ] {
        assert!(
            !is_strip_json_key(non_key),
            "unexpected strip match for `{non_key}`"
        );
        assert!(
            !is_shift_date_json_key(non_key),
            "unexpected date match for `{non_key}`"
        );
    }

    assert!(is_strip_json_key(&normalize_json_key("Место_Учёбы")));
    assert!(is_strip_json_key(&normalize_json_key("Населённый пункт")));
    assert!(is_shift_date_json_key(&normalize_json_key("ДатаПриёма")));
    assert!(is_shift_date_json_key(&normalize_json_key(
        "effective_date_time"
    )));
}

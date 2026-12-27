//! Synthetic Russian clinical corpus tests covering 1C:Medicine JSON, HL7 FHIR R4,
//! SEMD (CDA R2) XML, messy Russian anamnesis, Quasi-ID gating, and lab trajectory digests.

use broxy_medical::{
    AgeBucket, ClinicalDate, MedicalError, QuasiIdDecision, QuasiIdInput, TimelineAnchor,
    assess_quasi_id_risk, digest_from_json, is_rare_icd10, relink_markers, scrub_clinical_json,
    scrub_clinical_text, scrub_semd_xml,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn anchor_2026_02_03() -> Result<TimelineAnchor, MedicalError> {
    Ok(TimelineAnchor::new(ClinicalDate::new(2026, 2, 3)?))
}

#[test]
fn scrubs_1c_medicine_json_and_preserves_clinical_signals() -> TestResult {
    let raw = r#"{
        "Пациент": "Петров Алексей Сергеевич",
        "ДатаРождения": "1983-05-14",
        "ПолисОМС": "7754012345678901",
        "СНИЛС": "123-456-789 01",
        "Паспорт": "45 12 654321",
        "Телефон": "+7 (999) 123-45-67",
        "НомерИБ": "ИБ-2026-8841",
        "ЛечащийВрач": "Смирнова Елена Викторовна",
        "Организация": "ГБУЗ Городская больница № 42",
        "Отделение": "Пульмонология",
        "Палата": "312",
        "ДатаПоступления": "2026-02-03",
        "ДатаАнализа": "2026-02-05",
        "ДатаКТ": "2026-02-10",
        "ДиагнозМКБ10": "J18.9",
        "Сопутствующий": "I10",
        "Витальные": "АД 150/95, SpO2 94%, t 38.4°C, ЧСС 98",
        "Назначения": "Амоксициллин 500 мг 3 р/сут, CRP 84 mg/L ↑↑, Hb 98 g/L ↓"
    }"#;

    let report = scrub_clinical_json(raw, anchor_2026_02_03()?)?;

    assert_eq!(report.age, Some(AgeBucket::Years(42)));
    assert!(report.preservation.is_fully_preserved(), "missing: {:?}", report.preservation);
    assert!(report.scrubbed.contains("J18.9"));
    assert!(report.scrubbed.contains("I10"));
    assert!(report.scrubbed.contains("500 мг"));
    assert!(report.scrubbed.contains("150/95"));
    assert!(report.scrubbed.contains("SpO2 94%"));
    assert!(report.scrubbed.contains("CRP 84"));
    assert!(report.scrubbed.contains("Hb 98"));
    assert!(report.scrubbed.contains("\"T+0d\""));
    assert!(report.scrubbed.contains("\"T+2d\""));
    assert!(report.scrubbed.contains("\"T+7d\""));
    assert!(report.scrubbed.contains("\"42y\""));

    for forbidden in [
        "Петров",
        "7754012345678901",
        "123-456-789 01",
        "45 12 654321",
        "999",
        "ИБ-2026-8841",
        "Смирнова",
        "больница № 42",
        "Пульмонология",
        "312",
        "1983-05-14",
        "2026-02-03",
        "2026-02-05",
        "2026-02-10",
    ] {
        assert!(!report.scrubbed.contains(forbidden), "leaked `{forbidden}` in {}", report.scrubbed);
    }
    assert_eq!(report.risk.decision, QuasiIdDecision::Low);
    Ok(())
}

#[test]
fn scrubs_fhir_r4_bundle_and_blocks_elderly_rare_disease_combo() -> TestResult {
    let raw = r#"{
        "resourceType": "Bundle",
        "entry": [
            {
                "resource": {
                    "resourceType": "Patient",
                    "name": [{"family": "Сидорова", "given": ["Мария"]}],
                    "identifier": [{"system": "urn:oid:oms", "value": "9900112233445566"}],
                    "birthDate": "1931-01-15",
                    "address": [{"city": "п. Верхние Ключи"}],
                    "gender": "female"
                }
            },
            {
                "resource": {
                    "resourceType": "Condition",
                    "code": {"coding": [{"system": "ICD-10", "code": "E75.2"}]},
                    "onsetDateTime": "2026-01-20T09:00:00Z"
                }
            },
            {
                "resource": {
                    "resourceType": "Observation",
                    "code": {"coding": [{"code": "CRP", "display": "CRP"}]},
                    "effectiveDateTime": "2026-02-05T08:15:00+03:00",
                    "valueQuantity": {"value": 84, "unit": "mg/L"},
                    "referenceRange": [{"low": {"value": 0}, "high": {"value": 10}}]
                }
            }
        ]
    }"#;

    let report = scrub_clinical_json(raw, anchor_2026_02_03()?)?;

    assert_eq!(report.age, Some(AgeBucket::NinetyPlus));
    assert!(report.scrubbed.contains(">=90y"));
    assert!(report.scrubbed.contains("E75.2"));
    assert!(report.scrubbed.contains("T-14d"));
    assert!(report.scrubbed.contains("T+2d"));
    assert!(!report.scrubbed.contains("Сидорова"));
    assert!(!report.scrubbed.contains("9900112233445566"));
    assert!(!report.scrubbed.contains("Верхние Ключи"));
    assert!(!report.scrubbed.contains("1931-01-15"));
    // Rare ICD-10 (E75.2) + >=90y + small settlement must fail-closed to Blocked (Tier 1 only).
    assert_eq!(report.risk.decision, QuasiIdDecision::Blocked);
    Ok(())
}

#[test]
fn scrubs_semd_cda_xml_headers_while_preserving_body_and_shifting_times() -> TestResult {
    let xml = r#"<ClinicalDocument>
  <recordTarget>
    <patientRole>
      <id extension="123-456-789 01"/>
      <patient><name><family>Иванов</family><given>Иван</given></name><birthTime value="19830514"/></patient>
    </patientRole>
  </recordTarget>
  <author>
    <time value="20260205"/>
    <assignedAuthor><assignedPerson><name>Ковалёва Н.П.</name></assignedPerson></assignedAuthor>
  </author>
  <custodian>
    <assignedCustodian><representedCustodianOrganization><name>ГБУЗ Поликлиника №7</name></representedCustodianOrganization></assignedCustodian>
  </custodian>
  <legalAuthenticator>
    <assignedEntity><assignedPerson><name>Орлов В.С.</name></assignedPerson></assignedEntity>
  </legalAuthenticator>
  <component>
    <structuredBody>
      <section>
        <effectiveTime value="20260205103000+0300"/>
        <text>Диагноз: E11.9. Назначено: Метформин 1000 мг 2 р/сут. CRP 84 mg/L ↑↑, SpO2 97%.</text>
      </section>
    </structuredBody>
  </component>
</ClinicalDocument>"#;

    let report = scrub_semd_xml(xml, anchor_2026_02_03()?)?;

    assert!(report.preservation.is_fully_preserved(), "missing: {:?}", report.preservation);
    assert!(report.scrubbed.contains("effectiveTime value=\"T+2d\""));
    assert!(report.scrubbed.contains("E11.9"));
    assert!(report.scrubbed.contains("1000 мг"));
    assert!(report.scrubbed.contains("CRP 84"));
    assert!(report.scrubbed.contains("SpO2 97%"));

    for forbidden in ["recordTarget", "Иванов", "123-456-789 01", "Ковалёва", "Поликлиника №7", "Орлов", "20260205"] {
        assert!(!report.scrubbed.contains(forbidden), "leaked `{forbidden}` in {}", report.scrubbed);
    }
    Ok(())
}

#[test]
fn rejects_malformed_unclosed_semd_header_fail_closed() -> TestResult {
    let broken = "<ClinicalDocument><recordTarget><patientRole><name>Иванов</name></ClinicalDocument>";
    let err = scrub_semd_xml(broken, anchor_2026_02_03()?);
    assert!(matches!(err, Err(MedicalError::MalformedXml(_))));
    Ok(())
}

#[test]
fn scrubs_messy_russian_anamnesis_and_relinks_draft_dates() -> TestResult {
    let note = "\
Пациент: Морозова Анна Дмитриевна
ДР: 14.05.1983
ИБ № 4412/26
Полис ОМС: 7754 0123 4567 8901, СНИЛС 321-654-987 12, паспорт 45 10 112233
Телефон: 8(916)555-44-33, email: anna.morozova@example.ru
Лечащий врач: Волков А.И.
Адрес: г. Мытищи, ул. Центральная, д. 5
Место работы: школа № 12, учитель
Анамнез: начало лихорадки 20.01.2026 (t 38.4°C). Поступление 03.02.2026.
Объективно: АД 150/95, SpO2 94%, ЧСС 98. Диагноз: J18.9.
Контрольный CRP 84 mg/L ↑↑ от 05.02.2026. КТ ОГК запланирована на 10.02.2026.
Терапия: Цефтриаксон 1000 мг в/в.";

    let anchor = anchor_2026_02_03()?;
    let report = scrub_clinical_text(note, anchor);

    assert_eq!(report.age, Some(AgeBucket::Years(42)));
    assert!(report.preservation.is_fully_preserved(), "missing: {:?}", report.preservation);
    assert!(report.scrubbed.contains("Age: 42y"));
    assert!(report.scrubbed.contains("T-14d"));
    assert!(report.scrubbed.contains("T+0d"));
    assert!(report.scrubbed.contains("T+2d"));
    assert!(report.scrubbed.contains("T+7d"));
    assert!(report.scrubbed.contains("1000 мг"));
    assert!(report.scrubbed.contains("J18.9"));

    for forbidden in [
        "Морозова",
        "14.05.1983",
        "4412/26",
        "7754 0123 4567 8901",
        "321-654-987 12",
        "45 10 112233",
        "555-44-33",
        "anna.morozova@example.ru",
        "Волков",
        "Мытищи",
        "школа № 12",
        "20.01.2026",
        "03.02.2026",
        "05.02.2026",
        "10.02.2026",
    ] {
        assert!(!report.scrubbed.contains(forbidden), "leaked `{forbidden}` in {}", report.scrubbed);
    }

    let model_draft = "Черновик (проверить врачу): повторить CRP (как на T+2d) и оценить КТ от T+7d; старт жалоб T-14d.";
    let relinked = relink_markers(model_draft, anchor, true);
    assert_eq!(
        relinked,
        "Черновик (проверить врачу): повторить CRP (как на 05.02.2026) и оценить КТ от 10.02.2026; старт жалоб 20.01.2026."
    );
    Ok(())
}

#[test]
fn formats_dense_lab_trajectory_digest_with_high_reduction() -> TestResult {
    let raw_1c_labs = r#"{
        "РезультатыАнализов": [
            {"id": "uuid-111", "lab": "Invitro-Local", "показатель": "CRP", "значение": 31, "единица": "mg/L", "дата": "08.02.2026", "норма_мин": 0, "норма_макс": 10, "crit_high": 50},
            {"id": "uuid-222", "lab": "Invitro-Local", "показатель": "CRP", "значение": 12, "единица": "mg/L", "дата": "03.02.2026", "норма_мин": 0, "норма_макс": 10, "crit_high": 50},
            {"id": "uuid-333", "lab": "Invitro-Local", "показатель": "CRP", "значение": 84, "единица": "mg/L", "дата": "05.02.2026", "норма_мин": 0, "норма_макс": 10, "crit_high": 50},
            {"id": "uuid-444", "lab": "Invitro-Local", "показатель": "Hb", "значение": 98, "единица": "g/L", "дата": "05.02.2026", "норма_мин": 120, "норма_макс": 160},
            {"id": "uuid-555", "lab": "Invitro-Local", "показатель": "WBC", "значение": 8.4, "единица": "10^9/L", "дата": "08.02.2026", "норма_мин": 4, "норма_макс": 9}
        ]
    }"#;

    let digest = digest_from_json(raw_1c_labs, anchor_2026_02_03()?)?;

    assert!(
        digest.text.contains("CRP (mg/L): T+0d 12↑ -> T+2d 84↑↑ -> T+5d 31↑"),
        "unexpected digest:\n{}",
        digest.text
    );
    assert!(digest.text.contains("Hb (g/L): T+2d 98↓"));
    assert!(digest.text.contains("WBC (10^9/L): T+5d 8.4N"));
    assert!(digest.reduction_percent >= 75.0, "expected >=75% reduction, got {}", digest.reduction_percent);
    Ok(())
}

#[test]
fn quasi_id_gate_enforces_low_coarsened_and_blocked_tiers() {
    assert!(is_rare_icd10("E75.2"));
    assert!(!is_rare_icd10("J18.9"));

    let low = assess_quasi_id_risk(&QuasiIdInput {
        age: Some(AgeBucket::Years(42)),
        icd10_codes: vec!["J18.9".to_string()],
        ..QuasiIdInput::default()
    });
    assert_eq!(low.decision, QuasiIdDecision::Low);

    let elderly = assess_quasi_id_risk(&QuasiIdInput {
        age: Some(AgeBucket::NinetyPlus),
        icd10_codes: vec!["J18.9".to_string()],
        ..QuasiIdInput::default()
    });
    assert_eq!(elderly.decision, QuasiIdDecision::Coarsened);

    let residual_date = assess_quasi_id_risk(&QuasiIdInput {
        age: Some(AgeBucket::Years(42)),
        residual_absolute_dates: 1,
        ..QuasiIdInput::default()
    });
    assert_eq!(residual_date.decision, QuasiIdDecision::Blocked);

    let residual_id = assess_quasi_id_risk(&QuasiIdInput {
        age: Some(AgeBucket::Years(42)),
        residual_direct_identifiers: 1,
        ..QuasiIdInput::default()
    });
    assert_eq!(residual_id.decision, QuasiIdDecision::Blocked);
}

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
    assert_eq!(shifted, 3, "expected 3 effectiveTime shifts outside stripped blocks");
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
        assert!(!rewritten.contains(forbidden), "leaked `{forbidden}` in {rewritten}");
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
    xml.push_str("<cda:author><cda:assignedAuthor>СекретныйВрач</cda:assignedAuthor></cda:author>\n");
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
    assert!(xml.len() >= 100 * 1024, "expected >= 100 KiB document, got {} bytes", xml.len());

    let (stripped_xml, stripped_headers, shifted_times) = strip_semd_headers_and_times(&xml, anchor)?;
    assert_eq!(stripped_headers, 3);
    assert_eq!(shifted_times, section_count);
    assert!(!stripped_xml.contains("СекретныйПациент"));
    assert!(!stripped_xml.contains("СекретныйВрач"));
    assert!(!stripped_xml.contains("СекретнаяКлиника"));
    assert!(!stripped_xml.contains("20260205"));
    assert!(stripped_xml.contains("value=\"T+2d\""));

    let report = scrub_semd_xml(&xml, anchor)?;
    assert!(report.preservation.is_fully_preserved(), "missing: {:?}", report.preservation);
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
        "фио", "пациент", "фамилия", "имя", "отчество", "родственник",
        "полисомс", "омс", "снилс", "паспорт", "адрес", "телефон", "email",
        "местоработы", "местоучебы", "должность", "профессия", "номеркарты",
        "номериб", "историяболезни", "врач", "лечащийврач", "исполнитель",
        "медсестра", "организация", "клиника", "отделение", "палата", "койка",
        "населенныйпункт", "район", "город",
        "name", "patientname", "identifier", "telecom", "address", "contact",
        "managingorganization", "generalpractitioner", "practitioner", "organization",
        "location", "snils", "oms", "passport", "workplace", "occupation", "ward", "bed",
        "medicalrecordnumber", "cardnumber", "clinic", "department",
        "fullurl", "patient", "performer", "author", "requester", "asserter",
        "recorder", "participant", "custodian", "attester", "beneficiary", "recipient",
        "encounter", "individual",
    ];
    let legacy_date_keys = [
        "дата", "датаприема", "датапоступления", "датавыписки", "датаанализа",
        "датаисследования", "effectivedatetime", "onsetdatetime", "recordeddate",
        "authoredon", "issued", "date", "admissiondate", "dischargedate",
    ];

    for key in legacy_strip_keys {
        assert!(is_strip_json_key(key), "legacy strip key `{key}` was not matched");
    }
    for key in legacy_date_keys {
        assert!(is_shift_date_json_key(key), "legacy date key `{key}` was not matched");
    }

    for non_key in ["", "diagnosis", "диагноз", "icd10", "crp", "value", "zzz", "яяя", "patient_name"] {
        assert!(!is_strip_json_key(non_key), "unexpected strip match for `{non_key}`");
        assert!(!is_shift_date_json_key(non_key), "unexpected date match for `{non_key}`");
    }

    assert!(is_strip_json_key(&normalize_json_key("Место_Учёбы")));
    assert!(is_strip_json_key(&normalize_json_key("Населённый пункт")));
    assert!(is_shift_date_json_key(&normalize_json_key("ДатаПриёма")));
    assert!(is_shift_date_json_key(&normalize_json_key("effective_date_time")));
}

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
    assert_eq!(stripped, 5, "expected 5 stripped namespaced/self-closing header blocks");
    assert_eq!(shifted, 5, "expected 5 shifted effectiveTime attributes across single & double quotes");
    assert!(rewritten.contains("<cda:effectiveTime xsi:type=\"TS\" value=\"T-1d\"/>"));
    assert!(rewritten.contains("<hl7:effectiveTime xsi:type='TS' value='T+0d'/>"));
    assert!(rewritten.contains("<xsi:effectiveTime xsi:type='IVL_TS' value='T-672d'/>"));
    assert!(rewritten.contains("<effectiveTime xsi:type=\"IVL_TS\" value='T+0d' />"));
    assert!(rewritten.contains("<effectiveTime displayValue=\"ignored\" value='T-1d'/>"));
    assert!(rewritten.contains("<effectiveTime value='not-a-date'/>"));

    for forbidden in ["Иванова", "Петров", "20240229", "20251231", "20260101", "2024-02-29", "2025-12-31"] {
        assert!(!rewritten.contains(forbidden), "leaked `{forbidden}` in {rewritten}");
    }

    let report = scrub_semd_xml(xml, anchor)?;
    assert!(report.preservation.is_fully_preserved(), "missing: {:?}", report.preservation);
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
        ("local_uni", "étiquette=\"x\" ns:метка='z' e\u{0301}t·1=\"ok\""),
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

    // Fail-closed on unclosed quotes inside stripped header tags (zero PII leaks).
    let fail_closed_headers = [
        "<hl7:ClinicalDocument><hl7:recordTarget note=\"unclosed><hl7:name>Иванов</hl7:name></hl7:recordTarget></hl7:ClinicalDocument>",
        "<hl7:ClinicalDocument><hl7:author><hl7:author note='unclosed>Секрет</hl7:author></hl7:author></hl7:ClinicalDocument>",
    ];
    for broken in fail_closed_headers {
        let err = strip_semd_headers_and_times(broken, anchor);
        assert!(
            matches!(err, Err(MedicalError::MalformedXml(_))),
            "expected fail-closed MalformedXml on `{broken}`, got `{err:?}`"
        );
    }

    // Fail-safe on unclosed quote inside `<effectiveTime>`: no panic, and subsequent header
    // blocks are still stripped cleanly without leaking patient names.
    let unclosed_et = "<hl7:ClinicalDocument><hl7:effectiveTime note=\"unclosed><hl7:recordTarget><hl7:name>Иванов</hl7:name></hl7:recordTarget></hl7:ClinicalDocument>";
    let (safe_out, safe_stripped, safe_shifted) =
        strip_semd_headers_and_times(unclosed_et, anchor)?;
    assert_eq!(safe_stripped, 1);
    assert_eq!(safe_shifted, 0);
    assert!(!safe_out.contains("Иванов"));

    Ok(())
}

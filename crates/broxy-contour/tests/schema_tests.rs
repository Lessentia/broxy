use broxy_contour::{
    ClassificationPolicy, ClassificationRule, EntitySchema, FieldDescriptor, FieldType,
    RedactionAction, SchemaSource, SecurityClass, classify_entity, classify_field, classify_schema,
    parse_odata_metadata,
};

const SAMPLE_1C_EDMX: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<edmx:Edmx Version="1.0" xmlns:edmx="http://schemas.microsoft.com/ado/2007/06/edmx">
  <!-- Standard 1C 8.3 OData metadata slice -->
  <edmx:DataServices>
    <Schema Namespace="StandardODATA" xmlns="http://schemas.microsoft.com/ado/2009/11/edm">
      <EntityType Name="Document_РеализацияТоваровУслуг">
        <Property Name="Ref_Key" Type="Edm.Guid" Nullable="false" />
        <Property Name="Posted" Type="Edm.Boolean" Nullable="false" />
        <Property Name="DeletionMark" Type="Edm.Boolean" Nullable="false" />
        <Property Name="ДатаДокумента" Type="Edm.DateTime" Nullable="false" />
        <Property Name="СчетДт" Type="Edm.String" MaxLength="16" />
        <Property Name="СчетКт" Type="Edm.String" MaxLength="16" />
        <Property Name="СтавкаНДС" Type="Edm.String" MaxLength="16" />
        <Property Name="КонтрагентНаименование" Type="Edm.String" MaxLength="150" />
        <Property Name="ИННКонтрагента" Type="Edm.String" MaxLength="12" />
        <Property Name="РасчетныйСчет" Type="Edm.String" MaxLength="20" />
        <Property Name="СуммаДокумента" Type="Edm.Decimal" />
        <Property Name="Комментарий" Type="Edm.String" />
        <Property Name="НазначениеПлатежа" Type="Edm.String" />
        <Property Name="ДопИнфоОтМенеджера" Type="Edm.String" MaxLength="250" />
      </EntityType>
    </Schema>
  </edmx:DataServices>
</edmx:Edmx>"#;

#[test]
fn parses_and_classifies_1c_odata_metadata_into_five_tiers() {
    let entities = parse_odata_metadata(SAMPLE_1C_EDMX).expect("valid 1C EDMX");
    assert_eq!(entities.len(), 1);
    let report = classify_schema(&entities, ClassificationPolicy::standard());
    assert_eq!(report.entity_count, 1);
    assert_eq!(report.field_count, 14);

    let find = |name: &str| {
        report
            .classifications
            .iter()
            .find(|c| c.field == name)
            .expect("field present")
    };

    // StructuralSafe preserved verbatim
    assert_eq!(find("Posted").class, SecurityClass::StructuralSafe);
    assert_eq!(find("Posted").action, RedactionAction::PreserveVerbatim);
    assert_eq!(find("СчетДт").class, SecurityClass::StructuralSafe);
    assert_eq!(find("СчетКт").class, SecurityClass::StructuralSafe);
    assert_eq!(find("СтавкаНДС").class, SecurityClass::StructuralSafe);
    assert_eq!(find("Ref_Key").class, SecurityClass::StructuralSafe);

    // DirectPii always masked as semantic token
    assert_eq!(find("ИННКонтрагента").class, SecurityClass::DirectPii);
    assert_eq!(
        find("ИННКонтрагента").action,
        RedactionAction::MaskSemanticToken
    );
    assert_eq!(find("РасчетныйСчет").class, SecurityClass::DirectPii);

    // QuasiId generalized
    assert_eq!(find("ДатаДокумента").class, SecurityClass::QuasiId);
    assert_eq!(find("ДатаДокумента").action, RedactionAction::GeneralizeQuasi);

    // Commercial masked under standard policy
    assert_eq!(find("КонтрагентНаименование").class, SecurityClass::Commercial);
    assert_eq!(find("СуммаДокумента").class, SecurityClass::Commercial);
    assert_eq!(find("СуммаДокумента").action, RedactionAction::MaskCommercial);

    // FreeTextDanger routed to Gate 2 SLM under standard policy
    assert_eq!(find("Комментарий").class, SecurityClass::FreeTextDanger);
    assert_eq!(find("Комментарий").action, RedactionAction::RouteGate2Slm);
    assert_eq!(find("НазначениеПлатежа").class, SecurityClass::FreeTextDanger);

    // Unknown string column fails closed as FreeTextDanger
    assert_eq!(find("ДопИнфоОтМенеджера").class, SecurityClass::FreeTextDanger);
    assert_eq!(
        find("ДопИнфоОтМенеджера").rule,
        ClassificationRule::UnknownTextFailClosed
    );
}

#[test]
fn classifies_mis_clinical_schema_under_high_compliance() {
    let mis_entity = EntitySchema {
        name: "mis_encounters".into(),
        source: SchemaSource::MisFhir,
        fields: vec![
            FieldDescriptor::new("patient_name", FieldType::String { max_len: Some(120) }, false)
                .unwrap(),
            FieldDescriptor::new("oms_policy", FieldType::String { max_len: Some(16) }, true)
                .unwrap(),
            FieldDescriptor::new("snils", FieldType::String { max_len: Some(14) }, true).unwrap(),
            FieldDescriptor::new("birth_date", FieldType::Date, false).unwrap(),
            FieldDescriptor::new("city", FieldType::String { max_len: Some(64) }, true).unwrap(),
            FieldDescriptor::new("Анамнез", FieldType::Text, true).unwrap(),
            FieldDescriptor::new("Жалобы", FieldType::Text, true).unwrap(),
            FieldDescriptor::new("icd10", FieldType::String { max_len: Some(8) }, false).unwrap(),
            FieldDescriptor::new("lab_unit", FieldType::String { max_len: Some(16) }, true)
                .unwrap(),
            FieldDescriptor::new("reference_range", FieldType::String { max_len: Some(32) }, true)
                .unwrap(),
        ],
    };

    let classified = classify_entity(&mis_entity, ClassificationPolicy::high_compliance());
    let by_name = |n: &str| classified.iter().find(|c| c.field == n).unwrap();

    assert_eq!(by_name("patient_name").class, SecurityClass::DirectPii);
    assert_eq!(by_name("oms_policy").class, SecurityClass::DirectPii);
    assert_eq!(by_name("snils").class, SecurityClass::DirectPii);

    assert_eq!(by_name("birth_date").class, SecurityClass::QuasiId);
    assert_eq!(by_name("city").class, SecurityClass::QuasiId);

    // High-compliance strictly drops clinical free-text danger zones
    assert_eq!(by_name("Анамнез").class, SecurityClass::FreeTextDanger);
    assert_eq!(by_name("Анамнез").action, RedactionAction::DropFreeText);
    assert_eq!(by_name("Жалобы").class, SecurityClass::FreeTextDanger);
    assert_eq!(by_name("Жалобы").action, RedactionAction::DropFreeText);

    // Clinical codes & lab units preserved verbatim for diagnostic precision
    assert_eq!(by_name("icd10").class, SecurityClass::StructuralSafe);
    assert_eq!(by_name("icd10").action, RedactionAction::PreserveVerbatim);
    assert_eq!(by_name("lab_unit").class, SecurityClass::StructuralSafe);
    assert_eq!(by_name("reference_range").class, SecurityClass::StructuralSafe);
}

#[test]
fn lattice_precedence_prefers_direct_pii_over_commercial_and_structural() {
    // Field combines INN (DirectPii) and Counterparty (Commercial) -> DirectPii wins.
    let field = FieldDescriptor::new("ИННКонтрагента", FieldType::String { max_len: Some(12) }, false)
        .unwrap();
    let res = classify_field("Catalog_Контрагенты", &field, ClassificationPolicy::standard());
    assert_eq!(res.class, SecurityClass::DirectPii);

    // Commercial policy toggle allows preserving commercial fields when disabled.
    let price = FieldDescriptor::new("price", FieldType::Decimal, false).unwrap();
    let mut relaxed = ClassificationPolicy::standard();
    relaxed.protect_commercial = false;
    let res_price = classify_field("products", &price, relaxed);
    assert_eq!(res_price.class, SecurityClass::Commercial);
    assert_eq!(res_price.action, RedactionAction::PreserveVerbatim);
}

#[test]
fn rejects_malformed_metadata_and_invalid_deserialized_descriptors() {
    assert!(parse_odata_metadata("<Schema></Schema>").is_err());
    assert!(parse_odata_metadata("<EntityType Name=\"A\">").is_err());
    assert!(parse_odata_metadata("<!-- unterminated").is_err());
    assert!(parse_odata_metadata("<EntityType Name=\"A\0\"/>").is_err());

    // Checked Deserialize for FieldDescriptor rejects empty or NUL names
    let empty_json = r#"{"name":"   ","field_type":"text"}"#;
    assert!(serde_json::from_str::<FieldDescriptor>(empty_json).is_err());
    let nul_json = "{\"name\":\"ok\\u0000bad\",\"field_type\":\"text\"}";
    assert!(serde_json::from_str::<FieldDescriptor>(nul_json).is_err());
}

mod oracle_reference {
    use broxy_contour::{
        ClassificationPolicy, ClassificationRule, FieldClassification, FieldDescriptor, FieldType,
        RedactionAction, SecurityClass,
    };

    pub const DIRECT_PII_ID_EXACT: &[&str] = &[
        "инн",
        "снилс",
        "фио",
        "фамилия",
        "имя",
        "отчество",
        "паспорт",
        "полис",
        "омс",
        "дмс",
        "inn",
        "snils",
        "fio",
        "passport",
        "ssn",
        "oms",
        "dms",
        "taxpayer",
    ];

    pub const DIRECT_PII_ID_SUBSTR: &[&str] = &[
        "паспорт",
        "снилс",
        "фио",
        "фамили",
        "отчеств",
        "полисомс",
        "номерудостовер",
        "patient_name",
        "full_name",
        "first_name",
        "last_name",
        "middle_name",
        "passport",
        "oms_policy",
        "policy_number",
        "snils",
        "employee_name",
        "сотрудникфио",
        "физлицо",
    ];

    pub const DIRECT_PII_CONTACT_SUBSTR: &[&str] = &[
        "телефон",
        "phone",
        "mobile",
        "email",
        "почт",
        "адрес",
        "address",
        "расчетныйсчет",
        "расчётныйсчёт",
        "банковскийсчет",
        "номерсчета",
        "bank_account",
        "iban",
        "card_number",
        "номеркарты",
        "контактнаяинформация",
        "contact_info",
    ];

    pub const FREE_TEXT_SUBSTR: &[&str] = &[
        "комментар",
        "назначениеплатежа",
        "анамнез",
        "жалоб",
        "примечан",
        "описан",
        "заключен",
        "эпикриз",
        "рекомендац",
        "comment",
        "payment_purpose",
        "anamnesis",
        "complaint",
        "clinical_note",
        "diagnosis_text",
        "free_text",
        "memo",
        "notes",
        "note",
        "description",
        "remarks",
        "summary_text",
    ];

    pub const QUASI_DEMOGRAPHIC_EXACT: &[&str] = &["пол", "sex"];

    pub const QUASI_DEMOGRAPHIC_SUBSTR: &[&str] = &[
        "датарождения",
        "birth_date",
        "birthdate",
        "dob",
        "возраст",
        "age",
        "gender",
        "отделение",
        "department",
        "должность",
        "position",
    ];

    pub const QUASI_TEMPORAL_GEO_SUBSTR: &[&str] = &[
        "город",
        "city",
        "индекс",
        "postal",
        "zip_code",
        "zipcode",
        "район",
        "district",
        "датадокумента",
        "created_at",
        "updated_at",
        "visit_date",
        "admission_date",
    ];

    pub const COMMERCIAL_SUBSTR: &[&str] = &[
        "цена",
        "себестоим",
        "маржа",
        "скидк",
        "контрагент",
        "поставщик",
        "покупатель",
        "оклад",
        "зарплат",
        "сумма",
        "выручк",
        "прибыль",
        "price",
        "cost",
        "margin",
        "discount",
        "counterparty",
        "supplier",
        "vendor",
        "customer",
        "salary",
        "wage",
        "revenue",
        "amount",
    ];

    pub const STRUCTURAL_CODE_SUBSTR: &[&str] = &[
        "счетдт",
        "счеткт",
        "плансчетов",
        "ставкандс",
        "видоперации",
        "валют",
        "мкб10",
        "мкб",
        "account_code",
        "gl_account",
        "vat_rate",
        "tax_rate",
        "currency",
        "icd10",
        "icd_10",
        "mkb10",
        "loinc",
        "snomed",
        "lab_unit",
        "reference_range",
        "uom",
        "unit_of_measure",
        "operation_kind",
        "doc_type",
    ];

    pub const STRUCTURAL_FLAG_EXACT: &[&str] = &[
        "код",
        "code",
        "status",
        "статус",
        "posted",
        "проведен",
        "deletionmark",
        "пометкаудаления",
        "dataversion",
        "isfolder",
        "этогруппа",
        "ref_key",
        "id",
        "счет",
        "ндс",
        "vat",
    ];

    pub const ALL_LEXICONS: &[&[&str]] = &[
        DIRECT_PII_ID_EXACT,
        DIRECT_PII_ID_SUBSTR,
        DIRECT_PII_CONTACT_SUBSTR,
        FREE_TEXT_SUBSTR,
        QUASI_DEMOGRAPHIC_EXACT,
        QUASI_DEMOGRAPHIC_SUBSTR,
        QUASI_TEMPORAL_GEO_SUBSTR,
        COMMERCIAL_SUBSTR,
        STRUCTURAL_CODE_SUBSTR,
        STRUCTURAL_FLAG_EXACT,
    ];

    pub fn classify_field(
        entity_name: &str,
        field: &FieldDescriptor,
        policy: ClassificationPolicy,
    ) -> FieldClassification {
        let (class, rule, matched_token) = evaluate(entity_name, field, policy);
        let action = resolve_action(class, policy);
        FieldClassification {
            entity: entity_name.to_owned(),
            field: field.name().to_owned(),
            class,
            action,
            rule,
            matched_token,
        }
    }

    const fn resolve_action(
        class: SecurityClass,
        policy: ClassificationPolicy,
    ) -> RedactionAction {
        match class {
            SecurityClass::DirectPii => RedactionAction::MaskSemanticToken,
            SecurityClass::FreeTextDanger => {
                if policy.strict_drop_free_text {
                    RedactionAction::DropFreeText
                } else {
                    RedactionAction::RouteGate2Slm
                }
            }
            SecurityClass::QuasiId => RedactionAction::GeneralizeQuasi,
            SecurityClass::Commercial => {
                if policy.protect_commercial {
                    RedactionAction::MaskCommercial
                } else {
                    RedactionAction::PreserveVerbatim
                }
            }
            SecurityClass::StructuralSafe => RedactionAction::PreserveVerbatim,
        }
    }

    pub fn evaluate(
        entity_name: &str,
        field: &FieldDescriptor,
        policy: ClassificationPolicy,
    ) -> (SecurityClass, ClassificationRule, Option<String>) {
        let raw_lower = field.name().to_lowercase();
        let compact = compact_alnum(&raw_lower);
        let tokens = split_tokens(field.name());

        if let Some(hit) = match_exact(&tokens, &compact, DIRECT_PII_ID_EXACT)
            .or_else(|| match_substr(&raw_lower, &compact, DIRECT_PII_ID_SUBSTR))
        {
            return (
                SecurityClass::DirectPii,
                ClassificationRule::DirectPiiIdentifier,
                Some(hit),
            );
        }
        if let Some(hit) = match_substr(&raw_lower, &compact, DIRECT_PII_CONTACT_SUBSTR) {
            return (
                SecurityClass::DirectPii,
                ClassificationRule::DirectPiiContactOrBank,
                Some(hit),
            );
        }
        if let Some(hit) = match_substr(&raw_lower, &compact, FREE_TEXT_SUBSTR) {
            return (
                SecurityClass::FreeTextDanger,
                ClassificationRule::FreeTextNarrative,
                Some(hit),
            );
        }
        if let Some(hit) = match_exact(&tokens, &compact, QUASI_DEMOGRAPHIC_EXACT)
            .or_else(|| match_substr(&raw_lower, &compact, QUASI_DEMOGRAPHIC_SUBSTR))
        {
            return (
                SecurityClass::QuasiId,
                ClassificationRule::QuasiIdentifierDemographic,
                Some(hit),
            );
        }
        if let Some(hit) = match_substr(&raw_lower, &compact, QUASI_TEMPORAL_GEO_SUBSTR) {
            return (
                SecurityClass::QuasiId,
                ClassificationRule::QuasiIdentifierTemporalOrGeo,
                Some(hit),
            );
        }
        if let Some(hit) = match_substr(&raw_lower, &compact, COMMERCIAL_SUBSTR) {
            return (
                SecurityClass::Commercial,
                ClassificationRule::CommercialPricingOrCounterparty,
                Some(hit),
            );
        }
        if let Some(hit) = match_substr(&raw_lower, &compact, STRUCTURAL_CODE_SUBSTR) {
            return (
                SecurityClass::StructuralSafe,
                ClassificationRule::StructuralCodeOrLedger,
                Some(hit),
            );
        }
        if let Some(hit) = match_exact(&tokens, &compact, STRUCTURAL_FLAG_EXACT) {
            return (
                SecurityClass::StructuralSafe,
                ClassificationRule::StructuralMetadataFlag,
                Some(hit),
            );
        }
        evaluate_fallback(entity_name, field.field_type(), policy)
    }

    fn evaluate_fallback(
        entity_name: &str,
        field_type: FieldType,
        policy: ClassificationPolicy,
    ) -> (SecurityClass, ClassificationRule, Option<String>) {
        match field_type {
            FieldType::Boolean | FieldType::Enum => (
                SecurityClass::StructuralSafe,
                ClassificationRule::StructuralMetadataFlag,
                None,
            ),
            FieldType::Date | FieldType::DateTime => (
                SecurityClass::QuasiId,
                ClassificationRule::QuasiIdentifierTemporalOrGeo,
                None,
            ),
            FieldType::Binary => (
                SecurityClass::DirectPii,
                ClassificationRule::UnknownBinaryRedacted,
                None,
            ),
            FieldType::Text | FieldType::String { .. } => {
                if policy.fail_closed_unknown_strings || is_patient_or_hr_entity(entity_name) {
                    (
                        SecurityClass::FreeTextDanger,
                        ClassificationRule::UnknownTextFailClosed,
                        None,
                    )
                } else {
                    (
                        SecurityClass::QuasiId,
                        ClassificationRule::UnknownNonTextConservative,
                        None,
                    )
                }
            }
            FieldType::Integer | FieldType::Decimal | FieldType::Guid | FieldType::Unknown => (
                SecurityClass::QuasiId,
                ClassificationRule::UnknownNonTextConservative,
                None,
            ),
        }
    }

    fn is_patient_or_hr_entity(entity_name: &str) -> bool {
        let lower = entity_name.to_lowercase();
        ["patient", "пациент", "employee", "сотрудник", "физлиц"]
            .iter()
            .any(|&needle| lower.contains(needle))
    }

    pub fn compact_alnum(input: &str) -> String {
        input.chars().filter(|c| c.is_alphanumeric()).collect()
    }

    fn split_tokens(input: &str) -> Vec<String> {
        let chars: Vec<char> = input.chars().collect();
        let mut out = Vec::new();
        let mut current = String::new();
        for (idx, &ch) in chars.iter().enumerate() {
            if !ch.is_alphanumeric() {
                if !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                }
                continue;
            }
            let prev = idx.checked_sub(1).and_then(|i| chars.get(i).copied());
            let next = chars.get(idx + 1).copied();
            let camel_break = prev.is_some_and(char::is_lowercase) && ch.is_uppercase();
            let acronym_break = prev.is_some_and(char::is_uppercase)
                && ch.is_uppercase()
                && next.is_some_and(char::is_lowercase);
            if (camel_break || acronym_break) && !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            for lc in ch.to_lowercase() {
                current.push(lc);
            }
        }
        if !current.is_empty() {
            out.push(current);
        }
        out
    }

    fn match_exact(tokens: &[String], compact: &str, needles: &[&str]) -> Option<String> {
        for needle in needles {
            let needle_compact = compact_alnum(needle);
            if compact == needle_compact || tokens.iter().any(|t| t == needle) {
                return Some((*needle).to_owned());
            }
        }
        None
    }

    fn match_substr(raw_lower: &str, compact: &str, needles: &[&str]) -> Option<String> {
        for needle in needles {
            let needle_compact = compact_alnum(needle);
            if raw_lower.contains(needle) || compact.contains(&needle_compact) {
                return Some((*needle).to_owned());
            }
        }
        None
    }
}

fn to_pascal_case(needle: &str) -> String {
    let mut out = String::new();
    for part in needle.split('_') {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            for uc in first.to_uppercase() {
                out.push(uc);
            }
            out.push_str(chars.as_str());
        }
    }
    out
}

fn assert_matches_oracle(
    entity_name: &str,
    field_name: &str,
    field_type: FieldType,
    policy: ClassificationPolicy,
) {
    let field = FieldDescriptor::new(field_name, field_type, true).expect("valid descriptor");
    let actual = classify_field(entity_name, &field, policy);
    let expected = oracle_reference::classify_field(entity_name, &field, policy);
    assert_eq!(
        actual, expected,
        "mismatch on entity={entity_name:?} field={field_name:?} type={field_type:?} policy={policy:?}"
    );
    assert_eq!(
        format!("{actual:?}"),
        format!("{expected:?}"),
        "Debug mismatch on entity={entity_name:?} field={field_name:?}"
    );
}

#[test]
fn compiled_matcher_matches_oracle_across_all_lexicons_and_forms() {
    let policy = ClassificationPolicy::standard();
    for lexicon in oracle_reference::ALL_LEXICONS {
        for &needle in *lexicon {
            let pascal = to_pascal_case(needle);
            let upper = needle.to_uppercase();
            let forms = [
                needle.to_owned(),
                pascal.clone(),
                upper.clone(),
                format!("prefix_{needle}_suffix"),
                format!("{needle}-value"),
                format!("field {needle} v2"),
                format!("Поле{pascal}Значение"),
                format!("Document_ПриемПациента_{pascal}_Доп"),
                format!("mis_fhir_observation_{needle}_raw"),
                format!("dbo_t_{upper}_col_v2"),
            ];
            for form in &forms {
                assert_matches_oracle(
                    "Catalog_General",
                    form,
                    FieldType::String { max_len: Some(128) },
                    policy,
                );
            }
        }
    }
}

#[test]
fn compiled_matcher_matches_oracle_on_conflicts_precedence_and_edge_cases() {
    let conflict_fields = [
        // DirectPii + Commercial / FreeText / Structural
        "ИННКонтрагента",
        "price_passport",
        "salary_phone",
        "sum_snils",
        "комментарий_телефон",
        "icd10_patient_name",
        // Exact + Substr of the same tier
        "паспорт",
        "серияпаспорта",
        "снилс",
        "фио",
        "passport",
        "snils",
        "пол_возраст",
        "sex_gender",
        // Reverse lexicon order for multiple Exact tokens
        "fio_inn",
        "inn_fio",
        "taxpayer_oms_snils_инн",
        "инн_snils_oms_taxpayer",
        "vat_code_код",
        "код_code_vat",
        "sex_пол",
        "пол_sex",
        // Reverse lexicon order for multiple Substr tokens
        "адрес_телефон",
        "телефон_адрес",
        "note_notes",
        "notes_note",
        "note_clinical_note_notes",
        "мкб_мкб10",
        "мкб10_мкб",
        "icd_10",
        "icd10",
        "icd__10",
        "amount_price",
        "price_amount",
        // Cross-tier Exact vs Substr priority traps
        "sex_phone",
        "пол_комментарий",
        "код_цена",
        "id_uom",
        "status_price",
        // Exact needle with underscore (`ref_key`) must NOT match as token `refkey`
        "ref_key",
        "Ref_Key",
        "RefKey",
        "refkey",
        "other_ref_key",
        "other_refkey",
        "OtherRefKey",
        // Acronym CamelCase boundaries
        "HTTPServerID",
        "XMLParserFIO",
        "ODataINNNumber",
        "СНИЛСКлиента",
        // Unicode, punctuation-only, digits, and very long names
        "Σ_unknown",
        "fieldΣ",
        "ΟΣ",
        "İ_code",
        "İnn",
        "İD",
        "straße_note",
        "GROẞ",
        "---",
        "___",
        "...",
        "12345",
        "unmatched_column_alpha_beta_gamma",
        "НеизвестноеПолеБезКлючевыхСлов",
    ];
    let long_unmatched = "x_unmatched_segment_".repeat(30);
    let long_tail_hit = format!("{}phone", "x_unmatched_segment_".repeat(25));

    let policies = [
        ClassificationPolicy::standard(),
        ClassificationPolicy::high_compliance(),
        ClassificationPolicy {
            protect_commercial: false,
            strict_drop_free_text: false,
            fail_closed_unknown_strings: false,
        },
    ];
    let entities = [
        "Catalog_Nomenclature",
        "PatientRecords",
        "Справочник_Пациенты",
        "hr_employee_card",
        "Регистр_Сотрудники",
        "ФизЛица",
    ];
    let field_types = [
        FieldType::Boolean,
        FieldType::Enum,
        FieldType::Date,
        FieldType::DateTime,
        FieldType::Binary,
        FieldType::Text,
        FieldType::String { max_len: Some(64) },
        FieldType::String { max_len: None },
        FieldType::Integer,
        FieldType::Decimal,
        FieldType::Guid,
        FieldType::Unknown,
    ];

    for policy in policies {
        for name in conflict_fields
            .iter()
            .copied()
            .chain([long_unmatched.as_str(), long_tail_hit.as_str()])
        {
            assert_matches_oracle(
                "Catalog_Контрагенты",
                name,
                FieldType::String { max_len: Some(64) },
                policy,
            );
        }
        for entity in entities {
            for field_type in field_types {
                assert_matches_oracle(entity, "unmatched_custom_attr_42", field_type, policy);
                assert_matches_oracle(entity, "НеизвестныйРеквизит42", field_type, policy);
            }
        }
    }
}

#[test]
fn stress_classifies_five_thousand_mixed_schema_fields_with_oracle_parity() {
    let field_templates = [
        ("unmatched_col", FieldType::String { max_len: Some(64) }),
        ("ДопРеквизитУчета", FieldType::String { max_len: Some(128) }),
        ("metric_bucket_v", FieldType::Integer),
        ("ИННКонтрагента", FieldType::String { max_len: Some(12) }),
        ("patient_name_ext", FieldType::String { max_len: Some(120) }),
        ("КомментарийОператора", FieldType::Text),
        ("ДатаДокумента", FieldType::DateTime),
        ("СуммаДокумента", FieldType::Decimal),
        ("icd_10_primary", FieldType::String { max_len: Some(16) }),
        ("Ref_Key", FieldType::Guid),
    ];
    let sources = [
        ("Document_Реализация", SchemaSource::OneCOData),
        ("mis_fhir_observation", SchemaSource::MisFhir),
        ("sql_ledger_fact", SchemaSource::SqlInformationSchema),
    ];

    let mut entities = Vec::with_capacity(50);
    for entity_idx in 0usize..50 {
        let (prefix, source) = sources[entity_idx % sources.len()];
        let mut fields = Vec::with_capacity(100);
        for field_idx in 0usize..100 {
            let (base, field_type) =
                field_templates[(entity_idx + field_idx) % field_templates.len()];
            let name = if base == "Ref_Key" && field_idx.is_multiple_of(2) {
                base.to_owned()
            } else {
                format!("{base}_{entity_idx}_{field_idx}")
            };
            fields.push(
                FieldDescriptor::new(name, field_type, field_idx.is_multiple_of(3)).unwrap(),
            );
        }
        entities.push(EntitySchema {
            name: format!("{prefix}_{entity_idx}"),
            source,
            fields,
        });
    }

    let policy = ClassificationPolicy::standard();
    let report = classify_schema(&entities, policy);
    assert_eq!(report.entity_count, 50);
    assert_eq!(report.field_count, 5_000);
    assert_eq!(report.classifications.len(), 5_000);
    let total_counted: usize = report.counts_by_class.values().sum();
    assert_eq!(total_counted, 5_000);

    let mut actual_iter = report.classifications.iter().enumerate();
    for entity in &entities {
        for field in &entity.fields {
            let (idx, actual) = actual_iter.next().expect("classification entry");
            let expected = oracle_reference::evaluate(&entity.name, field, policy);
            assert_eq!(
                (actual.class, actual.rule, actual.matched_token.clone()),
                expected,
                "stress parity mismatch at index {idx} ({}.{})",
                entity.name,
                field.name()
            );
        }
    }
    assert!(actual_iter.next().is_none());
}

fn maximal_overlap_fusion(left: &str, right: &str) -> Option<String> {
    if left == right {
        return None;
    }
    let left_chars: Vec<char> = left.chars().collect();
    let right_chars: Vec<char> = right.chars().collect();
    let max_overlap = left_chars.len().min(right_chars.len()).saturating_sub(1);
    for overlap in (1..=max_overlap).rev() {
        let start = left_chars.len().saturating_sub(overlap);
        let left_tail = left_chars.get(start..)?;
        let right_head = right_chars.get(..overlap)?;
        if left_tail == right_head {
            let mut fused = String::from(left);
            for &ch in right_chars.get(overlap..)? {
                fused.push(ch);
            }
            return Some(fused);
        }
    }
    None
}

fn is_nested_needle(short: &str, long: &str) -> bool {
    if short == long {
        return false;
    }
    let short_compact = oracle_reference::compact_alnum(short);
    let long_compact = oracle_reference::compact_alnum(long);
    long.contains(short) || long_compact.contains(&short_compact)
}

#[test]
fn cartesian_product_of_conflicting_tier_pairs_matches_main_oracle() {
    let representatives: &[&str] = &[
        // Tier 0: DirectPiiIdExact
        "инн",
        "фио",
        "inn",
        "passport",
        // Tier 1: DirectPiiIdSubstr
        "паспорт",
        "снилс",
        "patient_name",
        "физлицо",
        // Tier 2: DirectPiiContactSubstr (including е/ё variants)
        "телефон",
        "phone",
        "email",
        "расчетныйсчет",
        "расчётныйсчёт",
        // Tier 3: FreeTextSubstr
        "комментар",
        "clinical_note",
        "notes",
        "note",
        // Tier 4: QuasiDemographicExact
        "пол",
        "sex",
        // Tier 5: QuasiDemographicSubstr
        "датарождения",
        "birth_date",
        "возраст",
        "age",
        // Tier 6: QuasiTemporalGeoSubstr
        "город",
        "city",
        "zip_code",
        "датадокумента",
        // Tier 7: CommercialSubstr
        "цена",
        "контрагент",
        "price",
        "amount",
        // Tier 8: StructuralCodeSubstr
        "счетдт",
        "мкб10",
        "мкб",
        "icd_10",
        "uom",
        // Tier 9: StructuralFlagExact
        "код",
        "code",
        "ref_key",
        "id",
        "счет",
    ];
    let policy = ClassificationPolicy::standard();
    let field_type = FieldType::String { max_len: Some(128) };

    for &left in representatives {
        let left_pascal = to_pascal_case(left);
        let left_upper = left.to_uppercase();
        for &right in representatives {
            let right_pascal = to_pascal_case(right);
            let forms = [
                format!("{left}_{right}"),
                format!("{left}{right}"),
                format!("{left_pascal}{right_pascal}"),
                format!("{left_upper}-{right}"),
            ];
            for name in &forms {
                assert_matches_oracle("Catalog_Контрагенты", name, field_type, policy);
            }
        }
    }

    // Cross every single needle from all 10 lexicons against a representative of every tier.
    let one_per_tier: [&str; 10] = [
        "inn",
        "snils",
        "phone",
        "comment",
        "sex",
        "age",
        "city",
        "price",
        "icd_10",
        "ref_key",
    ];
    for lexicon in oracle_reference::ALL_LEXICONS {
        for &needle in *lexicon {
            for other in one_per_tier {
                assert_matches_oracle(
                    "mis_encounters",
                    &format!("{needle}_{other}"),
                    field_type,
                    policy,
                );
                assert_matches_oracle(
                    "mis_encounters",
                    &format!("{other}_{needle}"),
                    field_type,
                    policy,
                );
            }
        }
    }
}

#[test]
fn all_overlapping_nested_bilingual_and_yo_conflicts_match_main_oracle() {
    let all_needles: Vec<&str> = oracle_reference::ALL_LEXICONS
        .iter()
        .flat_map(|lex| lex.iter().copied())
        .collect();
    let policy = ClassificationPolicy::standard();
    let field_type = FieldType::String { max_len: Some(128) };

    let mut overlap_count = 0usize;
    let mut nested_count = 0usize;
    for &left in &all_needles {
        for &right in &all_needles {
            if let Some(fused) = maximal_overlap_fusion(left, right) {
                overlap_count += 1;
                assert_matches_oracle("Catalog_Overlap", &fused, field_type, policy);
                assert_matches_oracle(
                    "Catalog_Overlap",
                    &fused.to_uppercase(),
                    field_type,
                    policy,
                );
                assert_matches_oracle(
                    "Catalog_Overlap",
                    &format!("pre_{fused}_post"),
                    field_type,
                    policy,
                );
            }
            if is_nested_needle(left, right) {
                nested_count += 1;
                let nested_forms = [
                    format!("{left}_{right}"),
                    format!("{right}_{left}"),
                    format!("{left}{right}"),
                    format!("{right}{left}"),
                    format!("{}{}", to_pascal_case(left), to_pascal_case(right)),
                ];
                for name in &nested_forms {
                    assert_matches_oracle("Catalog_Nested", name, field_type, policy);
                }
            }
        }
    }
    assert!(overlap_count > 500, "expected >500 overlap pairs, got {overlap_count}");
    assert!(nested_count > 30, "expected >30 nested pairs, got {nested_count}");

    let bilingual_and_yo = [
        "inn_password_email_phone_id",
        "id_phone_email_password_inn",
        "password_email_phone_id",
        "email_phone_id",
        "phone_email_id",
        "фио_телефон_комментарий_возраст_город_цена_мкб10_код",
        "код_мкб10_цена_город_возраст_комментарий_телефон_фио",
        "id_vat_doc_type_amount_city_position_sex_note_contact_info_физлицо_инн",
        "ИНН_Password_Email_Телефон_ID",
        "ПолеФиоPhoneКомментарийAgeCityPriceIcd10Code",
        "телефономерудостовер",
        "полисомснилс",
        "физлицотчество",
        "СчетДт_РасчетныйСчет",
        "РасчетныйСчет_СчетДт",
        "Счёт_РасчётныйСчёт",
        "РасчётныйСчёт_РасчетныйСчет",
        "РасчетныйСчет_РасчётныйСчёт",
        "расчетныйсчет",
        "расчётныйсчёт",
        "РасчетныйСчет",
        "РасчётныйСчёт",
        "РАСЧЕТНЫЙСЧЕТ",
        "РАСЧЁТНЫЙСЧЁТ",
        "РасчётныйСчет",
        "РасчетныйСчёт",
        "расчётный_счёт",
        "расчетный_счет",
        "счёт",
        "Счёт",
        "СЧЁТ",
        "счет",
        "Счет",
        "СЧЕТ",
        "счётдт",
        "СчётДт",
        "проведён",
        "Проведён",
        "проведен",
        "Проведен",
        "i_n_n",
        "p_o_l",
        "r_e_f_k_e_y",
        "р_а_с_ч_е_т_н_ы_й_с_ч_е_т",
        "р_а_с_ч_ё_т_н_ы_й_с_ч_ё_т",
        "ё_инн",
        "Ё_ИНН",
        "е_инн",
        "Е_ИНН",
    ];
    let policies = [
        ClassificationPolicy::standard(),
        ClassificationPolicy::high_compliance(),
        ClassificationPolicy {
            protect_commercial: false,
            strict_drop_free_text: false,
            fail_closed_unknown_strings: false,
        },
    ];
    for p in policies {
        for name in bilingual_and_yo {
            assert_matches_oracle("Document_Реализация", name, field_type, p);
        }
    }

    // Explicit sanity assertions locking down key conflict winners.
    let classify = |name: &str| {
        let f = FieldDescriptor::new(name, field_type, true).expect("valid");
        classify_field("Document_Реализация", &f, policy)
    };
    let hit = classify("inn_password_email_phone_id");
    assert_eq!(hit.class, SecurityClass::DirectPii);
    assert_eq!(hit.rule, ClassificationRule::DirectPiiIdentifier);
    assert_eq!(hit.matched_token.as_deref(), Some("inn"));

    let hit = classify("password_email_phone_id");
    assert_eq!(hit.class, SecurityClass::DirectPii);
    assert_eq!(hit.rule, ClassificationRule::DirectPiiContactOrBank);
    assert_eq!(hit.matched_token.as_deref(), Some("phone"));

    let hit = classify("телефономерудостовер");
    assert_eq!(hit.rule, ClassificationRule::DirectPiiIdentifier);
    assert_eq!(hit.matched_token.as_deref(), Some("номерудостовер"));

    let hit = classify("полисомснилс");
    assert_eq!(hit.rule, ClassificationRule::DirectPiiIdentifier);
    assert_eq!(hit.matched_token.as_deref(), Some("снилс"));

    let hit = classify("РасчётныйСчёт_РасчетныйСчет");
    assert_eq!(hit.rule, ClassificationRule::DirectPiiContactOrBank);
    assert_eq!(hit.matched_token.as_deref(), Some("расчетныйсчет"));

    let hit = classify("РасчётныйСчёт");
    assert_eq!(hit.rule, ClassificationRule::DirectPiiContactOrBank);
    assert_eq!(hit.matched_token.as_deref(), Some("расчётныйсчёт"));

    let hit = classify("СчётДт");
    assert_eq!(hit.class, SecurityClass::FreeTextDanger);
    assert_eq!(hit.rule, ClassificationRule::UnknownTextFailClosed);
    assert_eq!(hit.matched_token, None);
}

//! Deterministic token-matching rules implementing the 5-tier lattice precedence:
//! `DirectPii > FreeTextDanger > QuasiId > Commercial > StructuralSafe`.
#[path = "matcher.rs"]
mod matcher;

use crate::domain::schema::lexicon::{
    COMMERCIAL_SUBSTR, DIRECT_PII_CONTACT_SUBSTR, DIRECT_PII_ID_EXACT, DIRECT_PII_ID_SUBSTR,
    FREE_TEXT_SUBSTR, QUASI_DEMOGRAPHIC_EXACT, QUASI_DEMOGRAPHIC_SUBSTR, QUASI_TEMPORAL_GEO_SUBSTR,
    STRUCTURAL_CODE_SUBSTR, STRUCTURAL_FLAG_EXACT,
};
use crate::domain::schema::{
    ClassificationPolicy, ClassificationRule, FieldDescriptor, FieldType, SecurityClass,
};
use matcher::CompiledMatcher;
use std::borrow::Cow;
use std::sync::LazyLock;

/// Lattice-ordered matching tier preserving the exact 10-step sequential rule precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RuleTier {
    DirectPiiIdExact,
    DirectPiiIdSubstr,
    DirectPiiContactSubstr,
    FreeTextSubstr,
    QuasiDemographicExact,
    QuasiDemographicSubstr,
    QuasiTemporalGeoSubstr,
    CommercialSubstr,
    StructuralCodeSubstr,
    StructuralFlagExact,
}

const EXACT_TIERS: &[(RuleTier, &[&str])] = &[
    (RuleTier::DirectPiiIdExact, DIRECT_PII_ID_EXACT),
    (RuleTier::QuasiDemographicExact, QUASI_DEMOGRAPHIC_EXACT),
    (RuleTier::StructuralFlagExact, STRUCTURAL_FLAG_EXACT),
];

const SUBSTR_TIERS: &[(RuleTier, &[&str])] = &[
    (RuleTier::DirectPiiIdSubstr, DIRECT_PII_ID_SUBSTR),
    (RuleTier::DirectPiiContactSubstr, DIRECT_PII_CONTACT_SUBSTR),
    (RuleTier::FreeTextSubstr, FREE_TEXT_SUBSTR),
    (RuleTier::QuasiDemographicSubstr, QUASI_DEMOGRAPHIC_SUBSTR),
    (RuleTier::QuasiTemporalGeoSubstr, QUASI_TEMPORAL_GEO_SUBSTR),
    (RuleTier::CommercialSubstr, COMMERCIAL_SUBSTR),
    (RuleTier::StructuralCodeSubstr, STRUCTURAL_CODE_SUBSTR),
];

const PATIENT_OR_HR_ENTITIES: &[&str] = &["patient", "пациент", "employee", "сотрудник", "физлиц"];

static COMPILED_MATCHER: LazyLock<CompiledMatcher> =
    LazyLock::new(|| CompiledMatcher::compile(EXACT_TIERS, SUBSTR_TIERS));

pub(super) fn evaluate(
    entity_name: &str,
    field: &FieldDescriptor,
    policy: ClassificationPolicy,
) -> (SecurityClass, ClassificationRule, Option<String>) {
    if let Some(hit) = COMPILED_MATCHER.find_best(field.name()) {
        let (class, rule) = tier_outcome(hit.tier);
        return (class, rule, Some(hit.needle.to_owned()));
    }
    evaluate_fallback(entity_name, field.field_type(), policy)
}

const fn tier_outcome(tier: RuleTier) -> (SecurityClass, ClassificationRule) {
    match tier {
        RuleTier::DirectPiiIdExact | RuleTier::DirectPiiIdSubstr => (
            SecurityClass::DirectPii,
            ClassificationRule::DirectPiiIdentifier,
        ),
        RuleTier::DirectPiiContactSubstr => (
            SecurityClass::DirectPii,
            ClassificationRule::DirectPiiContactOrBank,
        ),
        RuleTier::FreeTextSubstr => (
            SecurityClass::FreeTextDanger,
            ClassificationRule::FreeTextNarrative,
        ),
        RuleTier::QuasiDemographicExact | RuleTier::QuasiDemographicSubstr => (
            SecurityClass::QuasiId,
            ClassificationRule::QuasiIdentifierDemographic,
        ),
        RuleTier::QuasiTemporalGeoSubstr => (
            SecurityClass::QuasiId,
            ClassificationRule::QuasiIdentifierTemporalOrGeo,
        ),
        RuleTier::CommercialSubstr => (
            SecurityClass::Commercial,
            ClassificationRule::CommercialPricingOrCounterparty,
        ),
        RuleTier::StructuralCodeSubstr => (
            SecurityClass::StructuralSafe,
            ClassificationRule::StructuralCodeOrLedger,
        ),
        RuleTier::StructuralFlagExact => (
            SecurityClass::StructuralSafe,
            ClassificationRule::StructuralMetadataFlag,
        ),
    }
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
    let lower = to_lowercase_cow(entity_name);
    PATIENT_OR_HR_ENTITIES
        .iter()
        .any(|&needle| lower.contains(needle))
}

fn to_lowercase_cow(input: &str) -> Cow<'_, str> {
    if input
        .bytes()
        .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
    {
        Cow::Borrowed(input)
    } else {
        Cow::Owned(input.to_lowercase())
    }
}

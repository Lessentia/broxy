//! Deterministic token-matching rules implementing the 5-tier lattice precedence:
//! `DirectPii > FreeTextDanger > QuasiId > Commercial > StructuralSafe`.
use crate::domain::schema::lexicon;
use crate::domain::schema::{
    ClassificationPolicy, ClassificationRule, FieldDescriptor, FieldType, SecurityClass,
};
use std::sync::LazyLock;

// Only the fixed lexicon is retained. Field names stay local to evaluate.
struct Form {
    compact: String,
    bytes: u64,
}

impl Form {
    fn new(input: &str) -> Self {
        let compact = compact_alnum(input);
        let bytes = compact
            .bytes()
            .fold(0u64, |seen, b| seen | (1u64 << (b % 64)));
        Self { compact, bytes }
    }
}

type Patterns = Vec<(&'static str, Form)>;

fn prepare(needles: &'static [&'static str]) -> Patterns {
    needles.iter().map(|&raw| (raw, Form::new(raw))).collect()
}

static DIRECT_PII_ID_EXACT: LazyLock<Patterns> =
    LazyLock::new(|| prepare(lexicon::DIRECT_PII_ID_EXACT));
static DIRECT_PII_ID_SUBSTR: LazyLock<Patterns> =
    LazyLock::new(|| prepare(lexicon::DIRECT_PII_ID_SUBSTR));
static DIRECT_PII_CONTACT_SUBSTR: LazyLock<Patterns> =
    LazyLock::new(|| prepare(lexicon::DIRECT_PII_CONTACT_SUBSTR));
static FREE_TEXT_SUBSTR: LazyLock<Patterns> = LazyLock::new(|| prepare(lexicon::FREE_TEXT_SUBSTR));
static QUASI_DEMOGRAPHIC_EXACT: LazyLock<Patterns> =
    LazyLock::new(|| prepare(lexicon::QUASI_DEMOGRAPHIC_EXACT));
static QUASI_DEMOGRAPHIC_SUBSTR: LazyLock<Patterns> =
    LazyLock::new(|| prepare(lexicon::QUASI_DEMOGRAPHIC_SUBSTR));
static QUASI_TEMPORAL_GEO_SUBSTR: LazyLock<Patterns> =
    LazyLock::new(|| prepare(lexicon::QUASI_TEMPORAL_GEO_SUBSTR));
static COMMERCIAL_SUBSTR: LazyLock<Patterns> =
    LazyLock::new(|| prepare(lexicon::COMMERCIAL_SUBSTR));
static STRUCTURAL_CODE_SUBSTR: LazyLock<Patterns> =
    LazyLock::new(|| prepare(lexicon::STRUCTURAL_CODE_SUBSTR));
static STRUCTURAL_FLAG_EXACT: LazyLock<Patterns> =
    LazyLock::new(|| prepare(lexicon::STRUCTURAL_FLAG_EXACT));

pub(super) fn evaluate(
    entity_name: &str,
    field: &FieldDescriptor,
    policy: ClassificationPolicy,
) -> (SecurityClass, ClassificationRule, Option<String>) {
    let name = Form::new(&field.name().to_lowercase());
    let tokens = split_tokens(field.name());

    if let Some(hit) = match_exact(&tokens, &name, &DIRECT_PII_ID_EXACT)
        .or_else(|| match_substr(&name, &DIRECT_PII_ID_SUBSTR))
    {
        return (
            SecurityClass::DirectPii,
            ClassificationRule::DirectPiiIdentifier,
            Some(hit),
        );
    }
    if let Some(hit) = match_substr(&name, &DIRECT_PII_CONTACT_SUBSTR) {
        return (
            SecurityClass::DirectPii,
            ClassificationRule::DirectPiiContactOrBank,
            Some(hit),
        );
    }
    if let Some(hit) = match_substr(&name, &FREE_TEXT_SUBSTR) {
        return (
            SecurityClass::FreeTextDanger,
            ClassificationRule::FreeTextNarrative,
            Some(hit),
        );
    }
    if let Some(hit) = match_exact(&tokens, &name, &QUASI_DEMOGRAPHIC_EXACT)
        .or_else(|| match_substr(&name, &QUASI_DEMOGRAPHIC_SUBSTR))
    {
        return (
            SecurityClass::QuasiId,
            ClassificationRule::QuasiIdentifierDemographic,
            Some(hit),
        );
    }
    if let Some(hit) = match_substr(&name, &QUASI_TEMPORAL_GEO_SUBSTR) {
        return (
            SecurityClass::QuasiId,
            ClassificationRule::QuasiIdentifierTemporalOrGeo,
            Some(hit),
        );
    }
    if let Some(hit) = match_substr(&name, &COMMERCIAL_SUBSTR) {
        return (
            SecurityClass::Commercial,
            ClassificationRule::CommercialPricingOrCounterparty,
            Some(hit),
        );
    }
    if let Some(hit) = match_substr(&name, &STRUCTURAL_CODE_SUBSTR) {
        return (
            SecurityClass::StructuralSafe,
            ClassificationRule::StructuralCodeOrLedger,
            Some(hit),
        );
    }
    if let Some(hit) = match_exact(&tokens, &name, &STRUCTURAL_FLAG_EXACT) {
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
        .any(|needle| lower.contains(needle))
}

fn compact_alnum(input: &str) -> String {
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

fn match_exact(tokens: &[String], name: &Form, patterns: &[(&str, Form)]) -> Option<String> {
    for (raw, pattern) in patterns {
        if name.compact == pattern.compact || tokens.iter().any(|t| t == raw) {
            return Some((*raw).to_owned());
        }
    }
    None
}

fn match_substr(name: &Form, patterns: &[(&str, Form)]) -> Option<String> {
    // Filtering both strings to alphanumerics preserves every raw substring
    // match. Keep lexicon order and return the original spelling for ties.
    for (raw, pattern) in patterns {
        // A missing byte rules out a match. Collisions still require contains.
        if pattern.bytes & !name.bytes == 0 && name.compact.contains(&pattern.compact) {
            return Some((*raw).to_owned());
        }
    }
    None
}

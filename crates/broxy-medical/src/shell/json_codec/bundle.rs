use super::{MedicalError, TimelineAnchor, Value};
use std::collections::BTreeMap;

fn resource(entry: &Value) -> &Value {
    entry.get("resource").unwrap_or(entry)
}

fn is_patient(entry: &Value) -> bool {
    resource(entry).get("resourceType").and_then(Value::as_str) == Some("Patient")
}

fn patient_aliases(entry: &Value) -> impl Iterator<Item = String> {
    let id = resource(entry)
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let url = entry
        .get("fullUrl")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    [id.map(|s| format!("Patient/{s}")), url.map(str::to_owned)]
        .into_iter()
        .flatten()
}

/// Resolve references before scrubbing removes both IDs and subjects.
pub(super) fn entry_anchors(
    entries: &[Value],
    anchor: TimelineAnchor,
) -> Result<Vec<TimelineAnchor>, MedicalError> {
    let mut aliases = BTreeMap::new();
    let mut count = 0_u64;
    for entry in entries.iter().filter(|e| is_patient(e)) {
        count += 1;
        for key in patient_aliases(entry) {
            let index = aliases.entry(key).or_insert(Some(count));
            if *index != Some(count) {
                *index = None;
            }
        }
    }
    if count < 2 {
        return Ok(vec![anchor; entries.len()]);
    }
    let mut patient = 0_u64;
    let mut result = Vec::with_capacity(entries.len());
    for entry in entries {
        let index = if is_patient(entry) {
            patient += 1;
            patient
        } else if let Some(reference) = resource(entry).pointer("/subject/reference") {
            reference
                .as_str()
                .and_then(|key| aliases.get(key).copied().flatten())
                .ok_or_else(|| {
                    MedicalError::InvalidJson("unresolved or ambiguous bundle subject".into())
                })?
        } else {
            // Keep the existing grouping for entries without a subject reference.
            patient.max(1)
        };
        result.push(anchor.derive_sub_episode(index));
    }
    Ok(result)
}

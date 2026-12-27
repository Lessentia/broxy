use super::{LabObservation, Map, MedicalError, ReferenceRange, Value, parse_any_date};

pub(super) fn locate_observation_array(root: &Value) -> Option<&[Value]> {
    if let Some(arr) = root.as_array() {
        return Some(arr.as_slice());
    }
    let obj = root.as_object()?;
    for key in ["observations", "анализы", "РезультатыАнализов", "entry"] {
        if let Some(arr) = obj.get(key).and_then(Value::as_array) {
            return Some(arr.as_slice());
        }
    }
    None
}

pub(super) fn parse_single_observation(raw: &Value) -> Result<LabObservation, MedicalError> {
    let item = raw.get("resource").unwrap_or(raw);
    let obj = item.as_object().ok_or_else(|| {
        MedicalError::InvalidLabValue("observation must be JSON object".to_string())
    })?;
    let code = extract_code(obj)
        .ok_or_else(|| MedicalError::InvalidLabValue("missing analyte code/name".to_string()))?;
    let (value, fhir_unit) = extract_value_and_unit(obj).ok_or_else(|| {
        MedicalError::InvalidLabValue(format!("missing numeric value for {code}"))
    })?;
    let unit = extract_first_str(obj, &["unit", "единица", "ЕдиницаИзмерения"])
        .map(str::to_string)
        .or(fhir_unit)
        .unwrap_or_default();
    let raw_date = extract_first_str(
        obj,
        &["date", "дата", "ДатаАнализа", "effectiveDateTime", "issued"],
    )
    .ok_or_else(|| MedicalError::InvalidLabValue(format!("missing date for {code}")))?;
    let date = parse_any_date(raw_date)?;
    let reference = extract_reference(obj);

    Ok(LabObservation {
        code,
        unit,
        date,
        value,
        reference,
    })
}

fn extract_code(obj: &Map<String, Value>) -> Option<String> {
    if let Some(s) = extract_first_str(
        obj,
        &["code", "analyte", "показатель", "Наименование", "name"],
    ) {
        return Some(s.to_string());
    }
    let coding = obj.get("code")?.get("coding")?.as_array()?.first()?;
    coding
        .get("display")
        .or_else(|| coding.get("code"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn extract_value_and_unit(obj: &Map<String, Value>) -> Option<(f64, Option<String>)> {
    if let Some(vq) = obj.get("valueQuantity").and_then(Value::as_object) {
        let num = vq.get("value").and_then(Value::as_f64)?;
        let unit = vq.get("unit").and_then(Value::as_str).map(str::to_string);
        return Some((num, unit));
    }
    for key in ["value", "значение", "Значение", "result"] {
        if let Some(num) = obj.get(key).and_then(Value::as_f64) {
            return Some((num, None));
        }
    }
    None
}

fn extract_reference(obj: &Map<String, Value>) -> ReferenceRange {
    if let Some(arr) = obj.get("referenceRange").and_then(Value::as_array)
        && let Some(first) = arr.first().and_then(Value::as_object)
    {
        return ReferenceRange {
            low: first
                .get("low")
                .and_then(|v| v.get("value"))
                .and_then(Value::as_f64),
            high: first
                .get("high")
                .and_then(|v| v.get("value"))
                .and_then(Value::as_f64),
            critical_low: None,
            critical_high: None,
        };
    }
    ReferenceRange {
        low: obj
            .get("ref_low")
            .or_else(|| obj.get("норма_мин"))
            .and_then(Value::as_f64),
        high: obj
            .get("ref_high")
            .or_else(|| obj.get("норма_макс"))
            .and_then(Value::as_f64),
        critical_low: obj.get("crit_low").and_then(Value::as_f64),
        critical_high: obj.get("crit_high").and_then(Value::as_f64),
    }
}

fn extract_first_str<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for &key in keys {
        if let Some(s) = obj.get(key).and_then(Value::as_str) {
            return Some(s);
        }
    }
    None
}

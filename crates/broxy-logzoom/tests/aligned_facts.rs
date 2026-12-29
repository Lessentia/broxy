//! Padded CLI columns must obey the same record boundaries as compact pairs.
use broxy_logzoom::{FactKey, FactQuery, FieldName, LogStore, facts_from_view_page};
use broxy_vault::{RefHandle, RefKind};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn read(raw: &str, names: &[&str]) -> Result<String> {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
    let reference = handle.as_str().to_owned();
    store.ingest_at(handle, raw, &Default::default(), 1);
    let fields = names
        .iter()
        .copied()
        .map(FieldName::try_from)
        .collect::<std::result::Result<_, _>>()?;
    let query = FactQuery::try_new(
        FactKey::try_from("build-17")?,
        fields,
        None,
        None,
        None,
        None,
    )?;
    let page = store.facts_at("log_cafe", &query, 2)?;
    let wire = store.view_at("log_cafe", query.daemon_view()?, 3)?;
    assert_eq!(page, facts_from_view_page(&reference, &query, &wire)?);
    let mut text = page.text;
    if let Some(note) = page.truncation_notice {
        text.push_str(&note);
    }
    Ok(text)
}

#[test]
fn new_owner_in_second_column_stops_continuations() -> Result {
    let raw = "job : build-17\n  status : ok  job : b18\n  passed : 999\n";
    let text = read(raw, &["passed"])?;
    assert!(
        text.contains("missing fields: #1") && !text.contains("999"),
        "{text}"
    );
    Ok(())
}

#[test]
fn padded_owner_after_another_field_is_a_conflict() -> Result {
    for raw in [
        "job : build-17  status : ok  order : b18",
        "job=build-17 status=  job : b18",
        "job=build-17 status =  job : b18",
        "job=build-17 summary: job : b18",
        "job=build-17 status: ok\torder\t:\tb18",
    ] {
        let text = read(raw, &["status"])?;
        assert!(text.contains("[conflicting id]"), "{raw} -> {text}");
    }
    Ok(())
}

#[test]
fn adjacent_measurements_are_distinct_columns() -> Result {
    let text = read(
        "job : build-17\n  passed : 37  failed : 2\n",
        &["passed", "failed"],
    )?;
    assert!(
        text.contains("passed=37 (@2)") && text.contains("failed=2 (@2)"),
        "{text}"
    );
    Ok(())
}

#[test]
fn prose_and_non_separators_do_not_create_columns() -> Result {
    for tail in [
        "the count : 45",
        "message: the count : 45",
        "message: count : 45",
        "status : ok count :/path",
        "status : ok count :: name",
        "status : ok count :45",
    ] {
        let text = read(&format!("job=build-17 {tail}"), &["count"])?;
        assert!(text.contains("missing fields: #1"), "{tail} -> {text}");
    }
    Ok(())
}

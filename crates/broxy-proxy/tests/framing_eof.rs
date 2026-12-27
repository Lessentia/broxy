use broxy_proxy::ProxyError;
use broxy_proxy::domain::mixed_json::{JsonFrame, json_frame};

#[test]
fn unfinished_outer_log_still_yields_later_complete_documents_at_eof() -> Result<(), ProxyError> {
    let input = format!(
        "Журнал {} [broken] {{\"status\":\"ok\"}}",
        "[x ".repeat(512)
    );
    assert!(matches!(
        json_frame(&input, false)?,
        JsonFrame::Pending(start) if start == "Журнал ".len()
    ));
    assert!(matches!(
        json_frame(&input, true)?,
        JsonFrame::Complete(range) if range == (input.len() - r#"{"status":"ok"}"#.len()..input.len())
    ));
    Ok(())
}

#[test]
fn unfinished_log_rejects_a_private_field_even_after_many_openers() {
    for key in ["token", r#"to\u006ben"#] {
        let input = format!("{} [broken \"{key}\": \"fixture\"]", "[x ".repeat(512));
        assert!(matches!(
            json_frame(&input, true),
            Err(ProxyError::InvalidHttp(_))
        ));
    }
}

#[test]
fn a_new_read_must_inspect_the_extended_tail() -> Result<(), ProxyError> {
    let prefix = r#"[unavailable {"k":"v", [text "#;
    assert!(matches!(json_frame(prefix, true)?, JsonFrame::Text));
    let extended = format!("{prefix} \"token\": \"fixture\"");
    assert!(matches!(
        json_frame(&extended, true),
        Err(ProxyError::InvalidHttp(_))
    ));
    Ok(())
}

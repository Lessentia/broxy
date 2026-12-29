use super::*;

#[test]
fn compact_xml_dates_are_trimmed_after_decoding() -> Result<(), MedicalError> {
    let xml = r#"<ClinicalDocument><effectiveTime value=" 20240229"/></ClinicalDocument>"#;
    let (out, removed, shifted) = strip_semd_headers_and_times(xml, leap_day()?)?;
    assert_eq!(
        out,
        r#"<ClinicalDocument><effectiveTime value="T+0d"/></ClinicalDocument>"#
    );
    assert_eq!((removed, shifted), (0, 1));
    Ok(())
}

#[test]
fn only_complete_decoded_timestamps_shift() -> Result<(), MedicalError> {
    let anchor = leap_day()?;
    for value in [
        "202402&#50;9",
        "&#x20;20240229&#9;",
        "&#x32;024022&#x39;",
        "2024022900",
        "2024022912Z",
        "202402291259-0330",
        "20240229125959+1400",
        "20240229120000.1",
        "20240229120000.12+0300",
        "20240229120000.120+0300",
        "20240229120000.123456789Z",
        "20240229235959.123&#43;0300",
        "2024-02-29T12:00:00+03:00",
        "2024-02-29T12:00:00-0500",
        "29.02.2024",
    ] {
        let xml = format!(r#"<effectiveTime value="{value}"/>"#);
        let (out, removed, shifted) = strip_semd_headers_and_times(&xml, anchor)?;
        assert_eq!(out, r#"<effectiveTime value="T+0d"/>"#, "{value}");
        assert_eq!((removed, shifted), (0, 1));
    }
    for value in [
        "202402&#xD800;9",
        "202402&#x0;9",
        "202402&#x+32;9",
        "202402&#50",
        "202402&custom;9",
        "20240230",
        "20230229&amp;X",
    ] {
        let xml = format!(r#"<effectiveTime value="{value}"/>"#);
        let (out, removed, shifted) = strip_semd_headers_and_times(&xml, anchor)?;
        assert_eq!((out, removed, shifted), (xml, 0, 0), "{value}");
    }
    Ok(())
}

#[test]
fn json_dates_with_a_compact_prefix_are_shifted() -> Result<(), MedicalError> {
    assert_eq!(
        parse_any_date(" 20240229&amp;X ")?,
        ClinicalDate::new(2024, 2, 29)?
    );
    let report = scrub_clinical_json(r#"{"date":"20240229X"}"#, leap_day()?)?;
    assert_eq!(report.dates_shifted, 1);
    assert!(report.scrubbed.contains(r#""T+0d""#));
    assert!(!report.scrubbed.contains("20240229"));
    Ok(())
}

#[test]
fn dates_with_invalid_suffixes_never_reach_risk_scoring() -> Result<(), MedicalError> {
    let anchor = leap_day()?;
    for value in [
        "2024-02-2912:00",
        "29.02.202412:00",
        "2024-02-29&amp;X",
        "2024-02-29T12:00:00-2024-03-01T12:00:00",
        "2024-02-29T12:00:00-05001",
        "29.02.2024X",
        "&#x20;29.02.2024&custom;",
        "20240229&amp;X",
        " 20240229&amp;X",
        "&#x20;20240229&custom;",
        "20240229&lt;&gt;&quot;&apos;",
        "2024022&#57;&amp;X",
        "20240229&custom;",
        "2024022&#57;&custom;",
        "2024022&#57;&amp",
        "20240229X",
        "202402291",
        "202402292400",
        "20240229126000",
        "20240229125960",
        "202402291259.123",
        "20240229120000.",
        "20240229120000.+0300",
        "20240229120000.1234567890+0300",
        "20240229120000.123Zjunk",
        "20240229120000+2460",
        "20240229120000+1401",
        "20240229120000-0060",
        "20240229120000+03",
        "20240229120000+03:00",
        "20240229Z",
    ] {
        let xml =
            format!(r#"<ClinicalDocument><effectiveTime value="{value}"/></ClinicalDocument>"#);
        assert!(looks_like_semd_xml(&xml));
        assert!(matches!(
            strip_semd_headers_and_times(&xml, anchor),
            Err(MedicalError::MalformedXml(_))
        ));
        assert!(matches!(
            scrub_semd_xml(&xml, anchor),
            Err(MedicalError::MalformedXml(_))
        ));
    }
    Ok(())
}

#[test]
fn other_cda_time_elements_use_the_same_date_contract() -> Result<(), MedicalError> {
    let anchor = leap_day()?;
    for tag in ["c:birthTime", "time", "deceasedTime", "availabilityTime"] {
        let valid = format!("<{tag} value='20240229'/>");
        let (out, removed, shifted) = strip_semd_headers_and_times(&valid, anchor)?;
        assert_eq!(out, format!("<{tag} value='T+0d'/>"));
        assert_eq!((removed, shifted), (0, 1));
        let invalid = format!("<{tag} value='20240229&amp;X'/>");
        assert!(matches!(
            scrub_semd_xml(&invalid, anchor),
            Err(MedicalError::MalformedXml(_))
        ));
    }
    Ok(())
}

#[test]
fn first_shiftable_value_cannot_hide_a_second_date() -> Result<(), MedicalError> {
    let anchor = leap_day()?;
    for second in ["20240301", "20240301&amp;X"] {
        let xml = format!("<effectiveTime value='20240229' value='{second}'/>");
        assert!(matches!(
            strip_semd_headers_and_times(&xml, anchor),
            Err(MedicalError::MalformedXml(_))
        ));
    }
    Ok(())
}

#[test]
fn iso_range_keeps_both_timestamps_reversible() -> Result<(), MedicalError> {
    let anchor = leap_day()?;
    let raw = "2024-02-29T12:00:00-2024-03-01T12:00:00";
    let (shifted, count) = shift_text_dates(raw, anchor);
    assert_eq!(shifted, "T+0dT12:00:00-T+1dT12:00:00");
    assert_eq!(count, 2);
    assert_eq!(count_text_dates(raw, anchor), count);
    assert_eq!(relink_markers(&shifted, anchor, false), raw);
    assert_eq!(
        relink_markers("T+0dT12:00:00-2024-03-01T12:00:00", anchor, false),
        raw
    );
    Ok(())
}

#[test]
fn iso_time_is_a_marker_boundary_but_words_are_not() -> Result<(), MedicalError> {
    let anchor = leap_day()?;
    for suffix in [
        "T12:00:00",
        "T12:00:00Z",
        "T12:00:00+03:00",
        "T12:00:00+0300",
        "T12:00:00-0500",
        "T12:00:00.125-04:30",
    ] {
        let raw = format!("2024-02-29{suffix}");
        let (shifted, count) = shift_text_dates(&raw, anchor);
        assert_eq!(shifted, format!("T+0d{suffix}"));
        assert_eq!(count, 1);
        assert_eq!(count_text_dates(&raw, anchor), count);
        assert_eq!(relink_markers(&shifted, anchor, false), raw);
    }
    for word in [
        "T+0days",
        "T+0dT+1d",
        "xT+0dT12:00:00",
        "T+0dTomorrow",
        "T+0dT25:00:00",
        "T+0dT12:00:00Zulu",
        "T+0dT12:00:00Zed",
        "T+0dT12:00:00-05001",
    ] {
        let (shifted, count) = shift_text_dates(word, anchor);
        assert_eq!((shifted.as_str(), count), (word, 0));
        assert_eq!(relink_markers(&shifted, anchor, false), word);
    }
    Ok(())
}

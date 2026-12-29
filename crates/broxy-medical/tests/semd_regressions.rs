//! Structural SEMD and timeline regression cases with synthetic data.

use broxy_medical::domain::semd_xml::strip_semd_headers_and_times;
use broxy_medical::domain::timeline_text::count_text_dates;
use broxy_medical::{
    ClinicalDate, MedicalError, TimelineAnchor, looks_like_semd_xml, parse_any_date,
    relink_markers, scrub_clinical_json, scrub_semd_xml, shift_text_dates,
};

fn leap_day() -> Result<TimelineAnchor, MedicalError> {
    Ok(TimelineAnchor::new(ClinicalDate::new(2024, 2, 29)?))
}

#[test]
fn comment_cannot_hide_a_real_header() -> Result<(), MedicalError> {
    let xml = r#"<ClinicalDocument>
<!-- <effectiveTime note=" --><recordTarget><!-- " -->DEMO</recordTarget>
</ClinicalDocument>"#;
    let expected = r#"<ClinicalDocument>
<!-- <effectiveTime note=" -->
</ClinicalDocument>"#;
    let (out, removed, shifted) = strip_semd_headers_and_times(xml, leap_day()?)?;
    assert_eq!((out.as_str(), removed, shifted), (expected, 1, 0));
    Ok(())
}

#[test]
fn opaque_content_cannot_create_tags_or_change_header_depth() -> Result<(), MedicalError> {
    let anchor = leap_day()?;
    assert!(looks_like_semd_xml("<doc xmlns='urn:hl7-org:v3'/>"));
    assert!(looks_like_semd_xml("<doc xmlns:cda='urn:hl7-org:v3'/>"));
    assert!(!looks_like_semd_xml("<!-- xmlns='urn:hl7-org:v3' -->"));
    for decoy in [
        "<![CDATA[</recordTarget>]]>",
        "<!-- </recordTarget> -->",
        "<?note </recordTarget> ?>",
        "<item note='&lt;/recordTarget>'/>",
        "<item note=\"a > &lt;/recordTarget>\"/>",
        "<!-- <recordTarget> -->",
        "<![CDATA[<recordTarget>]]>",
    ] {
        let xml = format!("<recordTarget>{decoy}<name>DEMO</name></recordTarget>OK");
        let (out, removed, shifted) = strip_semd_headers_and_times(&xml, anchor)?;
        assert_eq!((out.as_str(), removed, shifted), ("OK", 1, 0), "{decoy}");
    }
    for outer in [
        "<!-- <recordTarget><effectiveTime value='20240229'/> -->",
        "<![CDATA[<recordTarget><effectiveTime value='20240229'/>]]>",
        "<?note <recordTarget><effectiveTime value='20240229'/> ?>",
        "<item a=\"&lt;recordTarget>&lt;effectiveTime value='20240229'/>\"/>",
        "<!DOCTYPE doc [<!-- ]> --><?note ]> ?><!ENTITY x '<recordTarget>'>]>",
    ] {
        assert!(!looks_like_semd_xml(outer), "{outer}");
        let xml = format!("{outer}<м:recordTarget>DEMO</м:recordTarget>");
        assert!(looks_like_semd_xml(&xml));
        let (out, removed, shifted) = strip_semd_headers_and_times(&xml, anchor)?;
        assert_eq!((out.as_str(), removed, shifted), (outer, 1, 0));
    }
    Ok(())
}

#[test]
fn raw_less_than_inside_a_tag_is_rejected_with_or_without_quotes() -> Result<(), MedicalError> {
    let anchor = leap_day()?;
    for xml in [
        r#"<ClinicalDocument<effectiveTime value="20240229&amp;X"/></ClinicalDocument>"#,
        "<recordTarget<name>DEMO</name></recordTarget>",
        r#"<ClinicalDocument><effectiveTime value="20240229"</ClinicalDocument>"#,
        r#"<ClinicalDocument><effectiveTime note="oops><recordTarget id="1">DEMO</recordTarget></ClinicalDocument>"#,
        "<effectiveTime note='oops><recordTarget id='1'>DEMO</recordTarget>",
        "<effectiveTime note='oops><c:recordTarget>DEMO</c:recordTarget>",
        "<recordTarget><item note='</recordTarget>'/>DEMO</recordTarget>",
        r#"<recordTarget><item note="a > </recordTarget>"/>DEMO</recordTarget>"#,
        r#"<item a="<recordTarget><effectiveTime value='20240229'/>"/>"#,
    ] {
        assert!(looks_like_semd_xml(xml));
        assert!(matches!(
            scrub_semd_xml(xml, anchor),
            Err(MedicalError::MalformedXml(_))
        ));
    }
    Ok(())
}

#[test]
fn malformed_sections_with_semd_markers_reach_the_scrubber() -> Result<(), MedicalError> {
    let anchor = leap_day()?;
    for xml in [
        "<!--<ClinicalDocument><recordTarget>DEMO</recordTarget>",
        "<!--<c:ClinicalDocument><c:recordTarget>DEMO</c:recordTarget>",
        "<!--<c:ClinicalDocument",
        "<!--<мед.1:recordTarget\tid='1'>",
        "<!--<p:patient/>",
        "<!--<ns:author>",
        "<!--<custodian>",
        "<!--<ClinicalDocument>",
        "<![CDATA[<recordTarget>DEMO</recordTarget>",
        "<?doc xmlns='urn:hl7-org:v3'",
    ] {
        assert!(looks_like_semd_xml(xml), "{xml}");
        assert!(matches!(
            scrub_semd_xml(xml, anchor),
            Err(MedicalError::MalformedXml(_))
        ));
    }
    assert!(!looks_like_semd_xml("<!-- hello"));
    assert!(!looks_like_semd_xml("<!--<ClinicalDocument>-->"));
    assert!(!looks_like_semd_xml("<!--<c:ClinicalDocument>-->"));
    assert!(!looks_like_semd_xml("<!--<ClinicalDocumentary>"));
    assert!(!looks_like_semd_xml("<!--<c:recordTargetExtra>"));
    assert!(!looks_like_semd_xml("<!--<c:recordTarget="));
    assert!(!looks_like_semd_xml("<!--<1:author>"));
    assert!(!looks_like_semd_xml("<!--<:patient>"));
    assert!(!looks_like_semd_xml("<!--<a:b:patient>"));
    Ok(())
}

#[test]
fn crossed_tags_cannot_end_a_protected_block() -> Result<(), MedicalError> {
    let anchor = leap_day()?;
    for xml in [
        "<ClinicalDocument><author><recordTarget></author>DEMO</recordTarget></ClinicalDocument>",
        "<c:author><c:recordTarget></recordTarget>DEMO</c:author>",
        "<author><name></author>DEMO</name>",
    ] {
        assert!(matches!(
            scrub_semd_xml(xml, anchor),
            Err(MedicalError::MalformedXml(_))
        ));
    }
    Ok(())
}

#[test]
fn nested_headers_are_removed_as_one_block() -> Result<(), MedicalError> {
    let anchor = leap_day()?;
    for header in [
        "<author><assignedAuthor><name>X</name></assignedAuthor></author>",
        "<recordTarget><patientRole><patient/></patientRole></recordTarget>",
        "<recordTarget><recordTarget>DEMO</recordTarget></recordTarget>",
        "<author><recordTarget>DEMO</recordTarget></author>",
    ] {
        let xml = format!("{header}OK");
        let (out, removed, shifted) = strip_semd_headers_and_times(&xml, anchor)?;
        assert_eq!((out.as_str(), removed, shifted), ("OK", 1, 0), "{header}");
    }
    Ok(())
}

#[test]
fn truncated_markup_cannot_close_a_protected_block() -> Result<(), MedicalError> {
    for tail in [
        "<!-- </recordTarget>",
        "<![CDATA[</recordTarget>",
        "<?test </recordTarget>",
        "<!DOCTYPE doc [ </recordTarget>",
        "<recordTarget note='unclosed></recordTarget>",
        "</recordTarget bogus='>'>",
    ] {
        let xml = format!("<recordTarget>DEMO{tail}");
        assert!(matches!(
            strip_semd_headers_and_times(&xml, leap_day()?),
            Err(MedicalError::MalformedXml(_))
        ));
    }
    Ok(())
}

#[test]
fn repeated_incomplete_tags_are_rejected_before_later_markup() -> Result<(), MedicalError> {
    let anchor = leap_day()?;
    let prefix = "<effectiveTime ".repeat(20_000);
    assert!(matches!(
        strip_semd_headers_and_times(&prefix, anchor),
        Err(MedicalError::MalformedXml(_))
    ));
    let xml = format!("{prefix}<recordTarget>DEMO</recordTarget><effectiveTime value='20240229'/>");
    assert!(matches!(
        scrub_semd_xml(&xml, anchor),
        Err(MedicalError::MalformedXml(_))
    ));
    Ok(())
}

#[path = "semd_regressions/dates.rs"]
mod dates;

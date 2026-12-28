use broxy_vault::RefKind;
use broxy_wire_opt::{AliasKind, AppendOnlyAliaser, CanonicalRef, WireOptError};

#[test]
fn literal_runs_end_at_ascii_markers_on_utf8_boundaries() -> Result<(), WireOptError> {
    let mut codec = AppendOnlyAliaser::new();
    let raw = format!("{{{{ref:{}_a101b202}}}}", RefKind::Org.tag());
    let target = CanonicalRef::parse(&raw)?;
    codec.assign(AliasKind::Company, &target, 1)?;

    for n in [0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 100_000] {
        let pad = "x".repeat(n);
        let input = format!("{pad}@O1🦀@@O1Ж@O10{pad}@@@O1中@");
        let expected = format!("{pad}{raw}🦀@O1Ж@O10{pad}@{raw}中@");
        assert_eq!(codec.decode_text(&input), expected);
    }
    let pairs = "@@".repeat(2048);
    let input = format!("Ж@O1@O1@O10{pairs}@O1🙂хвост");
    let expected = format!("Ж{raw}{raw}@O10{}{raw}🙂хвост", "@".repeat(2048));
    assert_eq!(codec.decode_text(&input), expected);
    assert_eq!(codec.decode_text("Ж@@🙂@O1@@@@"), format!("Ж@🙂{raw}@@"));
    Ok(())
}

#[test]
fn plain_text_and_unassigned_markers_remain_literal() {
    let codec = AppendOnlyAliaser::new();
    for text in ["", "🙂\0Ж\n中", "@", "@O1", "@Ж1", "@X9@O0@O01", "＠O1"] {
        assert_eq!(codec.decode_text(text), text);
    }
    assert_eq!(codec.decode_text(&"@".repeat(4097)), "@".repeat(2049));
}

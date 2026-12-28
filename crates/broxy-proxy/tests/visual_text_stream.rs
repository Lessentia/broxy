use broxy_proxy::{VisualAlias, VisualReplyContext, VisualTextStream};

fn alias(placeholder: &str, original: &str) -> VisualAlias {
    VisualAlias {
        placeholder: placeholder.to_owned(),
        original: original.to_owned(),
        kind: None,
    }
}

#[test]
fn ordinary_chunks_keep_the_left_boundary_and_pending_suffix() {
    let ctx = VisualReplyContext::from_aliases(vec![alias("@O1", "company"), alias("[V]", "item")]);
    let mut stream = VisualTextStream::default();
    assert_eq!(stream.push("word", &ctx), "word");
    assert_eq!(stream.push("@O1 / [", &ctx), "@O1 / ");
    assert_eq!(stream.push("", &ctx), "");
    assert_eq!(stream.push("V] @O1", &ctx), "item ");
    assert_eq!(stream.push("x", &ctx), "@O1x");
    assert_eq!(stream.push(" 🟢", &ctx), " 🟢");
    assert_eq!(stream.push("@O1 @O1", &ctx), "@O1 ");
    assert_eq!(stream.flush(&ctx), "company");
}

#[test]
fn longest_match_and_first_duplicate_survive_extension_and_conflict() {
    let mut ctx = VisualReplyContext::from_aliases(vec![
        alias("λ", "short"),
        alias("λβ", "first"),
        alias("λβ", "second"),
        alias("", "unused"),
    ]);
    let result = ctx.extend_checked(vec![
        alias("λβγ", "long"),
        alias("🟢!", "green"),
        alias("λβ", "conflict"),
    ]);
    assert!(result.is_err());
    assert_eq!(ctx.len(), 6);
    let mut stream = VisualTextStream::default();
    assert_eq!(stream.push("中λβ", &ctx), "中");
    assert_eq!(stream.push("γ 🟢", &ctx), "long ");
    assert_eq!(stream.push("! λβ ", &ctx), "green first ");
    assert_eq!(stream.push("λ", &ctx), "");
    assert_eq!(stream.flush(&ctx), "short");
    assert_eq!(ctx.restore_text("λβγ 🟢! λβ λ"), "long green first short");
}

#[test]
fn every_utf8_split_preserves_text_and_never_rewrites_a_replacement() {
    let ctx = VisualReplyContext::from_aliases(vec![
        alias("文!", "🟢"),
        alias("🟢", "green"),
        alias("@O1", "one"),
        alias("@O10", "ten"),
    ]);
    let text = "é文! 🟢 @O10 @O1x @O1 [end] 文";
    for (at, _) in text.char_indices() {
        let (left, right) = text.split_at(at);
        let mut stream = VisualTextStream::default();
        let mut actual = stream.push(left, &ctx);
        actual.push_str(&stream.push(right, &ctx));
        actual.push_str(&stream.flush(&ctx));
        assert_eq!(actual, "é🟢 green ten @O1x one [end] 文", "split at {at}");
    }
}

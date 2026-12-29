use super::{parse, rewrite, scalars};
use crate::domain::json_node::JsonNode;
use crate::domain::json_walk::rehydrate_json_body;
use std::error::Error;

const SIBLING_RAW: &str = r#"{  "z_num" : 1.2300 , "b_flag" : true , "n_nil" : null , "k\u0065y\"\\\/" : "keep \"q\" \\s\\ \/ \u0434\u043e\u043c \uD83D\uDE00 Привет" , "arr" : [ -4.5e-2 , false , 0 ]  }"#;

fn build_deep_json(depth: usize) -> String {
    let mut inner = format!(
        r#"{{  "z_leaf_keep" : "stay \u0434\u043e\u043c" , "payload" : "replace_me" , "uid" : 918273645 , "meta" : {SIBLING_RAW}  }}"#
    );
    for level in (0..depth).rev() {
        inner = if level % 2 == 0 {
            format!(r#"{{  "z_sib_{level}" : {SIBLING_RAW} , "a_next" : {inner}  }}"#)
        } else {
            format!(r#"[  {SIBLING_RAW} , {inner} , null  ]"#)
        };
    }
    format!("  {inner}  ")
}

fn descend_to_leaf(mut node: &mut JsonNode, depth: usize) -> Option<&mut JsonNode> {
    for level in 0..depth {
        node = if level % 2 == 0 {
            node.get_mut("a_next")?
        } else {
            node.as_array_mut()?.get_mut(1)?
        };
    }
    Some(node)
}

#[test]
fn deep_nested_scalars_and_rewrite_preserve_exact_formatting_and_escapes()
-> Result<(), Box<dyn Error>> {
    let depth = 48usize;
    let raw = build_deep_json(depth);
    let parsed = parse(raw.as_bytes())?;

    // Unchanged scalars preserves leading/trailing whitespace and every escape byte-for-byte.
    assert_eq!(scalars(raw.as_bytes(), &parsed)?, raw.as_bytes());
    // Unchanged rewrite preserves exact trimmed raw bytes.
    assert_eq!(rewrite(raw.as_bytes(), &parsed)?, raw.trim().as_bytes());

    let mut modified = parsed;
    let leaf = descend_to_leaf(&mut modified, depth).ok_or("missing deep leaf")?;
    let synthetic_ref = format!("{}{}", "{{ref:", "sec_1}}");
    leaf.set_field("payload", JsonNode::from("REDACTED_LEAF"));
    leaf.set_field("uid", JsonNode::from(synthetic_ref.as_str()));

    // scalars splices ONLY the modified leaves and preserves every other byte 1-to-1.
    let expected_scalars = raw
        .replacen(r#""replace_me""#, r#""REDACTED_LEAF""#, 1)
        .replacen("918273645", &format!(r#""{synthetic_ref}""#), 1);
    let actual_scalars = scalars(raw.as_bytes(), &modified)?;
    assert_eq!(String::from_utf8(actual_scalars)?, expected_scalars);

    // rewrite preserves every untouched sibling subtree byte-for-byte across all 48 levels.
    let rewritten = rewrite(raw.as_bytes(), &modified)?;
    let rewritten_str = String::from_utf8(rewritten.clone())?;
    assert_eq!(parse(&rewritten)?, modified);
    assert_eq!(rewritten_str.matches(SIBLING_RAW).count(), depth + 1);
    assert!(rewritten_str.contains(r#""stay \u0434\u043e\u043c""#));
    assert!(rewritten_str.contains(r#""REDACTED_LEAF""#));
    assert!(rewritten_str.contains(&format!(r#""{synthetic_ref}""#)));
    Ok(())
}

#[test]
fn duplicate_keys_malformed_escapes_and_depth_limit_behave_strictly() -> Result<(), Box<dyn Error>>
{
    // Escaped duplicate key alias is rejected by parse and scalars.
    let dup = br#"{"user":"a","us\u0065r":"b"}"#;
    assert!(parse(dup).is_err());
    let after = JsonNode::obj([("user", JsonNode::from("c"))]);
    assert!(scalars(dup, &after).is_err());

    // rewrite matches serde_json last-wins semantics for non-strict response bodies.
    let dup_keep = br#"{"a" : 1 , "a" : 2 , "b" : "old"}"#;
    let mut dup_after: JsonNode = serde_json::from_slice(dup_keep)?;
    dup_after.set_field("b", JsonNode::from("new"));
    let out = String::from_utf8(rewrite(dup_keep, &dup_after)?)?;
    assert_eq!(out, r#"{"a":2,"b":"new"}"#);

    // Invalid JSON constructs are rejected cleanly.
    for bad in [
        r#"{"a":"\uD800"}"#,
        r#"{"a":"\uDC00"}"#,
        r#"{"a":"\uD83D\u0041"}"#,
        "{\"a\":\"line\nbreak\"}",
        r#"{"a":01}"#,
        r#"{"a":1.}"#,
        r#"{"a":1e}"#,
        r#"{"a":1,}"#,
        r#"{} {}"#,
    ] {
        assert!(
            scalars(bad.as_bytes(), &JsonNode::Null).is_err(),
            "expected error for {bad}"
        );
    }

    // Nesting beyond serde_json's 128-container limit fails closed without stack overflow.
    let too_deep = format!("{}{}", "[".repeat(130), "]".repeat(130));
    assert!(scalars(too_deep.as_bytes(), &JsonNode::Array(Vec::new())).is_err());
    Ok(())
}

#[test]
fn rehydrate_json_body_unchanged_with_unknown_or_tainted_ref_is_byte_identical()
-> Result<(), Box<dyn Error>> {
    let tainted_ref = format!("{}{}", "{{ref:", "sec_deadbeef}}");
    let unknown_ref = format!("{}{}", "{{ref:", "sha_unknown000}}");
    let raw = format!(
        r#"  {{  "z_num" : 1.2300 , "msg" : "keep {tainted_ref} and {unknown_ref} \u0434\u043e\u043c" , "nested" : [ {{ "b" : 2 , "a" : 1 }} ]  }}  "#
    );
    let out = rehydrate_json_body(raw.as_bytes(), &mut |text| Ok(text.to_owned()))?;
    assert_eq!(out, raw.as_bytes());

    let replaced = rehydrate_json_body(raw.as_bytes(), &mut |text| {
        Ok(text.replace(&unknown_ref, "RESOLVED_HASH"))
    })?;
    let replaced_str = String::from_utf8(replaced)?;
    assert!(replaced_str.contains("RESOLVED_HASH"));
    assert!(replaced_str.contains(&tainted_ref));
    assert!(replaced_str.contains("1.2300"));
    assert!(replaced_str.contains(r#"[ { "b" : 2 , "a" : 1 } ]"#));
    Ok(())
}

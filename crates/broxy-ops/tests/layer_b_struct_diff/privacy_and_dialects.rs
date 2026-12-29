use super::structural_diff_summary;

#[test]
fn secret_group_containers_and_value_redaction_rules() {
    let a = br#"{
        "auth_tokens": [101, 202],
        "api_keys": {"k1": 111},
        "pin_code": 4041,
        "retries": 3,
        "label": "acme-alpha"
    }"#;
    let b_same_seq = br#"{
        "auth_tokens": [101, 202],
        "api_keys": {"k1": 111},
        "pin_code": 4041,
        "retries": 5,
        "label": "acme-alpha"
    }"#;
    let (identical, out) =
        structural_diff_summary(a, b_same_seq, "a.json", "b.json").expect("same secrets");
    assert!(!identical);
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(parsed["changes"].as_array().map(Vec::len), Some(1));
    assert_eq!(parsed["changes"][0]["path"], "retries");
    assert_eq!(parsed["changes"][0]["old"], 3);
    assert_eq!(parsed["changes"][0]["new"], 5);
    assert!(parsed["changes"][0].get("redacted").is_none());

    let b_diff = br#"{
        "auth_tokens": [101, 303],
        "api_keys": 0,
        "pin_code": {"v": 999},
        "retries": 5,
        "label": "acme-beta"
    }"#;
    let (identical, out) =
        structural_diff_summary(a, b_diff, "a.json", "b.json").expect("diff secrets");
    assert!(!identical);
    for leaked in [
        "101",
        "202",
        "303",
        "111",
        "k1",
        "4041",
        "999",
        "acme-alpha",
        "acme-beta",
    ] {
        assert!(!out.contains(leaked), "leaked {leaked} in {out}");
    }
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("json");
    let changes = parsed["changes"].as_array().expect("changes");
    let paths: Vec<&str> = changes
        .iter()
        .map(|c| c["path"].as_str().expect("path"))
        .collect();
    assert_eq!(
        paths,
        ["api_keys", "auth_tokens", "label", "pin_code", "retries"]
    );
    // Secret containers redact without op even when changing to scalar.
    assert_eq!(changes[0]["redacted"], true);
    assert!(changes[0].get("op").is_none());
    assert!(changes[0].get("old").is_none() && changes[0].get("new").is_none());
    assert_eq!(changes[1]["redacted"], true);
    assert!(changes[1].get("op").is_none());
    // Unsafe non-secret string redacts its values.
    assert_eq!(changes[2]["redacted"], true);
    assert!(changes[2].get("old").is_none() && changes[2].get("new").is_none());
    // Scalar secret changing to container keeps op=type_changed and redacts.
    assert_eq!(changes[3]["op"], "type_changed");
    assert_eq!(changes[3]["redacted"], true);
    // Safe neighbor scalar stays intact.
    assert_eq!(changes[4]["old"], 3);
    assert_eq!(changes[4]["new"], 5);
    assert!(changes[4].get("redacted").is_none());
}

#[test]
fn ip_addresses_and_unsafe_keys_become_opaque_key() {
    let exact48 = "k".repeat(48);
    let over48 = "m".repeat(49);
    let a = format!(
        r#"{{"":1,"192.168.1.10":1,"::1":1,"2001:db8::1":1,"ops@corp.net":1,"a/b":1,"my key":1,"k:v":1,"{exact48}":1,"{over48}":1,"http_port":80}}"#
    );
    let b = format!(
        r#"{{"":2,"192.168.1.10":2,"::1":2,"2001:db8::1":2,"ops@corp.net":2,"a/b":2,"my key":2,"k:v":2,"{exact48}":2,"{over48}":2,"http_port":443}}"#
    );
    let (identical, out) =
        structural_diff_summary(a.as_bytes(), b.as_bytes(), "a.json", "b.json").expect("opaque");
    assert!(!identical);
    for forbidden in [
        "192.168.1.10",
        "::1",
        "2001:db8::1",
        "ops@corp.net",
        "a/b",
        "my key",
        "k:v",
        &over48,
    ] {
        assert!(
            !out.contains(forbidden),
            "leaked unsafe key {forbidden} in {out}"
        );
    }
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("json");
    let changes = parsed["changes"].as_array().expect("changes");
    assert_eq!(changes.len(), 11);
    let opaque_count = changes
        .iter()
        .filter(|c| c["path"] == "<opaque_key>")
        .count();
    assert_eq!(opaque_count, 9);
    assert!(
        changes
            .iter()
            .any(|c| c["path"] == exact48 && c["old"] == 1 && c["new"] == 2)
    );
    assert!(
        changes
            .iter()
            .any(|c| c["path"] == "http_port" && c["old"] == 80 && c["new"] == 443)
    );
}

#[test]
fn truncation_boundary_at_exact_256_vs_257_changes() {
    let build = |count: usize, offset: usize| {
        let entries: Vec<String> = (0..count)
            .map(|i| format!(r#""k_{i:03}":{}"#, i + offset))
            .collect();
        format!("{{{}}}", entries.join(","))
    };

    let (identical, out256) = structural_diff_summary(
        build(256, 0).as_bytes(),
        build(256, 1000).as_bytes(),
        "a.json",
        "b.json",
    )
    .expect("exact 256");
    assert!(!identical);
    let p256: serde_json::Value = serde_json::from_str(&out256).expect("json256");
    assert_eq!(p256["changes"].as_array().map(Vec::len), Some(256));
    assert!(p256.get("truncated").is_none());
    assert!(p256.get("total").is_none());

    let (identical, out257) = structural_diff_summary(
        build(257, 0).as_bytes(),
        build(257, 1000).as_bytes(),
        "a.json",
        "b.json",
    )
    .expect("exact 257");
    assert!(!identical);
    let p257: serde_json::Value = serde_json::from_str(&out257).expect("json257");
    assert_eq!(p257["changes"].as_array().map(Vec::len), Some(256));
    assert_eq!(p257["truncated"], true);
    assert_eq!(p257["total"], 257);
    assert_eq!(p257["changes"][0]["path"], "k_000");
    assert_eq!(p257["changes"][255]["path"], "k_255");
}

#[test]
fn deep_trees_across_json_toml_and_yaml_dialects() {
    // 1. Deep JSON: identical with reordered keys preserves format="json"; exact bytes -> "exact".
    let build_json = |leaf: u32, reverse_keys: bool| {
        let mut doc = format!(r#"{{"leaf":{leaf},"mode":"strict"}}"#);
        for _ in 0..40 {
            doc = if reverse_keys {
                format!(r#"{{"z_next":{doc},"a_pad":[0,1,2,3,4,5,6,7]}}"#)
            } else {
                format!(r#"{{"a_pad":[0,1,2,3,4,5,6,7],"z_next":{doc}}}"#)
            };
        }
        doc
    };
    let json_a = build_json(1, false);
    let json_reordered = build_json(1, true);
    let (id, out) = structural_diff_summary(
        json_a.as_bytes(),
        json_reordered.as_bytes(),
        "a.json",
        "b.json",
    )
    .expect("deep json reordered");
    assert!(id && out == r#"{"format":"json","identical":true}"#);
    let (id, out) =
        structural_diff_summary(json_a.as_bytes(), json_a.as_bytes(), "a.json", "b.json")
            .expect("deep json exact");
    assert!(id && out == r#"{"format":"exact","identical":true}"#);

    // 2. Deep TOML (depth 20): last-leaf diff, reordered identical tables, and exact bytes.
    let build_toml = |leaf: u32, reverse_tables: bool| {
        let mut sections = Vec::new();
        let mut prefix = String::new();
        for depth in 0..20 {
            if !prefix.is_empty() {
                prefix.push('.');
            }
            prefix.push_str(&format!("n{depth}"));
            let body = if depth == 19 {
                format!("[{prefix}]\na_pad = [0, 1, 2, 3, 4, 5, 6, 7]\nleaf = {leaf}\n")
            } else {
                format!("[{prefix}]\na_pad = [0, 1, 2, 3, 4, 5, 6, 7]\n")
            };
            sections.push(body);
        }
        if reverse_tables {
            sections.reverse();
        }
        sections.join("\n")
    };
    let toml_a = build_toml(1, false);
    let toml_b = build_toml(2, false);
    let toml_reordered = build_toml(1, true);
    let (id, out) =
        structural_diff_summary(toml_a.as_bytes(), toml_b.as_bytes(), "a.toml", "b.toml")
            .expect("deep toml diff");
    assert!(!id);
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("toml json");
    let expected_toml_path = format!(
        "{}.leaf",
        (0..20)
            .map(|d| format!("n{d}"))
            .collect::<Vec<_>>()
            .join(".")
    );
    assert_eq!(parsed["format"], "toml");
    assert_eq!(parsed["changes"].as_array().map(Vec::len), Some(1));
    assert_eq!(parsed["changes"][0]["path"], expected_toml_path);
    assert_eq!(parsed["changes"][0]["old"], 1);
    assert_eq!(parsed["changes"][0]["new"], 2);

    let (id, out) = structural_diff_summary(
        toml_a.as_bytes(),
        toml_reordered.as_bytes(),
        "a.toml",
        "b.toml",
    )
    .expect("deep toml reordered");
    assert!(id && out == r#"{"format":"toml","identical":true}"#);

    let (id, out) =
        structural_diff_summary(toml_a.as_bytes(), toml_a.as_bytes(), "a.toml", "b.toml")
            .expect("deep toml exact");
    assert!(id && out == r#"{"format":"exact","identical":true}"#);

    // 3. Deep YAML (depth 25): last-leaf diff, reordered keys + scalar spellings, and exact bytes.
    let build_yaml = |leaf: u32, alt_style: bool| {
        let mut out = String::new();
        for depth in 0..25 {
            let indent = "  ".repeat(depth);
            out.push_str(&format!("{indent}n{depth}:\n"));
            if !alt_style {
                out.push_str(&format!("{indent}  a_pad: [0, 1, 2, 3, 4, 5, 6, 7]\n"));
            }
        }
        let leaf_indent = "  ".repeat(25);
        if alt_style {
            out.push_str(&format!(
                "{leaf_indent}flag: True\n{leaf_indent}empty: null\n{leaf_indent}leaf: {leaf}\n"
            ));
            for depth in (0..25).rev() {
                let indent = "  ".repeat(depth);
                out.push_str(&format!("{indent}  a_pad:\n"));
                for n in 0..8 {
                    out.push_str(&format!("{indent}    - {n}\n"));
                }
            }
        } else {
            out.push_str(&format!(
                "{leaf_indent}leaf: {leaf}\n{leaf_indent}flag: true\n{leaf_indent}empty: ~\n"
            ));
        }
        out
    };
    let yaml_a = build_yaml(1, false);
    let yaml_b = build_yaml(2, false);
    let yaml_alt = build_yaml(1, true);
    let (id, out) =
        structural_diff_summary(yaml_a.as_bytes(), yaml_b.as_bytes(), "a.yaml", "b.yaml")
            .expect("deep yaml diff");
    assert!(!id);
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("yaml json");
    let expected_yaml_path = format!(
        "{}.leaf",
        (0..25)
            .map(|d| format!("n{d}"))
            .collect::<Vec<_>>()
            .join(".")
    );
    assert_eq!(parsed["format"], "yaml");
    assert_eq!(parsed["changes"].as_array().map(Vec::len), Some(1));
    assert_eq!(parsed["changes"][0]["path"], expected_yaml_path);
    assert_eq!(parsed["changes"][0]["old"], 1);
    assert_eq!(parsed["changes"][0]["new"], 2);

    let (id, out) =
        structural_diff_summary(yaml_a.as_bytes(), yaml_alt.as_bytes(), "a.yaml", "b.yaml")
            .expect("deep yaml reordered");
    assert!(id && out == r#"{"format":"yaml","identical":true}"#);

    let (id, out) =
        structural_diff_summary(yaml_a.as_bytes(), yaml_a.as_bytes(), "a.yaml", "b.yaml")
            .expect("deep yaml exact");
    assert!(id && out == r#"{"format":"exact","identical":true}"#);

    // Quoted YAML string vs plain boolean emits type_changed.
    let (id, out) =
        structural_diff_summary(b"flag: true\n", b"flag: \"true\"\n", "a.yaml", "b.yaml")
            .expect("yaml scalar type change");
    assert!(!id);
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("yaml type json");
    assert_eq!(parsed["format"], "yaml");
    assert_eq!(parsed["changes"][0]["path"], "flag");
    assert_eq!(parsed["changes"][0]["op"], "type_changed");
    assert_eq!(parsed["changes"][0]["old"], true);
    assert_eq!(parsed["changes"][0]["new"], "true");
}

use broxy_ops::structural_diff_summary;

#[test]
fn toml_diff_exposes_safe_port_change_and_withholds_private_values() {
    let old = b"tenant = \"helvetia_bank\"\nendpoint = \"https://db-01.acme.net:5432\"\nssh_user = \"marta_ops\"\nport = 8080\n";
    let new = b"tenant = \"helvetia_bank\"\nendpoint = \"https://db-02.acme.net:5432\"\nssh_user = \"marta_ops\"\nport = 8443\n";
    let (identical, out) = structural_diff_summary(old, new, "a.toml", "b.toml").expect("diff");
    assert!(!identical);
    for private in ["helvetia_bank", "db-01.acme.net", "db-02.acme.net", "marta_ops", "same_len"] {
        assert!(!out.contains(private), "leaked {private} in {out}");
    }
    assert!(out.contains("\"path\":\"port\"") && out.contains("\"old\":8080") && out.contains("\"new\":8443"));
    assert!(out.contains("\"path\":\"endpoint\"") && out.contains("\"redacted\":true"));
}

#[test]
fn yaml_diff_tracks_nested_k8s_changes_without_leaking_registry_or_email() {
    let old = b"metadata:\n  maintainer: alice@acme.example\nspec:\n  replicas: 2\n  containers:\n    - image: registry.acme.net/helvetia/pay:v1\n      port: 8080\n      mode: strict\n";
    let new = b"metadata:\n  maintainer: bob@acme.example\nspec:\n  replicas: 4\n  containers:\n    - image: registry.acme.net/helvetia/pay:v2\n      port: 9090\n      mode: dev\n";
    let (identical, out) = structural_diff_summary(old, new, "a.yaml", "b.yaml").expect("yaml");
    assert!(!identical);
    for private in ["alice@acme.example", "bob@acme.example", "registry.acme.net", "helvetia"] {
        assert!(!out.contains(private), "leaked {private} in {out}");
    }
    assert!(out.contains("\"path\":\"spec.replicas\"") && out.contains("\"old\":2") && out.contains("\"new\":4"));
    assert!(out.contains("\"path\":\"spec.containers[0].port\"") && out.contains("\"old\":\"strict\"") && out.contains("\"new\":\"dev\""));
}

#[test]
fn identical_files_and_text_diff_coordinates() {
    let (identical, out) = structural_diff_summary(b"same\n", b"same\n", "a.txt", "b.txt").expect("eq");
    assert!(identical && out.contains("\"identical\":true"));

    let (identical, out) = structural_diff_summary(
        b"alpha secret-tenant-one\nbeta\n",
        b"alpha secret-tenant-two\nbeta\n",
        "a.txt",
        "b.txt",
    ).expect("text diff");
    assert!(!identical && !out.contains("secret-tenant-one") && !out.contains("secret-tenant-two"));
    assert!(out.contains("\"format\":\"text\"") && out.contains("\"added_lines\":1") && out.contains("\"removed_lines\":1"));
}

#[test]
fn a_private_container_hides_its_descendants_but_not_neighbors() {
    let a = br#"{"credentials":{"private_label":[{"value":45013}]},"server":{"port":8080}}"#;
    let b = br#"{"credentials":{"private_label":[{"value":72081}]},"server":{"port":8090}}"#;
    let (_, out) = structural_diff_summary(a, b, "a.json", "b.json").expect("summary");
    assert!(["45013", "72081", "private_label"].iter().all(|s| !out.contains(s)));
    assert!(["credentials", "redacted", "8080", "8090"].iter().all(|s| out.contains(s)));
}

#[test]
fn deep_json_with_large_identical_sibling_arrays_diffs_single_leaf_accurately() {
    let pad: String = (0..400).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
    let build = |leaf: u32| {
        let mut doc = format!(r#"{{"leaf":{leaf}}}"#);
        for _ in 0..100 {
            doc = format!(r#"{{"a_pad":[{pad}],"z_next":{doc}}}"#);
        }
        doc
    };
    let a = build(1);
    let b = build(2);
    let (identical, out) =
        structural_diff_summary(a.as_bytes(), b.as_bytes(), "a.json", "b.json").expect("deep");
    assert!(!identical);
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("json");
    let expected_path = format!("{}leaf", "z_next.".repeat(100));
    assert_eq!(parsed["format"], "json");
    assert_eq!(parsed["changes"].as_array().map(Vec::len), Some(1));
    assert_eq!(parsed["changes"][0]["path"], expected_path);
    assert_eq!(parsed["changes"][0]["old"], 1);
    assert_eq!(parsed["changes"][0]["new"], 2);
}

#[test]
fn identical_nested_secret_container_emits_no_change_while_modified_redacts() {
    let a = br#"{"outer":{"credentials":{"token_id":111,"nested":[1,2]}},"port":8080}"#;
    let b_same = br#"{"outer":{"credentials":{"token_id":111,"nested":[1,2]}},"port":8090}"#;
    let (identical, out) =
        structural_diff_summary(a, b_same, "a.json", "b.json").expect("same secret");
    assert!(!identical);
    assert!(!out.contains("credentials") && !out.contains("token_id"));
    assert!(out.contains("\"path\":\"port\"") && out.contains("\"old\":8080") && out.contains("\"new\":8090"));

    let b_diff = br#"{"outer":{"credentials":{"token_id":222,"nested":[1,3]}},"port":8080}"#;
    let (identical, out) =
        structural_diff_summary(a, b_diff, "a.json", "b.json").expect("diff secret");
    assert!(!identical);
    for leaked in ["token_id", "111", "222", "nested"] {
        assert!(!out.contains(leaked), "leaked {leaked} in {out}");
    }
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(parsed["changes"].as_array().map(Vec::len), Some(1));
    assert_eq!(parsed["changes"][0]["path"], "outer.credentials");
    assert_eq!(parsed["changes"][0]["redacted"], true);
    assert!(parsed["changes"][0].get("op").is_none());
}

#[test]
fn overflow_over_max_changes_preserves_exact_total_cap_and_order() {
    let mut a_entries = Vec::new();
    let mut b_entries = Vec::new();
    // 100 added keys alphabetically BEFORE modified/removed keys, plus 200 modified/removed keys.
    for i in 0..100 {
        b_entries.push(format!(r#""a_add_{i:03}":{i}"#));
    }
    for i in 0..150 {
        a_entries.push(format!(r#""m_mod_{i:03}":{i}"#));
        b_entries.push(format!(r#""m_mod_{i:03}":{}"#, i + 1000));
    }
    for i in 0..50 {
        a_entries.push(format!(r#""r_rem_{i:03}":{i}"#));
    }
    let a = format!("{{{}}}", a_entries.join(","));
    let b = format!("{{{}}}", b_entries.join(","));
    let (identical, out) =
        structural_diff_summary(a.as_bytes(), b.as_bytes(), "a.json", "b.json").expect("cap");
    assert!(!identical);
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(parsed["total"], 300);
    assert_eq!(parsed["truncated"], true);
    let changes = parsed["changes"].as_array().expect("changes array");
    assert_eq!(changes.len(), 256);
    // Exact original order: ma keys (150 modified + 50 removed) first, then first 56 added keys.
    assert_eq!(changes[0]["path"], "m_mod_000");
    assert_eq!(changes[149]["path"], "m_mod_149");
    assert_eq!(changes[150]["path"], "r_rem_000");
    assert_eq!(changes[150]["op"], "removed");
    assert_eq!(changes[199]["path"], "r_rem_049");
    assert_eq!(changes[200]["path"], "a_add_000");
    assert_eq!(changes[200]["op"], "added");
    assert_eq!(changes[255]["path"], "a_add_055");
    assert_eq!(changes[255]["op"], "added");

    // 300 added keys alphabetically before 10 modified keys exercises deferred overflow accounting.
    let mut a2 = Vec::new();
    let mut b2 = Vec::new();
    for i in 0..300 {
        b2.push(format!(r#""a_add_{i:03}":{i}"#));
    }
    for i in 0..10 {
        a2.push(format!(r#""z_mod_{i:02}":{i}"#));
        b2.push(format!(r#""z_mod_{i:02}":{}"#, i + 100));
    }
    let (_, out2) = structural_diff_summary(
        format!("{{{}}}", a2.join(",")).as_bytes(),
        format!("{{{}}}", b2.join(",")).as_bytes(),
        "a.json",
        "b.json",
    )
    .expect("deferred overflow");
    let parsed2: serde_json::Value = serde_json::from_str(&out2).expect("json2");
    assert_eq!(parsed2["total"], 310);
    assert_eq!(parsed2["truncated"], true);
    let changes2 = parsed2["changes"].as_array().expect("changes2");
    assert_eq!(changes2.len(), 256);
    assert_eq!(changes2[0]["path"], "z_mod_00");
    assert_eq!(changes2[9]["path"], "z_mod_09");
    assert_eq!(changes2[10]["path"], "a_add_000");
    assert_eq!(changes2[255]["path"], "a_add_245");
}

#[test]
fn long_secret_key_over_64_bytes_still_withholds_nested_descendants() {
    let long_key = format!("{}_credential", "prefix".repeat(12));
    assert!(long_key.len() > 64);
    let a = format!(r#"{{"{long_key}":{{"inner_num":11111}}}}"#);
    let b = format!(r#"{{"{long_key}":{{"inner_num":22222}}}}"#);
    let (identical, out) =
        structural_diff_summary(a.as_bytes(), b.as_bytes(), "a.json", "b.json").expect("long");
    assert!(!identical);
    for leaked in ["inner_num", "11111", "22222"] {
        assert!(!out.contains(leaked), "leaked {leaked} in {out}");
    }
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(parsed["changes"][0]["path"], "<opaque_key>");
    assert_eq!(parsed["changes"][0]["redacted"], true);
}

#[test]
fn root_sequence_opaque_keys_and_reordered_identical_json_preserve_format() {
    let (identical, out) = structural_diff_summary(
        br#"{"b":1,"a":2}"#,
        br#"{"a": 2, "b": 1}"#,
        "a.json",
        "b.json",
    )
    .expect("reordered");
    assert!(identical);
    assert_eq!(out, r#"{"format":"json","identical":true}"#);

    let (identical, out) = structural_diff_summary(
        br#"[1,{"127.0.0.1":10},3]"#,
        br#"[1,{"127.0.0.1":20}]"#,
        "a.json",
        "b.json",
    )
    .expect("root seq");
    assert!(!identical);
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(parsed["changes"][0]["path"], "[1].<opaque_key>");
    assert_eq!(parsed["changes"][1]["path"], "[2]");
    assert_eq!(parsed["changes"][1]["op"], "removed");

    let (identical, out) =
        structural_diff_summary(br#"{}"#, br#"[]"#, "a.json", "b.json").expect("root type");
    assert!(!identical);
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(parsed["changes"][0]["path"], "$");
    assert_eq!(parsed["changes"][0]["op"], "type_changed");
}

#[test]
fn exact_changes_ordering_across_nested_maps_and_sequences() {
    let a = br#"{
        "b_nested": {"x": 1, "y": "strict", "z": [10, 20, 30]},
        "d_removed": "v1.2.3",
        "m_type": 5
    }"#;
    let b = br#"{
        "a_added": true,
        "b_nested": {"a_inner_add": "ok", "x": 2, "z": [10, 25]},
        "c_added_mid": "localhost",
        "m_type": "enabled",
        "z_added_last": null
    }"#;
    let (identical, out) =
        structural_diff_summary(a, b, "a.json", "b.json").expect("nested order");
    assert!(!identical);
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(parsed["format"], "json");
    assert!(parsed.get("truncated").is_none());
    assert!(parsed.get("total").is_none());
    let changes = parsed["changes"].as_array().expect("changes");
    let paths: Vec<&str> = changes
        .iter()
        .map(|c| c["path"].as_str().expect("path"))
        .collect();
    assert_eq!(
        paths,
        [
            "b_nested.x",
            "b_nested.y",
            "b_nested.z[1]",
            "b_nested.z[2]",
            "b_nested.a_inner_add",
            "d_removed",
            "m_type",
            "a_added",
            "c_added_mid",
            "z_added_last",
        ]
    );
    assert_eq!(changes[0]["old"], 1);
    assert_eq!(changes[0]["new"], 2);
    assert_eq!(changes[1]["op"], "removed");
    assert_eq!(changes[1]["old"], "strict");
    assert_eq!(changes[2]["old"], 20);
    assert_eq!(changes[2]["new"], 25);
    assert_eq!(changes[3]["op"], "removed");
    assert_eq!(changes[3]["old"], 30);
    assert_eq!(changes[4]["op"], "added");
    assert_eq!(changes[4]["new"], "ok");
    assert_eq!(changes[5]["op"], "removed");
    assert_eq!(changes[5]["old"], "v1.2.3");
    assert_eq!(changes[6]["op"], "type_changed");
    assert_eq!(changes[6]["old"], 5);
    assert_eq!(changes[6]["new"], "enabled");
    assert_eq!(changes[7]["op"], "added");
    assert_eq!(changes[7]["new"], true);
    assert_eq!(changes[8]["op"], "added");
    assert_eq!(changes[8]["new"], "localhost");
    assert_eq!(changes[9]["op"], "added");
    assert_eq!(changes[9].get("new"), Some(&serde_json::Value::Null));
    assert!(changes.iter().all(|c| c.get("redacted").is_none()));
}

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
        "101", "202", "303", "111", "k1", "4041", "999", "acme-alpha", "acme-beta",
    ] {
        assert!(!out.contains(leaked), "leaked {leaked} in {out}");
    }
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("json");
    let changes = parsed["changes"].as_array().expect("changes");
    let paths: Vec<&str> = changes
        .iter()
        .map(|c| c["path"].as_str().expect("path"))
        .collect();
    assert_eq!(paths, ["api_keys", "auth_tokens", "label", "pin_code", "retries"]);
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
        "192.168.1.10", "::1", "2001:db8::1", "ops@corp.net", "a/b", "my key", "k:v", &over48,
    ] {
        assert!(!out.contains(forbidden), "leaked unsafe key {forbidden} in {out}");
    }
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("json");
    let changes = parsed["changes"].as_array().expect("changes");
    assert_eq!(changes.len(), 11);
    let opaque_count = changes
        .iter()
        .filter(|c| c["path"] == "<opaque_key>")
        .count();
    assert_eq!(opaque_count, 9);
    assert!(changes.iter().any(|c| c["path"] == exact48 && c["old"] == 1 && c["new"] == 2));
    assert!(changes.iter().any(|c| c["path"] == "http_port" && c["old"] == 80 && c["new"] == 443));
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
    let (id, out) = structural_diff_summary(
        json_a.as_bytes(),
        json_a.as_bytes(),
        "a.json",
        "b.json",
    )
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
        (0..20).map(|d| format!("n{d}")).collect::<Vec<_>>().join(".")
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
        (0..25).map(|d| format!("n{d}")).collect::<Vec<_>>().join(".")
    );
    assert_eq!(parsed["format"], "yaml");
    assert_eq!(parsed["changes"].as_array().map(Vec::len), Some(1));
    assert_eq!(parsed["changes"][0]["path"], expected_yaml_path);
    assert_eq!(parsed["changes"][0]["old"], 1);
    assert_eq!(parsed["changes"][0]["new"], 2);

    let (id, out) = structural_diff_summary(
        yaml_a.as_bytes(),
        yaml_alt.as_bytes(),
        "a.yaml",
        "b.yaml",
    )
    .expect("deep yaml reordered");
    assert!(id && out == r#"{"format":"yaml","identical":true}"#);

    let (id, out) =
        structural_diff_summary(yaml_a.as_bytes(), yaml_a.as_bytes(), "a.yaml", "b.yaml")
            .expect("deep yaml exact");
    assert!(id && out == r#"{"format":"exact","identical":true}"#);

    // Quoted YAML string vs plain boolean emits type_changed.
    let (id, out) = structural_diff_summary(
        b"flag: true\n",
        b"flag: \"true\"\n",
        "a.yaml",
        "b.yaml",
    )
    .expect("yaml scalar type change");
    assert!(!id);
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("yaml type json");
    assert_eq!(parsed["format"], "yaml");
    assert_eq!(parsed["changes"][0]["path"], "flag");
    assert_eq!(parsed["changes"][0]["op"], "type_changed");
    assert_eq!(parsed["changes"][0]["old"], true);
    assert_eq!(parsed["changes"][0]["new"], "true");
}

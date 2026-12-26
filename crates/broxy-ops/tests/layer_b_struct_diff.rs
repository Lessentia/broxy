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

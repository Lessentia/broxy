use broxy_ops::structural_diff_summary;

#[test]
fn lossy_scalars_and_keys_cannot_hide_a_change() {
    for (hint, a, b) in [
        (
            "a.json",
            r#"{"x":9223372036854775808}"#,
            r#"{"x":"9223372036854775808"}"#,
        ),
        (
            "a.json",
            r#"[18446744073709551615]"#,
            r#"["18446744073709551615"]"#,
        ),
        ("a.json", "[18446744073709551616]", "[18446744073709551617]"),
        ("a.json", "[-9223372036854775809]", "[-9223372036854775810]"),
        ("config", "[18446744073709551616]", "[18446744073709551617]"),
        (
            "config",
            "[9223372036854775808]",
            r#"["9223372036854775808"]"#,
        ),
        ("config", "[1e-500]", r#"["1e-500"]"#),
        ("a.yaml", "{1: a, '1': b}", "{1: c, '1': b}"),
        ("a.yml", "{true: a, 'true': b}", "{true: c, 'true': b}"),
        ("a.yml", "{1: a}", "{'1': a}"),
        ("a.yml", "{0x1: a}", "{'0x1': a}"),
        ("a.yml", "x: !!str 1", "x: 1"),
    ] {
        let (same, out) =
            structural_diff_summary(a.as_bytes(), b.as_bytes(), hint, hint).expect("diff");
        assert!(!same, "{a} vs {b}: {out}");
    }
    let (_, out) = structural_diff_summary(b"[9223372036854775807]", b"[1]", "a.json", "b.json")
        .expect("diff");
    assert!(out.contains(r#""format":"json""#));
}

#[test]
fn text_counts_include_header_lookalikes_in_hunks() {
    let (_, out) = structural_diff_summary(
        b"-- old\nkeep\n--- x",
        b"++ new\nkeep\n+++ y",
        "a.json",
        "b.json",
    )
    .expect("diff");
    let report: serde_json::Value = serde_json::from_str(&out).expect("report");
    assert_eq!(report["added_lines"], 2);
    assert_eq!(report["removed_lines"], 2);
    assert_eq!(
        report["hunks"],
        serde_json::json!([[1, 1, 1, 1], [3, 1, 3, 1]])
    );
}

#[test]
fn toml_diff_exposes_safe_port_change_and_withholds_private_values() {
    let old = b"tenant = \"helvetia_bank\"\nendpoint = \"https://db-01.acme.net:5432\"\nssh_user = \"marta_ops\"\nport = 8080\n";
    let new = b"tenant = \"helvetia_bank\"\nendpoint = \"https://db-02.acme.net:5432\"\nssh_user = \"marta_ops\"\nport = 8443\n";
    let (identical, out) = structural_diff_summary(old, new, "a.toml", "b.toml").expect("diff");
    assert!(!identical);
    for private in [
        "helvetia_bank",
        "db-01.acme.net",
        "db-02.acme.net",
        "marta_ops",
        "same_len",
    ] {
        assert!(!out.contains(private), "leaked {private} in {out}");
    }
    assert!(
        out.contains("\"path\":\"port\"")
            && out.contains("\"old\":8080")
            && out.contains("\"new\":8443")
    );
    assert!(out.contains("\"path\":\"endpoint\"") && out.contains("\"redacted\":true"));
}

#[test]
fn yaml_diff_tracks_nested_k8s_changes_without_leaking_registry_or_email() {
    let old = b"metadata:\n  maintainer: alice@acme.example\nspec:\n  replicas: 2\n  containers:\n    - image: registry.acme.net/helvetia/pay:v1\n      port: 8080\n      mode: strict\n";
    let new = b"metadata:\n  maintainer: bob@acme.example\nspec:\n  replicas: 4\n  containers:\n    - image: registry.acme.net/helvetia/pay:v2\n      port: 9090\n      mode: dev\n";
    let (identical, out) = structural_diff_summary(old, new, "a.yaml", "b.yaml").expect("yaml");
    assert!(!identical);
    for private in [
        "alice@acme.example",
        "bob@acme.example",
        "registry.acme.net",
        "helvetia",
    ] {
        assert!(!out.contains(private), "leaked {private} in {out}");
    }
    assert!(
        out.contains("\"path\":\"spec.replicas\"")
            && out.contains("\"old\":2")
            && out.contains("\"new\":4")
    );
    assert!(
        out.contains("\"path\":\"spec.containers[0].port\"")
            && out.contains("\"old\":\"strict\"")
            && out.contains("\"new\":\"dev\"")
    );
}

#[test]
fn identical_files_and_text_diff_coordinates() {
    let (identical, out) =
        structural_diff_summary(b"same\n", b"same\n", "a.txt", "b.txt").expect("eq");
    assert!(identical && out.contains("\"identical\":true"));

    let (identical, out) = structural_diff_summary(
        b"alpha secret-tenant-one\nbeta\n",
        b"alpha secret-tenant-two\nbeta\n",
        "a.txt",
        "b.txt",
    )
    .expect("text diff");
    assert!(!identical && !out.contains("secret-tenant-one") && !out.contains("secret-tenant-two"));
    assert!(
        out.contains("\"format\":\"text\"")
            && out.contains("\"added_lines\":1")
            && out.contains("\"removed_lines\":1")
    );
}

#[test]
fn a_private_container_hides_its_descendants_but_not_neighbors() {
    let a = br#"{"credentials":{"private_label":[{"value":45013}]},"server":{"port":8080}}"#;
    let b = br#"{"credentials":{"private_label":[{"value":72081}]},"server":{"port":8090}}"#;
    let (_, out) = structural_diff_summary(a, b, "a.json", "b.json").expect("summary");
    assert!(
        ["45013", "72081", "private_label"]
            .iter()
            .all(|s| !out.contains(s))
    );
    assert!(
        ["credentials", "redacted", "8080", "8090"]
            .iter()
            .all(|s| out.contains(s))
    );
}

#[test]
fn overflowing_json_numbers_do_not_turn_into_toml_headers() {
    let num = b"[1e500]";
    let quoted = br#"["1e500"]"#;
    for (a, b) in [
        (num.as_slice(), quoted.as_slice()),
        (quoted.as_slice(), num.as_slice()),
    ] {
        let (same, out) = structural_diff_summary(a, b, "", "").expect("diff");
        assert!(!same && out.contains(r#""format":"text""#), "{out}");
    }
    let (same, out) = structural_diff_summary(num, quoted, "a.toml", "b.toml").expect("diff");
    assert!(same && out.contains(r#""format":"toml""#), "{out}");
}

#[test]
fn rounded_json_numbers_do_not_hide_changes() {
    for hint in ["a.json", "file"] {
        for (a, b) in [
            ("[9007199254740992.0]", "[9007199254740993.0]"),
            ("[1e-500]", "[2e-500]"),
            ("[0.10000000000000001]", "[0.1]"),
            (
                r#"[{"x":9007199254740992.0,"y":9007199254740993.0}]"#,
                r#"[{"y":9007199254740992.0,"x":9007199254740993.0}]"#,
            ),
        ] {
            let (same, _) =
                structural_diff_summary(a.as_bytes(), b.as_bytes(), hint, hint).expect("diff");
            assert!(!same, "{hint}: {a} vs {b}");
        }
    }
    let (same, out) =
        structural_diff_summary(b"[1.25, 0.1]", b"[1.250,0.10]", "a.json", "b.json").expect("diff");
    assert!(same && out.contains(r#""format":"json""#));
    let quoted = br#"["\"1e-500\\", "9223372036854775808"]"#;
    let (same, out) =
        structural_diff_summary(quoted, br#"["\"1e-500\\","9223372036854775808"]"#, "", "")
            .expect("diff");
    assert!(same && out.contains(r#""format":"json""#));
}

#[path = "layer_b_struct_diff/privacy_and_dialects.rs"]
mod privacy_and_dialects;
#[path = "layer_b_struct_diff/traversal.rs"]
mod traversal;

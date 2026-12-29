use broxy_vault::{MIN_VAULT_CHECK_SECRET_LEN, RefKind, Vault, VaultConfig};
use proptest::prelude::*;

#[test]
fn detects_exact_tainted_leaks_and_resists_prefix_and_short_oracle_probes() {
    let mut vault = Vault::new(VaultConfig {
        ttl_ms: 10_000,
        ..VaultConfig::default()
    })
    .expect("vault");

    let custom_secret = "MyCorp-Internal-Token-9918!";
    let short_secret = "short123456"; // 11 bytes < MIN_VAULT_CHECK_SECRET_LEN (12)
    assert!(short_secret.len() < MIN_VAULT_CHECK_SECRET_LEN);
    let clean_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    let _ = vault
        .put(RefKind::Secret, custom_secret.as_bytes(), 100)
        .expect("put secret");
    let _ = vault
        .put(RefKind::Secret, short_secret.as_bytes(), 100)
        .expect("put short");
    let _ = vault
        .put(RefKind::Sha256, clean_hash.as_bytes(), 100)
        .expect("put sha");

    let leak_contexts = [
        format!("line 1 ok\nlet key = \"{custom_secret}\";\n"),
        format!("line 1 ok\nSECRET={custom_secret}\n"),
        format!("line 1 ok\nhttps://example.com/{custom_secret}/info\n"),
        format!("line 1 ok\nhttps://example.com/?key={custom_secret}&a=1\n"),
        format!("line 1 ok\npassword: {custom_secret}\n"),
    ];
    for doc in &leak_contexts {
        assert_eq!(
            vault.detect_tainted_leak_lines(doc, 200),
            vec![2],
            "failed to catch leak in context: {doc}"
        );
    }

    // Prefix, missing-last-char, wrapped alnum/underscore/dash, short secret, and clean hash must NOT fire.
    let probes = [
        "MyCorp-Internal",
        "MyCorp-Internal-Token-9918",
        "XXMyCorp-Internal-Token-9918!YY",
        "a_MyCorp-Internal-Token-9918!_b",
        "pre-MyCorp-Internal-Token-9918!-post",
        "let x = \"short123456\";",
        &format!("const H: &str = \"{clean_hash}\";"),
    ];
    for probe in probes {
        assert!(
            vault.detect_tainted_leak_lines(probe, 200).is_empty(),
            "probe must not match: {probe}"
        );
    }

    // Expired secret must NOT match after TTL elapses.
    assert!(
        vault
            .detect_tainted_leak_lines(&leak_contexts[0], 10_200)
            .is_empty()
    );
}

#[test]
fn overlapping_multiline_matches_survive_the_index_threshold() {
    let mut vault = Vault::new(VaultConfig::default()).expect("vault");
    let ascii = "abcdef\nabcdef\nabcdef";
    let utf8 = "ёжик🔥\nёжик🔥\nёжик🔥";
    for value in ["abcdef\nabcdef", "ёжик🔥\nёжик🔥", "unused-value-1"] {
        vault
            .put(RefKind::Secret, value.as_bytes(), 1)
            .expect("put");
    }
    let linear_ascii = vault.detect_tainted_leak_lines(ascii, 1);
    let linear_utf8 = vault.detect_tainted_leak_lines(utf8, 1);
    assert_eq!(linear_ascii, [1, 2, 3]);
    assert_eq!(linear_utf8, [1, 2, 3]);
    for value in ["unused-value-2", "unused-value-3"] {
        vault
            .put(RefKind::Secret, value.as_bytes(), 2)
            .expect("put");
        assert_eq!(vault.detect_tainted_leak_lines(ascii, 2), linear_ascii);
        assert_eq!(vault.detect_tainted_leak_lines(utf8, 2), linear_utf8);
    }
}

#[test]
fn both_search_paths_return_the_earliest_64_lines_regardless_of_key_order() {
    let mut vault = Vault::new(VaultConfig::default()).expect("vault");
    let a = "first-fixture";
    let b = "second-fixture";
    for value in [a, b] {
        vault
            .put(RefKind::Secret, value.as_bytes(), 1)
            .expect("put");
    }
    let docs = [
        format!("{a}\n{b}\n").repeat(64),
        format!("{b}\n{a}\n").repeat(64),
    ];
    let expected: Vec<usize> = (1..=64).collect();
    for doc in &docs {
        assert_eq!(vault.detect_tainted_leak_lines(doc, 1), expected);
    }
    for value in ["unused-value-1", "unused-value-2", "unused-value-3"] {
        vault
            .put(RefKind::Secret, value.as_bytes(), 2)
            .expect("put");
    }
    for doc in &docs {
        assert_eq!(vault.detect_tainted_leak_lines(doc, 2), expected);
    }
}

#[test]
fn detects_multiline_pem_vault_secret_across_all_touched_lines() {
    let mut vault = Vault::new(VaultConfig::default()).expect("vault");
    let pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----";
    let _ = vault
        .put(RefKind::Pem, pem.as_bytes(), 100)
        .expect("put pem");

    let doc = format!("header\n{pem}\ntrailer\n");
    assert_eq!(vault.detect_tainted_leak_lines(&doc, 200), vec![2, 3, 4]);
}

proptest! {
    #[test]
    fn proper_prefixes_of_any_vaulted_secret_never_trigger_match(
        secret in "[A-Za-z0-9]{12,40}",
        cut in 1usize..12,
    ) {
        let mut vault = Vault::new(VaultConfig::default()).expect("vault");
        let _ = vault.put(RefKind::Secret, secret.as_bytes(), 100).expect("put");
        let prefix = &secret[..secret.len() - (cut.min(secret.len() - 1))];
        prop_assert!(vault.detect_tainted_leak_lines(prefix, 200).is_empty());
        let env_line = format!("KEY={secret}\n");
        prop_assert_eq!(vault.detect_tainted_leak_lines(&env_line, 200), vec![1]);
    }
}

fn oracle_detect_tainted_leak_lines(secrets: &[&[u8]], text: &str) -> Vec<usize> {
    let is_token = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
    let hay = text.as_bytes();
    let mut line_starts = vec![0usize];
    for (idx, &b) in hay.iter().enumerate() {
        if b == b'\n' && idx + 1 < hay.len() {
            line_starts.push(idx + 1);
        }
    }
    let line_at = |offset: usize| match line_starts.binary_search(&offset) {
        Ok(idx) => idx + 1,
        Err(idx) => idx.max(1),
    };
    let mut lines = std::collections::BTreeSet::new();
    for &needle in secrets {
        if needle.len() < MIN_VAULT_CHECK_SECRET_LEN || needle.len() > hay.len() {
            continue;
        }
        let last = hay.len() - needle.len();
        for start in 0..=last {
            let end = start + needle.len();
            let left_ok = start == 0 || !is_token(hay[start - 1]);
            let right_ok = end == hay.len() || !is_token(hay[end]);
            if left_ok && right_ok && &hay[start..end] == needle {
                for line in line_at(start)..=line_at(end - 1) {
                    lines.insert(line);
                }
            }
        }
    }
    lines.into_iter().take(64).collect()
}

#[test]
fn indexed_leak_check_matches_oracle_over_500_secrets_and_128kib_text() {
    let mut vault = Vault::new(VaultConfig {
        ttl_ms: 10_000,
        max_entries: 1024,
        ..VaultConfig::default()
    })
    .expect("vault");

    // Clean-only vault returns empty immediately (tainted_count == 0 fast path).
    let clean_hash = "d7b90123456789abcdef0123456789abcdef0123456789abcdef01234567e22b";
    let _ = vault
        .put(RefKind::Sha256, clean_hash.as_bytes(), 100)
        .expect("clean");
    assert!(
        vault
            .detect_tainted_leak_lines(&format!("hash={clean_hash}\n"), 150)
            .is_empty()
    );

    // Populate 520 tainted secrets (including shared 12-byte prefixes, Cyrillic PII, and short <12B secrets).
    let mut secrets: Vec<String> = (0u64..512u64)
        .map(|i| {
            format!(
                "VaultSecret-{i:04}-TokenValue-{:08x}",
                i.wrapping_mul(2_654_435_761)
            )
        })
        .collect();
    secrets.push("SharedPrefix12_alpha_secret".into());
    secrets.push("SharedPrefix12_beta_secret!".into());
    secrets.push("Иванов Иван Иванович".into());
    secrets.push("$DollarLeadingSecretValue99".into());
    let short_secrets = ["short_sec11", "tiny999", "eleven12345"];

    // Insert secret #17 earlier so we can verify partial expiry + bloom rebuild later.
    let _ = vault
        .put(RefKind::Secret, secrets[17].as_bytes(), 100)
        .expect("put 17");
    for (idx, sec) in secrets.iter().enumerate() {
        if idx == 17 {
            continue;
        }
        let kind = if idx == 514 {
            RefKind::Pii
        } else {
            RefKind::Secret
        };
        let _ = vault.put(kind, sec.as_bytes(), 500).expect("put secret");
    }
    for s in short_secrets {
        assert!(s.len() < MIN_VAULT_CHECK_SECRET_LEN);
        let _ = vault
            .put(RefKind::Secret, s.as_bytes(), 500)
            .expect("put short");
    }

    // Build >128 KiB text with 2 real whole-token leaks, 2 token-wrapped false hits,
    // proper prefix probe, short <12B secret, and clean hash.
    let mut lines = Vec::new();
    for i in 0..2048usize {
        lines.push(format!(
            "log_entry_{i:04}: status=ok payload=0123456789abcdef0123456789abcdef_padding_row"
        ));
    }
    let leak_line_a = 400usize;
    let leak_line_b = 1600usize;
    lines[leak_line_a - 1] = format!("config: value = \"{}\";", secrets[17]);
    lines[leak_line_b - 1] = format!("export ENTRY={}", secrets[412]);
    // Two false hits wrapped inside larger identifier tokens + prefix + short secret + clean hash.
    lines[600] = format!("wrapped=pre_{}_post", secrets[17]);
    lines[700] = format!("wrapped=xx-{}yy", secrets[412]);
    lines[800] = format!("prefix={}", &secrets[17][..secrets[17].len() - 1]);
    lines[900] = format!("short=\"{}\" clean=\"{clean_hash}\"", short_secrets[0]);

    let doc = lines.join("\n") + "\n";
    assert!(
        doc.len() > 128 * 1024,
        "doc should exceed 128 KiB: {}",
        doc.len()
    );

    let mut all_tainted: Vec<&[u8]> = secrets.iter().map(String::as_bytes).collect();
    all_tainted.extend(short_secrets.into_iter().map(str::as_bytes));
    let expected = oracle_detect_tainted_leak_lines(&all_tainted, &doc);
    assert_eq!(expected, vec![leak_line_a, leak_line_b]);
    assert_eq!(vault.detect_tainted_leak_lines(&doc, 600), expected);

    // Clean >128 KiB text (no leaks) returns empty.
    let clean_doc =
        "benign_identifier=1234567890abcdef_clean_row_data_line_payload_value\n".repeat(2048);
    assert!(vault.detect_tainted_leak_lines(&clean_doc, 600).is_empty());

    // Shared prefixes, Cyrillic PII, and symbol-prefixed secrets all match exact oracle lines.
    let edge_doc = format!(
        "ok\n{}\n{}\n{}\n{}\n",
        secrets[512], secrets[513], secrets[514], secrets[515]
    );
    assert_eq!(
        vault.detect_tainted_leak_lines(&edge_doc, 600),
        oracle_detect_tainted_leak_lines(&all_tainted, &edge_doc)
    );

    // Incremental insert after index materialization must be detected immediately.
    let late_fixture = "LateInserted-Fixture-Value-8844";
    let _ = vault
        .put(RefKind::Secret, late_fixture.as_bytes(), 700)
        .expect("put late");
    assert_eq!(
        vault.detect_tainted_leak_lines(&format!("x\nVAL={late_fixture}\n"), 750),
        vec![2]
    );

    // At now=10_100, secret #17 (put at 100, expires at 10_100) is evicted while #412 (expires 10_500) lives.
    assert_eq!(
        vault.detect_tainted_leak_lines(&doc, 10_100),
        vec![leak_line_b]
    );

    // After burn_and_reseed, old secrets never fire and new secrets with fresh salt do.
    let _ = vault.burn_and_reseed().expect("reseed");
    assert!(vault.detect_tainted_leak_lines(&doc, 10_200).is_empty());
    let post_reseed = "PostReseed-Fresh-Fixture-5511!";
    let _ = vault
        .put(RefKind::Secret, post_reseed.as_bytes(), 10_200)
        .expect("put fresh");
    assert_eq!(
        vault.detect_tainted_leak_lines(&format!("a\nb\n{post_reseed}\n"), 10_250),
        vec![3]
    );
}

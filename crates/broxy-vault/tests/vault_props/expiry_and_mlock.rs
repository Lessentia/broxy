use super::*;

#[test]
fn evict_expired_exact_boundaries_multiple_ttls_dedup_and_burn() {
    let mut vault = Vault::new(VaultConfig {
        ttl_ms: 100,
        max_entries: 32,
        ..VaultConfig::default()
    })
    .expect("vault");
    assert_eq!(vault.next_expiry_ms(), u64::MAX);
    assert_eq!(vault.evict_expired(50), 0);

    let ha = vault
        .put(RefKind::Secret, b"secret-alpha-0001", 10)
        .expect("put a");
    let hb = vault
        .put(RefKind::Secret, b"secret-bravo-0002", 30)
        .expect("put b");
    let hc = vault
        .put(
            RefKind::Sha256,
            b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            50,
        )
        .expect("put c");
    assert_eq!(vault.next_expiry_ms(), 110);

    // Boundary expires_at_ms - 1 must not evict anything.
    assert_eq!(vault.evict_expired(109), 0);
    assert!(vault.contains_live(&ha, 109));
    assert!(vault.contains_live(&hb, 109));
    assert!(vault.contains_live(&hc, 109));

    // Dedup refreshes A's expiry to 160; at 110 evict_expired re-scans and advances min to 130.
    let ha_dedup = vault
        .put(RefKind::Secret, b"secret-alpha-0001", 60)
        .expect("dedup a");
    assert_eq!(ha, ha_dedup);
    assert_eq!(vault.evict_expired(110), 0);
    assert_eq!(vault.next_expiry_ms(), 130);

    // Exact boundary for B: 129 live, 130 evicted.
    assert_eq!(vault.evict_expired(129), 0);
    assert!(vault.contains_live(&hb, 129));
    assert_eq!(vault.evict_expired(130), 1);
    assert!(!vault.contains_live(&hb, 130));
    assert_eq!(vault.next_expiry_ms(), 150);
    assert_eq!(vault.stats().live_entries, 2);
    assert_eq!(vault.stats().tainted_entries, 1);

    // Exact boundary for C: 149 live, 150 evicted.
    assert_eq!(vault.evict_expired(149), 0);
    assert_eq!(vault.evict_expired(150), 1);
    assert_eq!(vault.next_expiry_ms(), 160);

    // Burn clears remaining entry and resets next_expiry_ms to sentinel u64::MAX.
    assert_eq!(vault.burn(), 1);
    assert_eq!(vault.next_expiry_ms(), u64::MAX);
    assert_eq!(vault.stats().live_entries, 0);
    assert_eq!(vault.stats().tainted_entries, 0);
    assert_eq!(vault.stats().mlocked_entries, 0);

    let _ = vault.burn_and_reseed().expect("reseed");
    let hd = vault
        .put(RefKind::Secret, b"secret-delta-0004", 200)
        .expect("put d");
    assert_eq!(vault.next_expiry_ms(), 300);
    assert_eq!(vault.evict_expired(299), 0);
    assert!(vault.contains_live(&hd, 299));
    assert_eq!(vault.evict_expired(300), 1);
    assert_eq!(vault.next_expiry_ms(), u64::MAX);
}

#[test]
fn clean_and_tainted_entries_both_honor_mlock_storage_policy_and_strict_mode() {
    use broxy_vault::MlockPolicy;

    // BestEffort locks each buffer independently. The process may run out of
    // lockable pages between inserts, even if the first lock succeeded.
    let mut vault = Vault::new(VaultConfig {
        ttl_ms: 500,
        max_entries: 16,
        ..VaultConfig::default()
    })
    .expect("vault");

    let sha = b"d7b90123456789abcdef0123456789abcdef0123456789abcdef01234567e22b";
    let uuid = b"550e8400-e29b-41d4-a716-446655440000";
    let h_sha = vault.put(RefKind::Sha256, sha, 10).expect("put sha");
    let h_uuid = vault.put(RefKind::Uuid, uuid, 10).expect("put uuid");

    let clean_stats = vault.stats();
    assert_eq!(clean_stats.live_entries, 2);
    assert_eq!(clean_stats.tainted_entries, 0);
    assert!(clean_stats.mlocked_entries <= clean_stats.live_entries);

    let cap_sha = broxy_vault::CleanResolveCap::try_new(h_sha.clone()).expect("clean cap");
    assert_eq!(vault.resolve_clean(cap_sha, 20).expect("resolve sha"), sha);
    let cap_uuid = broxy_vault::CleanResolveCap::try_new(h_uuid.clone()).expect("clean cap");
    assert_eq!(
        vault.resolve_clean(cap_uuid, 20).expect("resolve uuid"),
        uuid
    );

    let _h_sec = vault
        .put(RefKind::Secret, b"synthetic-tainted-fixture-9999", 10)
        .expect("put sec");
    let _h_pii = vault
        .put(RefKind::Pii, "Иванов Иван".as_bytes(), 10)
        .expect("put pii");
    let mixed_stats = vault.stats();
    assert_eq!(mixed_stats.live_entries, 4);
    assert_eq!(mixed_stats.tainted_entries, 2);
    let possible_locks = clean_stats.mlocked_entries..=clean_stats.mlocked_entries + 2;
    assert!(possible_locks.contains(&mixed_stats.mlocked_entries));

    // Expiry cleanly evicts all 4 entries and resets counters.
    assert_eq!(vault.evict_expired(510), 4);
    let after = vault.stats();
    assert_eq!(after.live_entries, 0);
    assert_eq!(after.tainted_entries, 0);
    assert_eq!(after.mlocked_entries, 0);
    assert_eq!(vault.retained_bytes(), 0);
    let cap_expired = broxy_vault::CleanResolveCap::try_new(h_sha).expect("clean cap");
    assert!(matches!(
        vault.resolve_clean(cap_expired, 511),
        Err(VaultError::NotFound(_))
    ));

    // Strict: Clean entries enforce MlockPolicy::Strict identically to Tainted entries.
    let mut strict = Vault::new(VaultConfig {
        mlock_policy: MlockPolicy::Strict,
        ..VaultConfig::default()
    })
    .expect("strict vault");
    match strict.put(RefKind::Sha256, sha, 1) {
        Ok(_) => {
            assert_eq!(strict.stats().live_entries, 1);
            assert_eq!(strict.stats().tainted_entries, 0);
            assert_eq!(strict.stats().mlocked_entries, 1);
        }
        Err(VaultError::MlockFailed { .. }) => {
            assert_eq!(strict.stats().live_entries, 0);
            assert_eq!(strict.retained_bytes(), 0);
        }
        Err(other) => panic!("unexpected strict mlock outcome for Clean entry: {other:?}"),
    }
    let before_tainted = strict.stats();
    match strict.put(RefKind::Secret, b"synthetic-strict-secret-1234", 1) {
        Ok(_) => assert_eq!(
            strict.stats().mlocked_entries,
            before_tainted.mlocked_entries + 1
        ),
        Err(VaultError::MlockFailed { .. }) => {
            assert_eq!(strict.stats().live_entries, before_tainted.live_entries);
        }
        Err(other) => panic!("unexpected strict mlock outcome for Tainted entry: {other:?}"),
    }
}

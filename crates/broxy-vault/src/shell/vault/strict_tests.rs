//! Deterministic unit tests for `MlockPolicy::Strict` failure atomicity and bulk eviction/burn.

use super::*;
use crate::CleanResolveCap;

fn assert_vault_invariants(vault: &Vault) {
    let actual_live = vault.entries.len();
    let actual_bytes: usize = vault.entries.values().map(|e| e.buffer.len()).sum();
    let actual_tainted = vault
        .entries
        .values()
        .filter(|e| e.handle.is_tainted())
        .count();
    let actual_mlocked = vault
        .entries
        .values()
        .filter(|e| matches!(e.buffer.lock_status(), LockStatus::Locked))
        .count();
    let actual_min_exp = vault
        .entries
        .values()
        .map(|e| e.expires_at_ms)
        .fold(Millis::from(u64::MAX), Millis::min);

    let stats = vault.stats();
    assert_eq!(stats.live_entries, actual_live);
    assert_eq!(stats.tainted_entries, actual_tainted);
    assert_eq!(stats.mlocked_entries, actual_mlocked);
    assert_eq!(vault.retained_bytes(), actual_bytes);
    assert_eq!(vault.dedup_index.len(), actual_live);
    for (dedup_key, lookup_key) in &vault.dedup_index {
        let entry = vault
            .entries
            .get(lookup_key)
            .expect("dedup_index key must exist in entries");
        assert_eq!(entry.dedup_key, *dedup_key);
    }
    if actual_live == 0 {
        assert_eq!(vault.next_expiry_ms(), u64::MAX);
    } else {
        assert!(vault.next_expiry_ms <= actual_min_exp);
    }
    if let Some(index) = &vault.leak_index {
        let mut expected: Vec<_> = vault
            .entries
            .iter()
            .filter(|(_, e)| e.handle.is_tainted() && e.buffer.len() >= MIN_VAULT_CHECK_SECRET_LEN)
            .map(|(key, _)| key.as_str())
            .collect();
        let mut actual = index.all_keys();
        expected.sort_unstable();
        actual.sort_unstable();
        assert_eq!(actual, expected);
    }
}

fn ok_alloc(raw: &[u8], _policy: MlockPolicy) -> Result<MlockedBuffer, VaultError> {
    MlockedBuffer::try_new(raw, MlockPolicy::BestEffort)
}

fn fail_strict_enomem(_raw: &[u8], policy: MlockPolicy) -> Result<MlockedBuffer, VaultError> {
    assert_eq!(policy, MlockPolicy::Strict);
    Err(VaultError::MlockFailed {
        errno: libc::ENOMEM,
    })
}

#[test]
fn strict_mlock_failures_keep_all_indices_consistent_across_interleaved_ops() {
    let mut vault = Vault::with_salt(
        VaultConfig {
            ttl_ms: 100,
            max_entries: 16,
            mlock_policy: MlockPolicy::Strict,
        },
        SessionSalt::from_bytes([0x5a; 32]),
    );

    // 1. Failing Strict inserts into an empty vault leave every structure untouched.
    let failed_empty_tainted = b"StrictFailEmpty-0001";
    let failed_empty_clean = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert_eq!(
        vault.put_with(
            RefKind::Secret,
            failed_empty_tainted,
            10,
            fail_strict_enomem
        ),
        Err(VaultError::MlockFailed {
            errno: libc::ENOMEM
        })
    );
    assert_eq!(
        vault.put_with(RefKind::Sha256, failed_empty_clean, 10, fail_strict_enomem),
        Err(VaultError::MlockFailed {
            errno: libc::ENOMEM
        })
    );
    assert_vault_invariants(&vault);
    assert!(
        vault
            .detect_tainted_leak_lines("StrictFailEmpty-0001\n", 15)
            .is_empty()
    );

    // 2. Insert 6 tainted entries (>= INDEX_THRESHOLD) + 2 clean entries and materialize leak_index.
    let mut live_handles = Vec::new();
    let live_values: Vec<String> = (0u32..6u32)
        .map(|i| format!("SharedPref12-live-value-{i:02}"))
        .collect();
    for (idx, val) in live_values.iter().enumerate() {
        let ts = if idx == 0 { 10 } else { 30 };
        let h = vault
            .put_with(RefKind::Secret, val.as_bytes(), ts, ok_alloc)
            .expect("ok insert");
        live_handles.push(h);
    }
    let clean_sha = b"d7b90123456789abcdef0123456789abcdef0123456789abcdef01234567e22b";
    let h_clean = vault
        .put_with(RefKind::Sha256, clean_sha, 30, ok_alloc)
        .expect("ok clean");
    assert_vault_invariants(&vault);
    assert_eq!(
        vault.detect_tainted_leak_lines(&format!("ok\n{}\n", live_values[1]), 40),
        vec![2]
    );
    assert!(vault.leak_index.is_some());
    assert_vault_invariants(&vault);

    // 3. Interleaved Strict failures after leak_index materialization (incl. shared 12B prefix).
    let failed_shared_prefix = b"SharedPref12-failed-strict-99";
    let failed_unique = b"StrictFailUnique-Value-7777";
    let failed_pii = "Иванов Петр Сидорович".as_bytes();
    for (kind, val) in [
        (RefKind::Secret, failed_shared_prefix.as_slice()),
        (RefKind::Secret, failed_unique.as_slice()),
        (RefKind::Pii, failed_pii),
        (
            RefKind::Uuid,
            b"550e8400-e29b-41d4-a716-446655440000".as_slice(),
        ),
    ] {
        assert_eq!(
            vault.put_with(kind, val, 45, fail_strict_enomem),
            Err(VaultError::MlockFailed {
                errno: libc::ENOMEM
            })
        );
        assert_vault_invariants(&vault);
    }

    let probe_doc = format!(
        "SharedPref12-failed-strict-99\n{}\nStrictFailUnique-Value-7777\nИванов Петр Сидорович\n",
        live_values[2]
    );
    assert_eq!(vault.detect_tainted_leak_lines(&probe_doc, 50), vec![2]);

    // 4. Dedup refresh of a live entry succeeds without allocating even when mlock fails.
    let refreshed = vault
        .put_with(
            RefKind::Secret,
            live_values[1].as_bytes(),
            55,
            fail_strict_enomem,
        )
        .expect("live dedup must not require new mlock");
    assert_eq!(refreshed, live_handles[1]);
    assert_vault_invariants(&vault);

    // 5. Replacing an expired entry at t=110 when Strict mlock fails evicts the expired entry cleanly.
    assert_eq!(
        vault.put_with(
            RefKind::Secret,
            live_values[0].as_bytes(),
            110,
            fail_strict_enomem
        ),
        Err(VaultError::MlockFailed {
            errno: libc::ENOMEM
        })
    );
    assert_vault_invariants(&vault);
    assert!(!vault.contains_live(&live_handles[0], 110));
    assert!(
        vault
            .detect_tainted_leak_lines(&format!("{}\n", live_values[0]), 110)
            .is_empty()
    );
    assert_eq!(
        vault.detect_tainted_leak_lines(&format!("x\n{}\n", live_values[1]), 110),
        vec![2]
    );

    // Clean entry remains resolvable until its own expiry at 130.
    let cap = CleanResolveCap::try_new(h_clean).expect("clean cap");
    assert_eq!(
        vault.resolve_clean(cap, 129).expect("live clean"),
        clean_sha
    );

    // 6. Capacity pressure evicts expired entries before failing Strict mlock; recovery succeeds.
    vault.set_storage_limits(2, usize::MAX);
    assert_eq!(
        vault.put_with(RefKind::Secret, failed_unique, 130, fail_strict_enomem),
        Err(VaultError::MlockFailed {
            errno: libc::ENOMEM
        })
    );
    assert_vault_invariants(&vault);
    assert_eq!(vault.stats().live_entries, 1); // only refreshed live_values[1] (exp 155) remains
    let recovered = vault
        .put_with(RefKind::Secret, failed_unique, 131, ok_alloc)
        .expect("recovery insert");
    assert!(vault.contains_live(&recovered, 131));
    assert_vault_invariants(&vault);
    assert_eq!(
        vault.detect_tainted_leak_lines("StrictFailUnique-Value-7777\n", 131),
        vec![1]
    );

    // 7. Burn clears every structure and counter cleanly.
    assert_eq!(vault.burn(), 2);
    assert!(vault.leak_index.is_none());
    assert_vault_invariants(&vault);
}

#[test]
fn mass_evict_and_burn_2000_shared_prefix_entries_stay_consistent() {
    let mut vault = Vault::with_salt(
        VaultConfig {
            ttl_ms: 100,
            max_entries: 2048,
            mlock_policy: MlockPolicy::BestEffort,
        },
        SessionSalt::from_bytes([0x3c; 32]),
    );

    for i in 0u32..2000u32 {
        let val = format!("SharedPref12-bulk-fixture-{i:04}");
        let _ = vault.put(RefKind::Secret, val.as_bytes(), 10).expect("put");
    }
    assert_eq!(vault.stats().live_entries, 2000);
    assert_eq!(
        vault.detect_tainted_leak_lines(
            "ok\nSharedPref12-bulk-fixture-0042\nSharedPref12-bulk-fixture-1999\n",
            50
        ),
        vec![2, 3]
    );
    assert!(vault.leak_index.is_some());
    assert_vault_invariants(&vault);

    // Mass eviction drops the index once, without scanning the bucket for each removal.
    assert_eq!(vault.evict_expired(110), 2000);
    assert!(vault.leak_index.is_none());
    assert_vault_invariants(&vault);

    // Mass burn of 2,000 entries clears all maps and resets counters in O(N).
    for i in 0u32..2000u32 {
        let val = format!("SharedPref12-burn-fixture-{i:04}");
        let _ = vault
            .put(RefKind::Secret, val.as_bytes(), 200)
            .expect("put");
    }
    assert_eq!(
        vault.detect_tainted_leak_lines("SharedPref12-burn-fixture-1234\n", 210),
        vec![1]
    );
    assert!(vault.leak_index.is_some());
    assert_eq!(vault.burn(), 2000);
    assert!(vault.leak_index.is_none());
    assert_vault_invariants(&vault);
}

#[test]
fn partial_expiry_rebuilds_shared_prefix_bucket_with_each_live_key_once() {
    let mut vault = Vault::with_salt(
        VaultConfig {
            ttl_ms: 100,
            max_entries: 2000,
            ..VaultConfig::default()
        },
        SessionSalt::from_bytes([0x4d; 32]),
    );
    let mut expected = Vec::new();
    let probe = "SharedPref12-0000\nSharedPref12-1000\nSharedPref12-1999";
    for i in 0..2000 {
        let value = format!("SharedPref12-{i:04}");
        let now = if i < 1000 { 10 } else { 20 };
        let handle = vault
            .put(RefKind::Secret, value.as_bytes(), now)
            .expect("put");
        if i >= 1000 {
            expected.push(handle.lookup_key());
        }
    }
    assert_eq!(vault.detect_tainted_leak_lines(probe, 109), [1, 2, 3]);
    assert!(vault.leak_index.is_some());
    assert_vault_invariants(&vault);
    assert_eq!(vault.evict_expired(110), 1000);
    assert!(vault.leak_index.is_none());
    assert_eq!(vault.detect_tainted_leak_lines(probe, 110), [2, 3]);
    let index = vault.leak_index.as_ref().expect("rebuilt index");
    let mut actual = index
        .candidates_for(b"SharedPref12")
        .expect("shared bucket")
        .to_vec();
    actual.sort_unstable();
    expected.sort_unstable();
    assert_eq!(actual, expected);
    assert_vault_invariants(&vault);
}

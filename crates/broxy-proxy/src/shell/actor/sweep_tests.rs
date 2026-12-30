//! Controlled-clock boundary tests for `Sessions::sweep` deadline tracking.

use super::tests::{TestResult, call, scope};
use super::*;

#[test]
fn capture_renewals_and_fifo_evictions_keep_only_live_deadlines() -> TestResult {
    let log_cfg = LogStoreConfig {
        max_entries: 2,
        ttl_ms: 5000,
        ..LogStoreConfig::default()
    };
    let mut sessions = Sessions::with_limits(
        VaultConfig::default(),
        log_cfg,
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let open = IpcRequest::CaptureChunk {
        capture_id: None,
        chunk: "hello\n".into(),
    };
    let IpcResponse::CaptureOpened { capture_id } = call(&mut sessions, 0, open, 0)? else {
        panic!("expected CaptureOpened");
    };
    let legacy = scope(0)?;
    for now in 1u64..=1000 {
        let renew = IpcRequest::CaptureChunk {
            capture_id: Some(capture_id.clone()),
            chunk: String::new(),
        };
        assert_eq!(call(&mut sessions, 0, renew, now)?, IpcResponse::Ok);
        if now.is_multiple_of(50) {
            let ingest = IpcRequest::LogIngest {
                raw: "log line\n".into(),
            };
            assert!(matches!(
                call(&mut sessions, 0, ingest, now)?,
                IpcResponse::LogDigest { .. }
            ));
        }
        let state = &sessions.states[&legacy];
        assert_eq!(state.captures.len(), 1);
        assert_eq!(
            state.next_capture_expiry_ms(),
            now + capture::CAPTURE_TTL_MS
        );
        assert_eq!(state.log_deadlines.len(), state.logs.len());
        assert!(state.logs.len() <= log_cfg.max_entries);
    }
    let state = &sessions.states[&legacy];
    assert_eq!(state.logs.len(), 2);
    let deadlines: Vec<_> = state.log_deadlines.iter().map(|&(ts, _)| ts).collect();
    assert_eq!(deadlines, [5950, 6000]);
    sessions.sweep(5949);
    assert_eq!(sessions.next_sweep_ms, 5950);
    sessions.sweep(5950);
    assert_eq!(sessions.states[&legacy].logs.len(), 1);
    assert_eq!(sessions.next_sweep_ms, 6000);
    sessions.sweep(6000);
    assert!(sessions.states[&legacy].log_deadlines.is_empty());
    assert_eq!(sessions.next_sweep_ms, 61_000);
    sessions.sweep(60_999);
    assert_eq!(sessions.states[&legacy].captures.len(), 1);
    sessions.sweep(61_000);
    assert!(sessions.states[&legacy].captures.is_empty());
    assert_eq!(sessions.next_sweep_ms, u64::MAX);
    Ok(())
}

#[test]
fn equal_log_expiries_survive_until_byte_budget_evicts_both() -> TestResult {
    let log_cfg = LogStoreConfig {
        ttl_ms: 100,
        max_entries: 8,
        max_total_bytes: 12,
    };
    let mut sessions = Sessions::with_limits(
        VaultConfig::default(),
        log_cfg,
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let legacy = scope(0)?;
    for (now, raw, expected) in [
        (10, "one\n", vec![110]),
        (10, "two\n", vec![110, 110]),
        (11, "longer line\n", vec![111]),
    ] {
        let ingest = IpcRequest::LogIngest { raw: raw.into() };
        assert!(matches!(
            call(&mut sessions, 0, ingest, now)?,
            IpcResponse::LogDigest { .. }
        ));
        let state = &sessions.states[&legacy];
        assert_eq!(state.logs.len(), expected.len());
        let actual: Vec<_> = state.log_deadlines.iter().map(|&(ts, _)| ts).collect();
        assert_eq!(actual, expected);
    }
    sessions.sweep(110);
    assert_eq!(sessions.next_sweep_ms, 111);
    assert_eq!(sessions.states[&legacy].logs.len(), 1);
    sessions.sweep(111);
    assert!(sessions.states[&legacy].logs.is_empty());
    assert!(sessions.states[&legacy].log_deadlines.is_empty());
    Ok(())
}

#[test]
fn sessions_sweep_exact_boundaries_for_logs_vault_idle_and_burn() -> TestResult {
    let vault_cfg = VaultConfig {
        ttl_ms: 100,
        ..VaultConfig::default()
    };
    let log_cfg = LogStoreConfig {
        ttl_ms: 50,
        ..LogStoreConfig::default()
    };
    let mut sessions = Sessions::with_limits(
        vault_cfg,
        log_cfg,
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let scoped = scope(1)?;

    let _ = call(
        &mut sessions,
        1,
        IpcRequest::Seal {
            tag: "sec".into(),
            value: "Fixture-Sweep-Boundary-001".into(),
        },
        10,
    )?;
    let _ = call(
        &mut sessions,
        1,
        IpcRequest::LogIngest {
            raw: "log line\n".into(),
        },
        10,
    )?;
    let IpcResponse::CheckToken { token } = call(&mut sessions, 1, IpcRequest::MintCheckToken, 10)?
    else {
        panic!("expected CheckToken");
    };

    // Log expires at 60: alive at 59, evicted at 60 while secret and scope remain live.
    sessions.sweep(59);
    assert_eq!(sessions.states[&scoped].logs.len(), 1);
    assert_eq!(sessions.states[&scoped].vault.entry_count(), 1);
    sessions.sweep(60);
    assert_eq!(sessions.states[&scoped].logs.len(), 0);
    assert_eq!(sessions.states[&scoped].vault.entry_count(), 1);

    // Scoped idle + secret expire at 110: alive at 109, evicted together with check token at 110.
    sessions.sweep(109);
    assert!(sessions.states.contains_key(&scoped));
    assert!(sessions.check_tokens.contains_key(&token));
    sessions.sweep(110);
    assert!(!sessions.states.contains_key(&scoped));
    assert!(!sessions.check_tokens.contains_key(&token));

    // Legacy scope burn + new entry still respects exact next_sweep_ms boundary.
    let _ = call(
        &mut sessions,
        0,
        IpcRequest::Seal {
            tag: "sec".into(),
            value: "Legacy-Fixture-Before-Burn".into(),
        },
        200,
    )?;
    let _ = call(&mut sessions, 0, IpcRequest::Burn, 220)?;
    let _ = call(
        &mut sessions,
        0,
        IpcRequest::Seal {
            tag: "sec".into(),
            value: "Legacy-Fixture-After-Burn!".into(),
        },
        230,
    )?;
    sessions.sweep(329);
    assert_eq!(
        sessions.states[&SessionScope::DefaultLegacy]
            .vault
            .entry_count(),
        1
    );
    sessions.sweep(330);
    assert_eq!(
        sessions.states[&SessionScope::DefaultLegacy]
            .vault
            .entry_count(),
        0
    );
    Ok(())
}

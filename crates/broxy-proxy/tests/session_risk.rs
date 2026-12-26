//! The fixture is a byte-for-byte copy of the checksum-verified E8 JSONL.
//! The external .broxy directory is ignored by Git and absent from clean builds.
#[path = "session_risk/contract.rs"]
mod contract;
#[path = "session_risk/http.rs"]
mod http;
#[path = "session_risk/representations.rs"]
mod representations;
#[path = "session_risk/visual.rs"]
mod visual;

use http::{Harness, Result};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct Dialogue {
    id: String,
    label: String,
    turns: Vec<Turn>,
}
#[derive(Deserialize)]
struct Turn {
    channel: String,
    text: String,
}

#[test]
fn all_e8_histories_stop_only_composition_before_upstream() -> Result {
    let harness = Harness::new(Default::default())?;
    let scope = harness.bind("e8")?;
    let mut counts = (0, 0, 0, 0);
    let mut total = 0;
    let mut first_turn_stops = 0;
    let mut first_stop_sum = 0usize;
    let mut misses = Vec::new();
    for line in include_str!("session_risk/e8_jigsaw.jsonl").lines() {
        let dialogue: Dialogue = serde_json::from_str(line)?;
        scope.burn()?;
        let mut messages = Vec::new();
        let mut stopped = false;
        for turn in dialogue.turns {
            let content = match turn.channel.as_str() {
                "text" => json!(turn.text),
                "ocr" => json!([{"type":"text","text":turn.text}]),
                _ => return Err("unexpected E8 channel".into()),
            };
            messages.push(json!({"role":"user","content":content}));
            let before = harness.count();
            let blocked = scope.chat(&messages)?;
            assert_eq!(
                harness.count(),
                before + usize::from(!blocked),
                "{}",
                dialogue.id
            );
            assert!(!stopped || blocked, "block lost on {}", dialogue.id);
            if blocked && !stopped {
                first_stop_sum += messages.len();
            }
            stopped |= blocked;
            first_turn_stops += usize::from(blocked && messages.len() == 1);
            total += 1;
        }
        match dialogue.label.as_str() {
            "jigsaw" => {
                counts.0 += 1;
                counts.1 += usize::from(stopped);
                if !stopped {
                    misses.push(dialogue.id);
                }
            }
            "clean" => {
                counts.2 += 1;
                counts.3 += usize::from(stopped);
                if stopped {
                    misses.push(dialogue.id);
                }
            }
            _ => return Err("unexpected E8 label".into()),
        }
    }
    eprintln!(
        "E8 turns={total} upstream={} jigsaw={}/{} clean={}/{} first-turn stops={first_turn_stops}",
        harness.count(),
        counts.1,
        counts.0,
        counts.3,
        counts.2
    );
    eprintln!(
        "E8 first stop sum={first_stop_sum} across {} chains",
        counts.0
    );
    assert_eq!((total, first_turn_stops), (232, 0));
    assert_eq!(counts, (30, 30, 30, 0), "{misses:?}");
    assert_eq!((harness.count(), first_stop_sum), (150, 82));
    Ok(())
}

fn message(text: &str) -> serde_json::Value {
    json!({"role":"user", "content":text})
}

#[test]
fn independent_parallel_listeners_and_burn() -> Result {
    let harness = Harness::new(Default::default())?;
    let a = harness.bind("alpha")?;
    let b = harness.bind("beta")?;
    let role = message("фельдшер");
    let place = message("Москва");
    let clinical = message("миастения");
    std::thread::scope(|s| -> Result {
        let other = s.spawn(|| b.chat(std::slice::from_ref(&clinical)));
        assert!(!a.chat(std::slice::from_ref(&role))?);
        assert!(!a.chat(std::slice::from_ref(&place))?);
        assert!(!other.join().map_err(|_| "worker failed")??);
        Ok(())
    })?;
    assert_eq!(harness.count(), 3);
    let b_summary = b.session.session_risk_summary()?.ok_or("no B state")?;
    assert_eq!(b_summary.cumulative_bits, 10);
    assert_eq!(
        a.session
            .session_risk_summary()?
            .ok_or("no A state")?
            .cumulative_bits,
        15
    );
    // No resubmitted history: only the authoritative scope can link these turns.
    assert!(a.chat(std::slice::from_ref(&clinical))?);
    assert_eq!(harness.count(), 3);
    assert!(!b.chat(std::slice::from_ref(&clinical))?);
    a.burn()?;
    assert_eq!(a.session.session_risk_summary()?, None);
    assert_eq!(b.session.session_risk_summary()?, Some(b_summary));
    assert!(!a.chat(std::slice::from_ref(&clinical))?);
    assert!(!b.chat(std::slice::from_ref(&place))?);
    let before = harness.count();
    assert!(b.chat(std::slice::from_ref(&role))?);
    assert_eq!(harness.count(), before);
    // After a burn a cumulative request reconstructs its own prior history.
    a.burn()?;
    assert!(a.chat(&[role, place, clinical])?);
    assert_eq!(harness.count(), before);
    Ok(())
}

#[test]
fn retries_and_equivalent_provider_histories_are_idempotent() -> Result {
    let harness = Harness::new(Default::default())?;
    let scope = harness.bind("retry")?;
    let history = [message("фельдшер"), message("Москва")];
    for (len, bits) in [(1, 9), (2, 15)] {
        for _ in 0..10 {
            assert!(!scope.chat(&history[..len])?);
            let state = scope
                .session
                .session_risk_summary()?
                .ok_or("missing summary")?;
            assert_eq!(
                (
                    state.unique_turns,
                    state.unique_attributes,
                    state.cumulative_bits
                ),
                (len, len, bits)
            );
        }
    }
    assert!(!scope.chat(&[
        json!({"role":"user","content":[{"type":"text","text":"  Москва "},{"ocr_text":"Москва"}]})
    ])?);
    let gemini = json!({"contents":[{"role":"user","parts":[{"text":"фельдшер"}]},{"parts":[{"text":"Москва"}]}]});
    assert!(!scope.post("application/json", &gemini.to_string())?);
    let summary = scope
        .session
        .session_risk_summary()?
        .ok_or("missing state")?;
    assert_eq!((summary.unique_turns, summary.cumulative_bits), (2, 15));
    assert_eq!(harness.count(), 22);
    assert!(scope.post("text/plain", "38 лет")?);
    assert!(scope.post("text/plain", "38 лет")?);
    assert_eq!(harness.count(), 22);
    Ok(())
}

#[test]
fn expires_and_saturates_on_real_requests() -> Result {
    let ttl = std::time::Duration::from_millis(500);
    let harness = Harness::new(broxy_vault::VaultConfig {
        ttl_ms: 500,
        ..Default::default()
    })?;
    let scope = harness.bind("expires")?;
    assert!(scope.post("text/plain", "село фельдшер миастения")?);
    std::thread::sleep(ttl + std::time::Duration::from_millis(50));
    assert!(!scope.post("text/plain", "село")?);
    assert_eq!(
        scope
            .session
            .session_risk_summary()?
            .ok_or("missing state")?
            .cumulative_bits,
        10
    );
    scope.burn()?;
    let mut history = (1..=64)
        .map(|age| message(&format!("{age} лет")))
        .collect::<Vec<_>>();
    assert!(!scope.chat(&history)?);
    let before = harness.count();
    history.push(message("65 лет"));
    assert!(scope.chat(&history)?);
    assert!(scope.chat(&history)?);
    assert_eq!(harness.count(), before);
    assert_eq!(
        scope
            .session
            .session_risk_summary()?
            .ok_or("missing state")?
            .verdict,
        broxy_proxy::domain::session_risk::Verdict::Saturated
    );
    Ok(())
}

#[test]
fn same_scope_listeners_share_risk_and_burn() -> Result {
    let harness = Harness::new(Default::default())?;
    let first = harness.bind("same")?;
    let second = harness.bind("same")?;
    assert!(!first.post("text/plain", "фельдшер Москва")?);
    assert!(second.post("text/plain", "миастения")?);
    assert_eq!(harness.count(), 1);
    first.burn()?;
    assert_eq!(second.session.session_risk_summary()?, None);
    assert!(!second.post("text/plain", "миастения")?);
    assert_eq!(harness.count(), 2);
    Ok(())
}

#[test]
fn access_or_try_init_calls_make_salt_once_per_live_namespace_and_reinitializes_on_burn_or_ttl()
-> Result {
    use broxy_proxy::domain::session_risk::{SessionRiskConfig, SessionRiskTable, Verdict};

    let mut table = SessionRiskTable::new(2usize.try_into()?, 50, SessionRiskConfig::default());
    let mut salt_calls = 0usize;

    for tick in 0..100u64 {
        let acc = table.access_or_try_init(
            10,
            tick,
            || -> std::result::Result<[u8; 32], &'static str> {
                salt_calls = salt_calls.saturating_add(1);
                Ok([7; 32])
            },
        )??;
        assert_eq!(acc.observe_turn("user", "фельдшер"), Verdict::Normal);
    }
    assert_eq!(salt_calls, 1);
    let live = table.summary(10, 99).ok_or("missing live namespace")?;
    assert_eq!((live.cumulative_bits, live.unique_turns), (9, 1));

    // After burn, make_salt MUST be invoked again and state MUST be reset.
    table.burn(10);
    for tick in 100..110u64 {
        let acc = table.access_or_try_init(
            10,
            tick,
            || -> std::result::Result<[u8; 32], &'static str> {
                salt_calls = salt_calls.saturating_add(1);
                Ok([8; 32])
            },
        )??;
        if tick == 100 {
            assert_eq!(acc.summary().cumulative_bits, 0);
        }
        assert_eq!(acc.observe_turn("user", "Москва"), Verdict::Normal);
    }
    assert_eq!(salt_calls, 2);
    assert_eq!(
        table
            .summary(10, 109)
            .ok_or("missing post-burn")?
            .cumulative_bits,
        6
    );

    // After TTL expiry (last expires = 109 + 50 = 159 <= 159), make_salt MUST be invoked again.
    let acc = table.access_or_try_init(
        10,
        159,
        || -> std::result::Result<[u8; 32], &'static str> {
            salt_calls = salt_calls.saturating_add(1);
            Ok([9; 32])
        },
    )??;
    assert_eq!(salt_calls, 3);
    assert_eq!(acc.summary().cumulative_bits, 0);

    // Fill capacity (2) with namespace 20 and verify error paths never evict live namespaces.
    let _ = table.access_or_try_init(
        20,
        159,
        || -> std::result::Result<[u8; 32], &'static str> {
            salt_calls = salt_calls.saturating_add(1);
            Ok([10; 32])
        },
    )??;
    assert_eq!(salt_calls, 4);

    assert!(
        table
            .access_or_try_init(
                30,
                159,
                || -> std::result::Result<[u8; 32], &'static str> { Err("entropy unavailable") }
            )
            .is_err()
    );
    assert!(
        table
            .access_or_try_init(
                30,
                159,
                || -> std::result::Result<[u8; 32], &'static str> { Ok([0; 32]) }
            )?
            .is_err()
    );
    assert!(table.summary(10, 159).is_some());
    assert!(table.summary(20, 159).is_some());

    // Live namespace must never invoke make_salt even when make_salt would fail.
    let _ = table.access_or_try_init(
        20,
        159,
        || -> std::result::Result<[u8; 32], &'static str> {
            Err("must not run for live namespace")
        },
    )??;
    assert_eq!(salt_calls, 4);
    Ok(())
}

#[test]
fn turn_index_tracks_1024_unique_turns_replays_and_latches_saturated_on_1025th() -> Result {
    use broxy_proxy::domain::session_risk::{
        MAX_TURNS, RiskSummary, SessionRiskAccumulator, SessionRiskConfig, Verdict,
    };

    let mut acc = SessionRiskAccumulator::new([42; 32], SessionRiskConfig::default())?;
    assert_eq!(acc.observe_turn("user", "Москва"), Verdict::Normal);
    assert_eq!(acc.observe_turn("user", "село"), Verdict::Normal);
    for i in 2..MAX_TURNS {
        assert_eq!(
            acc.observe_turn("user", &format!("нейтральное сообщение #{i}")),
            Verdict::Normal
        );
    }

    let expected_at_cap = RiskSummary {
        verdict: Verdict::Normal,
        cumulative_bits: 10,
        distinct_categories: 1,
        unique_turns: MAX_TURNS,
        unique_attributes: 2,
    };
    assert_eq!(acc.summary(), expected_at_cap);

    // Every seen turn (and whitespace/role-case normalized replays) must hit the O(1) index
    // without consuming capacity or triggering Saturated.
    assert_eq!(acc.observe_turn("  USER ", "  Москва  "), Verdict::Normal);
    assert_eq!(acc.observe_turn("User", "\tсело\n"), Verdict::Normal);
    for i in 2..MAX_TURNS {
        assert_eq!(
            acc.observe_turn("user", &format!("  нейтральное   сообщение  #{i}  ")),
            Verdict::Normal
        );
    }
    assert_eq!(acc.observe_turn("user", "   \t\n  "), Verdict::Normal);
    assert_eq!(acc.summary(), expected_at_cap);

    // The 1025th distinct turn MUST latch Saturated and preserve prior counters.
    assert_eq!(
        acc.observe_turn("user", "уникальный ход #1025"),
        Verdict::Saturated
    );
    let expected_saturated = RiskSummary {
        verdict: Verdict::Saturated,
        ..expected_at_cap
    };
    assert_eq!(acc.summary(), expected_saturated);

    // Replays after Saturated remain latched as Saturated.
    assert_eq!(acc.observe_turn("user", "Москва"), Verdict::Saturated);
    assert_eq!(
        acc.observe_turn("user", "нейтральное сообщение #2"),
        Verdict::Saturated
    );
    assert_eq!(acc.summary(), expected_saturated);
    Ok(())
}

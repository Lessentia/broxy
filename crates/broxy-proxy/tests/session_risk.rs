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

#[test]
fn two_session_ids_isolate_risk_escalation_saturation_and_reset_freshly() -> Result {
    use broxy_proxy::domain::session_risk::{RiskSummary, Verdict};

    let harness = Harness::new(Default::default())?;
    let session_a = harness.bind("iso-session-a")?;
    let session_b = harness.bind("iso-session-b")?;

    assert_eq!(session_a.session.session_risk_summary()?, None);
    assert_eq!(session_b.session.session_risk_summary()?, None);

    // Escalate session A across 3 categories (9 + 6 + 10 = 25 bits).
    assert!(!session_a.chat(&[message("фельдшер")])?);
    assert!(!session_a.chat(&[message("Москва")])?);
    let upstream_before_block = harness.count();
    assert!(session_a.chat(&[message("миастения")])?);
    assert_eq!(harness.count(), upstream_before_block);
    assert_eq!(
        session_a.session.session_risk_summary()?,
        Some(RiskSummary {
            verdict: Verdict::Escalate,
            cumulative_bits: 25,
            distinct_categories: 3,
            unique_turns: 3,
            unique_attributes: 3,
        })
    );

    // Session B MUST remain completely untouched and unblocked by session A's escalation.
    assert_eq!(session_b.session.session_risk_summary()?, None);
    assert!(!session_b.chat(&[message("миастения")])?);
    assert!(!session_b.chat(&[message("Москва")])?);
    let b_mid = RiskSummary {
        verdict: Verdict::Normal,
        cumulative_bits: 16,
        distinct_categories: 2,
        unique_turns: 2,
        unique_attributes: 2,
    };
    assert_eq!(session_b.session.session_risk_summary()?, Some(b_mid));

    // Session A remains escalated even after session B traffic.
    let upstream_before_repeat = harness.count();
    assert!(session_a.chat(&[message("нейтральный запрос")])?);
    assert_eq!(harness.count(), upstream_before_repeat);

    // Burning session A MUST reset A freshly without leaving traces in B.
    session_a.burn()?;
    assert_eq!(session_a.session.session_risk_summary()?, None);
    assert_eq!(session_b.session.session_risk_summary()?, Some(b_mid));

    assert!(!session_a.chat(&[message("село")])?);
    assert_eq!(
        session_a.session.session_risk_summary()?,
        Some(RiskSummary {
            verdict: Verdict::Normal,
            cumulative_bits: 10,
            distinct_categories: 1,
            unique_turns: 1,
            unique_attributes: 1,
        })
    );

    // Saturate session A (65 distinct attributes) and verify B still stays Normal.
    session_a.burn()?;
    let mut ages: Vec<serde_json::Value> =
        (1..=64).map(|age| message(&format!("{age} лет"))).collect();
    assert!(!session_a.chat(&ages)?);
    ages.push(message("65 лет"));
    assert!(session_a.chat(&ages)?);
    assert_eq!(
        session_a
            .session
            .session_risk_summary()?
            .ok_or("missing saturated A")?
            .verdict,
        Verdict::Saturated
    );
    assert!(!session_b.chat(&[message("обычный вопрос без признаков")])?);
    assert_eq!(
        session_b.session.session_risk_summary()?,
        Some(RiskSummary {
            unique_turns: 3,
            ..b_mid
        })
    );

    // A brand-new SessionId starts with fresh state while A is Saturated and B holds 16 bits.
    let session_c = harness.bind("iso-session-c")?;
    assert_eq!(session_c.session.session_risk_summary()?, None);
    assert!(!session_c.chat(&[message("миастения")])?);
    assert_eq!(
        session_c.session.session_risk_summary()?,
        Some(RiskSummary {
            verdict: Verdict::Normal,
            cumulative_bits: 10,
            distinct_categories: 1,
            unique_turns: 1,
            unique_attributes: 1,
        })
    );

    // Burning session B leaves C intact and A saturated.
    session_b.burn()?;
    assert_eq!(session_b.session.session_risk_summary()?, None);
    assert_eq!(
        session_c
            .session
            .session_risk_summary()?
            .ok_or("missing C after B burn")?
            .cumulative_bits,
        10
    );
    assert_eq!(
        session_a
            .session
            .session_risk_summary()?
            .ok_or("missing A after B burn")?
            .verdict,
        Verdict::Saturated
    );
    Ok(())
}

struct MainRefRiskAccumulator {
    escalate_bits: u16,
    min_categories: usize,
    salt: [u8; 32],
    category_bits: [u16; broxy_ru_pii::domain::session_risk::CATEGORY_COUNT],
    attributes: Vec<[u8; 16]>,
    seen_turn_hashes: Vec<[u8; 16]>,
    verdict: broxy_proxy::domain::session_risk::Verdict,
}

impl MainRefRiskAccumulator {
    fn new(salt: [u8; 32], escalate_bits: u16, min_categories: usize) -> Self {
        Self {
            escalate_bits,
            min_categories,
            salt,
            category_bits: [0; broxy_ru_pii::domain::session_risk::CATEGORY_COUNT],
            attributes: Vec::new(),
            seen_turn_hashes: Vec::new(),
            verdict: broxy_proxy::domain::session_risk::Verdict::Normal,
        }
    }

    fn fingerprint(salt: &[u8; 32], domain: &[u8], label: &[u8], value: &str) -> [u8; 16] {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, salt);
        let mut ctx = ring::hmac::Context::with_key(&key);
        ctx.update(domain);
        ctx.update(&label.len().to_le_bytes());
        ctx.update(label);
        ctx.update(value.as_bytes());
        let tag = ctx.sign();
        let mut prefix = [0u8; 16];
        for (out, byte) in prefix.iter_mut().zip(tag.as_ref()) {
            *out = *byte;
        }
        prefix
    }

    fn summary(&self) -> broxy_proxy::domain::session_risk::RiskSummary {
        broxy_proxy::domain::session_risk::RiskSummary {
            verdict: self.verdict,
            cumulative_bits: self.category_bits.iter().sum(),
            distinct_categories: self.category_bits.iter().filter(|&&n| n != 0).count(),
            unique_turns: self.seen_turn_hashes.len(),
            unique_attributes: self.attributes.len(),
        }
    }

    fn observe_turn(
        &mut self,
        role: &str,
        text: &str,
    ) -> broxy_proxy::domain::session_risk::Verdict {
        use broxy_proxy::domain::session_risk::{MAX_TURNS, Verdict};
        use broxy_ru_pii::domain::session_risk::{CATEGORY_COUNT, extract_turn_signals};

        if self.verdict != Verdict::Normal {
            return self.verdict;
        }
        let mut normalized = String::with_capacity(text.len());
        for token in text.split_whitespace() {
            if !normalized.is_empty() {
                normalized.push(' ');
            }
            normalized.push_str(token);
        }
        let role = role.trim().to_ascii_lowercase();
        let id = Self::fingerprint(&self.salt, b"turn", role.as_bytes(), &normalized);
        if normalized.is_empty() || self.seen_turn_hashes.contains(&id) {
            return self.verdict;
        }
        if self.seen_turn_hashes.len() >= MAX_TURNS {
            self.verdict = Verdict::Saturated;
            return self.verdict;
        }
        self.seen_turn_hashes.push(id);
        let mut out = [None; CATEGORY_COUNT];
        extract_turn_signals(
            &normalized,
            |cat, key| Self::fingerprint(&self.salt, b"attribute", &cat.index().to_le_bytes(), key),
            &mut out,
        );
        for signal in out.into_iter().flatten() {
            if self.attributes.contains(&signal.bucket_tag) {
                continue;
            }
            if self.attributes.len() >= 64 {
                self.verdict = Verdict::Saturated;
                return self.verdict;
            }
            self.attributes.push(signal.bucket_tag);
            if let Some(bits) = self.category_bits.get_mut(signal.category.index()) {
                *bits = bits
                    .saturating_add(signal.bits)
                    .min(signal.category.max_bits());
            }
        }
        let summary = self.summary();
        if summary.cumulative_bits >= self.escalate_bits
            && summary.distinct_categories >= self.min_categories
        {
            self.verdict = Verdict::Escalate;
        }
        self.verdict
    }
}

#[test]
fn session_risk_table_isolates_namespaces_salts_and_matches_main_reference() -> Result {
    use broxy_proxy::domain::session_risk::{
        MAX_TURNS, RiskSummary, SessionRiskAccumulator, SessionRiskConfig, SessionRiskTable,
        Verdict,
    };

    // 1. Distinct namespaces get distinct salts lazily and never cross-contaminate on escalate/burn/TTL.
    let mut table = SessionRiskTable::new(4usize.try_into()?, 100, SessionRiskConfig::default());
    let mut issued_salts: Vec<(u32, u8)> = Vec::new();
    let mut next_salt = 1u8;

    for ns in [1u32, 2, 3] {
        let _ = table.access_or_try_init(
            ns,
            0,
            || -> std::result::Result<[u8; 32], &'static str> {
                let s = next_salt;
                next_salt = next_salt.saturating_add(1);
                issued_salts.push((ns, s));
                Ok([s; 32])
            },
        )??;
    }
    assert_eq!(issued_salts, vec![(1, 1), (2, 2), (3, 3)]);

    // Escalate ns=1 while keeping ns=2 and ns=3 untouched; no extra make_salt calls.
    for text in ["фельдшер", "Москва", "миастения"] {
        let acc = table.access_or_try_init(
            1,
            10,
            || -> std::result::Result<[u8; 32], &'static str> {
                Err("live namespace must not re-init")
            },
        )??;
        let _ = acc.observe_turn("user", text);
    }
    assert_eq!(
        table.summary(1, 10).ok_or("missing ns 1")?.verdict,
        Verdict::Escalate
    );
    assert_eq!(
        table.summary(2, 10),
        Some(RiskSummary {
            verdict: Verdict::Normal,
            cumulative_bits: 0,
            distinct_categories: 0,
            unique_turns: 0,
            unique_attributes: 0,
        })
    );

    // Observe in ns=3 at t=50 so ns=3 stays live past t=100 while ns=2 expires at t=100.
    let acc3 =
        table.access_or_try_init(3, 50, || -> std::result::Result<[u8; 32], &'static str> {
            Err("live ns 3 must not re-init")
        })??;
    assert_eq!(acc3.observe_turn("user", "село"), Verdict::Normal);

    // Burn ns=1 -> ns=1 reinitializes with a brand-new salt (4 != 1) and clean summary.
    table.burn(1);
    let acc1_fresh =
        table.access_or_try_init(1, 60, || -> std::result::Result<[u8; 32], &'static str> {
            let s = next_salt;
            next_salt = next_salt.saturating_add(1);
            issued_salts.push((1, s));
            Ok([s; 32])
        })??;
    assert_eq!(acc1_fresh.summary().verdict, Verdict::Normal);
    assert_eq!(acc1_fresh.summary().cumulative_bits, 0);

    // At t=100 ns=2 expires (0 + 100 <= 100), while ns=3 (expires 150) stays live.
    let acc2_fresh = table.access_or_try_init(
        2,
        100,
        || -> std::result::Result<[u8; 32], &'static str> {
            let s = next_salt;
            next_salt = next_salt.saturating_add(1);
            issued_salts.push((2, s));
            Ok([s; 32])
        },
    )??;
    assert_eq!(acc2_fresh.summary().unique_turns, 0);
    assert_eq!(
        table
            .summary(3, 100)
            .ok_or("lost live ns 3")?
            .cumulative_bits,
        10
    );
    assert_eq!(issued_salts, vec![(1, 1), (2, 2), (3, 3), (1, 4), (2, 5)]);

    // 2. Deterministic byte-level/state parity with `main` reference across escalation,
    //    replays, 1024-turn cap saturation, and 64-attribute cap saturation.
    let salt = [0x5A; 32];
    let mut fast = SessionRiskAccumulator::new(salt, SessionRiskConfig::default())?;
    let mut reference = MainRefRiskAccumulator::new(salt, 18, 2);
    let escalation_script = [
        ("user", "   "),
        ("user", "фельдшер"),
        ("  USER ", "  фельдшер  "),
        ("assistant", "фельдшер"),
        ("user", "Москва"),
        ("user", "нейтральный текст"),
        ("user", "миастения"),
        ("user", "повтор после эскалации"),
    ];
    for (role, text) in escalation_script {
        assert_eq!(
            fast.observe_turn(role, text),
            reference.observe_turn(role, text),
            "verdict diverged on ({role}, {text})"
        );
        assert_eq!(fast.summary(), reference.summary());
    }

    let mut fast_turns = SessionRiskAccumulator::new([0x33; 32], SessionRiskConfig::default())?;
    let mut ref_turns = MainRefRiskAccumulator::new([0x33; 32], 18, 2);
    for i in 0..MAX_TURNS {
        let text = if i == 0 {
            "Москва".to_owned()
        } else {
            format!("ход паритета #{i}")
        };
        assert_eq!(
            fast_turns.observe_turn("user", &text),
            ref_turns.observe_turn("user", &text)
        );
        assert_eq!(fast_turns.summary(), ref_turns.summary());
    }
    for (role, text) in [
        ("USER", "  Москва "),
        ("user", "ход паритета #511"),
        ("user", "ход паритета #1023"),
        ("user", "   \t "),
        ("user", "переполнение #1025"),
        ("user", "Москва"),
    ] {
        assert_eq!(
            fast_turns.observe_turn(role, text),
            ref_turns.observe_turn(role, text)
        );
        assert_eq!(fast_turns.summary(), ref_turns.summary());
    }

    let mut fast_attrs = SessionRiskAccumulator::new([0x77; 32], SessionRiskConfig::default())?;
    let mut ref_attrs = MainRefRiskAccumulator::new([0x77; 32], 18, 2);
    for age in 1..=66usize {
        let text = format!("{age} лет");
        assert_eq!(
            fast_attrs.observe_turn("user", &text),
            ref_attrs.observe_turn("user", &text)
        );
        assert_eq!(fast_attrs.summary(), ref_attrs.summary());
    }
    Ok(())
}

use super::*;

pub(super) fn private(value: &dyn std::fmt::Debug) {
    let printed = format!("{value:?} {value:#?}");
    for marker in [MARKER, "sess_a", "sess_b"] {
        assert!(!printed.contains(marker), "payload or token in Debug");
    }
}

// The retained row can be intact even when the command has more output.
#[derive(Clone, Copy)]
pub(super) enum LogExtent {
    Complete,
    CaptureCut,
    RowCut,
}

impl History {
    pub(super) fn verify(&mut self) -> TestResult {
        let mut totals = [0; 4];
        for lane in 0..3 {
            let scope = scope(lane)?;
            private(&scope);
            let stats = self.call(lane, IpcRequest::Stats)?;
            let owner = &self.lanes[lane];
            let tainted = owner
                .values
                .values()
                .filter(|(_, _, kind)| *kind == RefKind::Secret)
                .count();
            assert!(
                matches!(stats, IpcResponse::Stats { live_entries, tainted_entries, mlocked_entries, burned_total, logs_stored }
                if live_entries == owner.values.len() && tainted_entries == tainted && mlocked_entries <= live_entries
                && burned_total == owner.burned && logs_stored == owner.logs.len())
            );
            let actual = &self.actor.states[&scope];
            private(&actual.vault);
            assert_eq!(actual.vault.stats().sealed, owner.sealed);
            assert_eq!(actual.vault.retained_bytes(), owner.vault_bytes());
            assert_eq!(actual.logs.total_bytes(), owner.log_bytes());
            totals[0] += actual.vault.entry_count();
            totals[1] += actual.vault.retained_bytes();
            totals[2] += actual.logs.len();
            totals[3] += actual.logs.total_bytes();
            self.verify_reads(lane)?;
        }
        assert!(totals[0] <= VAULT_ENTRIES && totals[1] <= BYTES);
        assert!(totals[2] <= LOG_ENTRIES && totals[3] <= BYTES);
        Ok(())
    }

    fn verify_reads(&mut self, lane: usize) -> TestResult {
        let resolve = |h: &str| IpcRequest::ResolveCleanHandle { handle: h.into() };
        let slice = |h: &str| IpcRequest::LogSlice {
            handle: h.into(),
            start: 1,
            end: 1,
        };
        let grep = |h: &str| IpcRequest::LogGrep {
            handle: h.into(),
            pattern: "event".into(),
            max_matches: 1,
        };
        let missing = [
            self.call(lane, resolve(MISSING))?,
            self.call(lane, slice(MISSING))?,
            self.call(lane, grep(MISSING))?,
        ];
        assert!(
            missing
                .iter()
                .all(|r| matches!(r, IpcResponse::Error { .. }))
        );
        for (issuer, log, h) in self.handles.clone() {
            // Even an accidental collision in another map must behave exactly like a miss.
            let owner = (issuer == lane).then_some(&self.lanes[lane]);
            if log {
                let expected = owner
                    .and_then(|map| map.logs.iter().find(|(k, _, _, _)| *k == h))
                    .map(|(_, text, _, extent)| (text, *extent));
                let incomplete =
                    expected.is_some_and(|(_, extent)| !matches!(extent, LogExtent::Complete));
                let expected_slice = expected.map(|(text, extent)| IpcResponse::Text {
                    text: if matches!(extent, LogExtent::RowCut) {
                        format!("1: {text}\n[broxy log truncated: retained lines 1..=1]\n")
                    } else {
                        format!("1: {text}\n")
                    },
                });
                let expected_grep = expected.map(|(text, extent)| IpcResponse::GrepHits {
                    hits: vec![IpcGrepHit {
                        line_number: 1,
                        text: text.clone(),
                    }],
                    notice: (!matches!(extent, LogExtent::Complete))
                        .then(|| "capture incomplete: searched retained lines only".to_owned()),
                });
                assert_eq!(
                    self.call(lane, slice(&h))?,
                    expected_slice.unwrap_or_else(|| missing[1].clone())
                );
                let disclosed = expected_grep.unwrap_or_else(|| missing[2].clone());
                let legacy = self.call(lane, grep(&h))?;
                if incomplete {
                    assert_eq!(
                        legacy,
                        IpcResponse::error(
                            IpcErrorCode::InvalidRequest,
                            "partial log requires log_grep_notice.v1 or log grep with --from/-C/--max-bytes",
                        )
                    );
                } else {
                    assert_eq!(legacy, disclosed);
                }
                let request = IpcRequest::LogGrepDisclosed {
                    handle: h,
                    pattern: "event".into(),
                    max_matches: 1,
                };
                assert_eq!(self.call(lane, request)?, disclosed);
            } else {
                let expected = owner
                    .and_then(|map| {
                        map.values
                            .iter()
                            .find(|(_, (k, _, kind))| *k == h && *kind != RefKind::Secret)
                    })
                    .map(|(raw, _)| IpcResponse::Text { text: raw.clone() });
                assert_eq!(
                    self.call(lane, resolve(&h))?,
                    expected.unwrap_or_else(|| missing[0].clone())
                );
            }
        }
        Ok(())
    }
}

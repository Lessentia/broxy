//! Per-session log/capture expiry tracking, shared budgets, and actor template settings.

use std::collections::BTreeSet;

use super::*;

pub(super) enum StateActivity {
    Standard,
    CaptureChunk,
}

/// Conservative lower-bound deadline tracker for a single namespace's logs and captures.
pub(super) struct StateDeadlines {
    logs: BTreeSet<u64>,
    captures: BTreeSet<u64>,
}

impl StateDeadlines {
    pub(super) fn new() -> Self {
        Self {
            logs: BTreeSet::new(),
            captures: BTreeSet::new(),
        }
    }

    pub(super) fn clear(&mut self) {
        self.logs.clear();
        self.captures.clear();
    }

    pub(super) fn prune_and_next(
        &mut self,
        now: u64,
        logs: &LogStore,
        captures: &capture::CaptureMap,
    ) -> u64 {
        let log_next = prune_set(&mut self.logs, now, logs.len());
        let capture_next = prune_set(&mut self.captures, now, captures.len());
        log_next.min(capture_next)
    }
}

fn prune_set(set: &mut BTreeSet<u64>, now: u64, live_count: usize) -> u64 {
    if live_count == 0 {
        set.clear();
        u64::MAX
    } else {
        set.retain(|&ts| ts > now);
        set.first().copied().unwrap_or(now)
    }
}

pub(super) fn sync_state_deadlines(
    state: &mut ActorState,
    log_seq_before: u32,
    activity: StateActivity,
    now: u64,
    log_ttl_ms: u64,
) -> u64 {
    let mut next = state.vault.next_expiry_ms();
    if state.logs.is_empty() {
        state.deadlines.logs.clear();
    } else if state.log_seq != log_seq_before {
        let exp = now.saturating_add(log_ttl_ms);
        let _inserted = state.deadlines.logs.insert(exp);
        next = next.min(exp);
    }
    if state.captures.is_empty() {
        state.deadlines.captures.clear();
    } else if matches!(activity, StateActivity::CaptureChunk) {
        let exp = now.saturating_add(capture::CAPTURE_TTL_MS);
        let _inserted = state.deadlines.captures.insert(exp);
        next = next.min(exp);
    }
    next
}

/// Within a single owner, LogStore evicts FIFO. Siblings' entries and bytes are reserved.
pub(super) struct LogBudget {
    pub(super) limits: LogStoreConfig,
    pub(super) sibling_entries: usize,
    pub(super) sibling_bytes: usize,
}

impl LogBudget {
    pub(super) fn new(limits: LogStoreConfig) -> Self {
        Self {
            limits,
            sibling_entries: 0,
            sibling_bytes: 0,
        }
    }

    pub(super) fn admits(&self, own: &LogStore, incoming: usize) -> bool {
        let entries = self.sibling_entries + own.len();
        let used = self.sibling_bytes + own.total_bytes();
        (self.sibling_entries == 0 || entries < self.limits.max_entries)
            && (self.sibling_bytes == 0
                || incoming <= self.limits.max_total_bytes.saturating_sub(used))
    }
}

pub(super) struct SessionSettings {
    pub(super) vault_cfg: VaultConfig,
    pub(super) log_cfg: LogStoreConfig,
    pub(super) policy: ScanPolicy,
    pub(super) spin_cfg: AntiSpinConfig,
    pub(super) engine: Arc<ScannerEngine>,
}

impl SessionSettings {
    pub(super) fn state(&self, now: u64, vault: Vault) -> ActorState {
        ActorState {
            idle_until: now.saturating_add(self.vault_cfg.ttl_ms),
            deadlines: StateDeadlines::new(),
            vault,
            logs: LogStore::with_config(self.log_cfg),
            captures: capture::CaptureMap::new(),
            log_budget: LogBudget::new(self.log_cfg),
            log_seq: 0,
            spin: AntiSpinDetector::new(self.spin_cfg),
            leak_check: checks::LeakCheckBudget::default(),
            engine: Arc::clone(&self.engine),
            policy: self.policy,
            digest_cfg: DigestConfig::default(),
        }
    }
}

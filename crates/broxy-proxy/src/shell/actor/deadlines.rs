//! Per-session log/capture expiry tracking, shared budgets, and actor container types.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use broxy_logzoom::{DigestConfig, LogStore, LogStoreConfig};
use broxy_ops::{AntiSpinConfig, AntiSpinDetector};
use broxy_scanner::{ScanPolicy, ScannerEngine};
use broxy_vault::{SessionScope, Vault, VaultConfig};

use super::{ActorState, capture, checks, ru_bridge, sessions};
use crate::domain::ipc::CheckToken;
use crate::domain::session_risk::SessionRiskTable;

/// One actor owns all namespaces. The scanner tables are immutable and shared.
pub(super) struct Sessions {
    pub(super) last_namespace: u32,
    pub(super) next_sweep_ms: u64,
    pub(super) states: HashMap<SessionScope, ActorState>,
    pub(super) risk: SessionRiskTable,
    pub(super) check_tokens: HashMap<CheckToken, sessions::IssuedCheckToken>,
    pub(super) attached_ru: Vec<ru_bridge::AttachedRuGuard>,
    pub(super) settings: SessionSettings,
}

impl ActorState {
    pub(super) fn after_command(&mut self, log_seq_before: u32, now: u64) -> u64 {
        if self.log_seq != log_seq_before && !self.logs.is_empty() {
            // One command stores at most one log. Sequence numbers distinguish equal deadlines.
            let expiry = now.saturating_add(self.log_budget.limits.ttl_ms);
            let _inserted = self.log_deadlines.insert((expiry, self.log_seq));
        }
        self.reconcile_deadlines()
    }

    pub(super) fn reconcile_deadlines(&mut self) -> u64 {
        // A fixed TTL and monotonic clock put expiry and FIFO eviction in the same order.
        // A single write can evict several logs to satisfy the byte budget.
        while self.log_deadlines.len() > self.logs.len() {
            let _removed = self.log_deadlines.pop_first();
        }
        let log = self.log_deadlines.first().map_or(u64::MAX, |&(ts, _)| ts);
        log.min(self.next_capture_expiry_ms())
            .min(self.vault.next_expiry_ms())
    }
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
            log_deadlines: BTreeSet::new(),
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

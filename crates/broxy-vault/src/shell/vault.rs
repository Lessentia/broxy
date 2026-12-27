//! Single-owner in-memory session vault with monotonic TTL expiration, deduplication,
//! dedicated page-locked storage, and atomic burn-and-reseed transitions.

use std::collections::HashMap;
use std::fmt;
mod clock;
mod leak_check;
mod leak_index;
mod scoped;
mod storage;
pub use clock::{Millis, MonotonicClock};
pub use leak_check::MIN_VAULT_CHECK_SECRET_LEN;
pub use storage::{VaultConfig, VaultStats};
use crate::domain::error::VaultError;
use crate::domain::handle::{RefHandle, RefKind};
use crate::domain::salt::SessionSalt;
use crate::domain::scoped::SinkPolicy;
use crate::shell::mlock::{LockStatus, MlockedBuffer};
use leak_index::LeakPrefixIndex;
use storage::{compute_dedup_key, fresh_session_salt};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VaultLifecycle {
    Active,
    Sealed,
}

struct VaultEntry {
    handle: RefHandle,
    buffer: MlockedBuffer,
    expires_at_ms: Millis,
    dedup_key: [u8; 32],
}

/// Zero-trace single-owner in-memory vault.
pub struct Vault {
    config: VaultConfig,
    sink_policy: SinkPolicy,
    byte_limit: usize,
    retained_bytes: usize,
    tainted_count: usize,
    mlocked_count: usize,
    next_expiry_ms: Millis,
    lifecycle: VaultLifecycle,
    namespace: Option<std::num::NonZeroU32>,
    generation: u16,
    salt: SessionSalt,
    entries: HashMap<String, VaultEntry>,
    dedup_index: HashMap<[u8; 32], String>,
    leak_index: Option<Box<LeakPrefixIndex>>,
    burned_total: usize,
}

const MAX_GENERATION: u16 = 0x0fff;

impl Vault {
    /// Checks that a salted write can proceed, including when issuing external log handles.
    pub fn ensure_active(&self) -> Result<(), VaultError> {
        match self.lifecycle {
            VaultLifecycle::Active => Ok(()),
            VaultLifecycle::Sealed => Err(VaultError::Sealed),
        }
    }

    /// Burns before requesting new entropy. A failed source leaves the vault sealed.
    pub fn burn_and_reseed_with(&mut self, fresh_salt: impl FnOnce() -> Result<SessionSalt, VaultError>) -> Result<usize, VaultError> {
        let burned = self.burn();
        let Some(next) = self.generation.checked_add(1).filter(|&g| g <= MAX_GENERATION) else {
            return Err(VaultError::Sealed);
        };
        self.salt = fresh_salt()?;
        self.generation = next;
        self.lifecycle = VaultLifecycle::Active;
        Ok(burned)
    }

    pub fn new(config: VaultConfig) -> Result<Self, VaultError> {
        Ok(Self::with_salt(config, fresh_session_salt()?))
    }

    /// Scoped IDs embed namespace + generation (15/19/23 hex chars, disjoint from legacy 4/8/16).
    pub fn new_scoped(config: VaultConfig, ns: std::num::NonZeroU32) -> Result<Self, VaultError> {
        let mut vault = Self::new(config)?;
        vault.namespace = Some(ns);
        Ok(vault)
    }

    pub fn derive_handle_id(&self, kind: RefKind, value: &[u8], disambiguator: u32) -> String {
        let id = self.salt.derive_hex_id(kind, value, disambiguator);
        match (self.namespace, self.generation, kind) {
            (Some(ns), g, RefKind::Log) => format!("{ns:08x}{g:03x}{disambiguator:08x}{id:.4}"),
            (Some(ns), g, RefKind::Secret | RefKind::Pem | RefKind::Jwt | RefKind::Pii | RefKind::Org | RefKind::Patient | RefKind::Account) => {
                format!("{ns:08x}{g:03x}{id:.8}")
            }
            (Some(ns), g, _) => format!("{ns:08x}{g:03x}{id:.4}"),
            (None, 0, RefKind::Log) => format!("{disambiguator:08x}{id:.8}"),
            (None, 0, _) => id,
            (None, g, RefKind::Log) => format!("{g:03x}{disambiguator:08x}{id:.8}"),
            (None, g, _) => format!("{g:03x}{id:.10}"),
        }
    }

    #[must_use]
    pub fn with_salt(config: VaultConfig, salt: SessionSalt) -> Self {
        Self {
            config,
            sink_policy: SinkPolicy::deny_all(),
            byte_limit: usize::MAX,
            retained_bytes: 0,
            tainted_count: 0,
            mlocked_count: 0,
            next_expiry_ms: Millis::from(u64::MAX),
            lifecycle: VaultLifecycle::Active,
            namespace: None,
            generation: 0,
            salt,
            entries: HashMap::new(),
            dedup_index: HashMap::new(),
            leak_index: None,
            burned_total: 0,
        }
    }

    /// Earliest known entry expiration timestamp in monotonic milliseconds (`u64::MAX` if empty).
    #[must_use]
    pub fn next_expiry_ms(&self) -> u64 {
        u64::from(self.next_expiry_ms)
    }

    /// The daemon assigns each scope the capacity left after accounting for its siblings.
    pub fn set_storage_limits(&mut self, entries: usize, bytes: usize) {
        self.config.max_entries = entries;
        self.byte_limit = bytes;
    }

    pub fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Stores `raw` under a session-salted typed handle, deduplicating identical `(kind, raw)`.
    pub fn put(&mut self, kind: RefKind, raw: &[u8], now_ms: u64) -> Result<RefHandle, VaultError> {
        self.ensure_active()?;
        if raw.is_empty() {
            return Err(VaultError::EmptyValue);
        }
        let dedup_key = compute_dedup_key(kind, raw);
        let prior = self
            .dedup_index
            .get(&dedup_key)
            .and_then(|key| self.entries.get_mut(key));
        let had_prior = prior.is_some();
        let expires_at_ms = Millis::from(now_ms.saturating_add(self.config.ttl_ms));
        if let Some(entry) = prior
            && entry.expires_at_ms > Millis::from(now_ms)
        {
            entry.expires_at_ms = expires_at_ms;
            self.next_expiry_ms = self.next_expiry_ms.min(expires_at_ms);
            return Ok(entry.handle.clone());
        }

        let fits_bytes = raw.len() <= self.byte_limit.saturating_sub(self.retained_bytes);
        if had_prior || !fits_bytes || self.entries.len() >= self.config.max_entries {
            self.evict_expired(now_ms);
        }
        if self.entries.len() >= self.config.max_entries {
            return Err(VaultError::CapacityExceeded {
                limit: self.config.max_entries,
            });
        }
        if raw.len() > self.byte_limit.saturating_sub(self.retained_bytes) {
            return Err(VaultError::CapacityExceeded {
                limit: self.byte_limit,
            });
        }
        let handle = self.allocate_unique_handle(kind, raw)?;
        let buffer = MlockedBuffer::try_new(raw, self.config.mlock_policy)?;
        self.insert_entry(handle.clone(), buffer, expires_at_ms, dedup_key);
        Ok(handle)
    }

    fn insert_entry(
        &mut self,
        handle: RefHandle,
        buffer: MlockedBuffer,
        expires_at_ms: Millis,
        dedup_key: [u8; 32],
    ) {
        let lookup_key = handle.lookup_key();
        let is_tainted = handle.is_tainted();
        let is_mlocked = matches!(buffer.lock_status(), LockStatus::Locked);
        if let Some(index) = &mut self.leak_index
            && is_tainted
        {
            index.insert(&lookup_key, buffer.as_bytes());
        }
        self.retained_bytes += buffer.len();
        self.tainted_count += usize::from(is_tainted);
        self.mlocked_count += usize::from(is_mlocked);
        self.next_expiry_ms = self.next_expiry_ms.min(expires_at_ms);
        self.dedup_index.insert(dedup_key, lookup_key.clone());
        let entry = VaultEntry {
            handle,
            buffer,
            expires_at_ms,
            dedup_key,
        };
        self.entries.insert(lookup_key, entry);
    }

    /// Returns true if `handle` matches a live, unexpired entry actually stored in this vault
    /// with an identical wire string (prevents forged handles or smuggled preview metadata).
    pub fn contains_live(&mut self, handle: &RefHandle, now_ms: u64) -> bool {
        self.live_entry(&handle.lookup_key(), now_ms)
            .is_some_and(|entry| entry.handle == *handle)
    }

    /// Consumes a single-use authorization and checks the current vault lifetime.
    pub fn resolve_clean(&mut self, cap: crate::CleanResolveCap, now_ms: u64) -> Result<&[u8], VaultError> {
        self.resolve_raw(&cap.into_handle(), now_ms)
    }

    pub(super) fn resolve_raw(&mut self, handle: &RefHandle, now_ms: u64) -> Result<&[u8], VaultError> {
        let key = handle.lookup_key();
        self.live_entry(&key, now_ms)
            .map(|entry| entry.buffer.as_bytes())
            .ok_or(VaultError::NotFound(key))
    }

    fn live_entry(&mut self, key: &str, now_ms: u64) -> Option<&VaultEntry> {
        if self
            .entries
            .get(key)
            .is_some_and(|e| e.expires_at_ms <= Millis::from(now_ms))
        {
            self.evict_expired(now_ms);
        }
        self.entries.get(key)
    }

    /// Evicts and zeroizes all entries whose TTL has elapsed at `now_ms`.
    pub fn evict_expired(&mut self, now_ms: u64) -> usize {
        let now = Millis::from(now_ms);
        if self.entries.is_empty() || now < self.next_expiry_ms {
            return 0;
        }
        let before = self.entries.len();
        let mut evicted_tainted = false;
        for (key, entry) in self.entries.extract_if(|_, entry| entry.expires_at_ms <= now) {
            self.retained_bytes -= entry.buffer.len();
            self.dedup_index.remove(&entry.dedup_key);
            self.mlocked_count -= usize::from(matches!(entry.buffer.lock_status(), LockStatus::Locked));
            if entry.handle.is_tainted() {
                self.tainted_count -= 1;
                evicted_tainted = true;
                if let Some(index) = &mut self.leak_index {
                    index.remove(&key, entry.buffer.as_bytes());
                }
            }
            // Dropping the removed entry burns its page-owned buffer.
        }
        if evicted_tainted {
            if self.tainted_count == 0 {
                self.leak_index = None;
            } else if let Some(index) = &mut self.leak_index {
                index.rebuild_bloom();
            }
        }
        self.next_expiry_ms = self
            .entries
            .values()
            .map(|entry| entry.expires_at_ms)
            .fold(Millis::from(u64::MAX), Millis::min);
        let count = before - self.entries.len();
        self.burned_total = self.burned_total.saturating_add(count);
        count
    }

    /// Immediately zeroizes every stored entry, destroys the session salt, and seals the vault.
    pub fn burn(&mut self) -> usize {
        let count = self.entries.len();
        self.entries.clear(); // Dropping each MlockedBuffer burns and releases its own pages.
        self.retained_bytes = 0;
        self.tainted_count = 0;
        self.mlocked_count = 0;
        self.next_expiry_ms = Millis::from(u64::MAX);
        self.leak_index = None;
        self.dedup_index.clear();
        self.salt.burn();
        self.lifecycle = VaultLifecycle::Sealed;
        self.burned_total = self.burned_total.saturating_add(count);
        count
    }

    /// Atomic single-transition burn + fresh session reseed.
    /// If fresh OS entropy fails, the vault stays [`VaultLifecycle::Sealed`] and returns `Err`.
    pub fn burn_and_reseed(&mut self) -> Result<usize, VaultError> {
        self.burn_and_reseed_with(fresh_session_salt)
    }

    /// Returns the active session salt (read-only borrow for optional experimental modules).
    #[must_use]
    pub const fn session_salt(&self) -> &SessionSalt {
        &self.salt
    }

    /// Returns non-secret vault statistics.
    #[must_use]
    pub fn stats(&self) -> VaultStats {
        VaultStats {
            live_entries: self.entries.len(),
            tainted_entries: self.tainted_count,
            mlocked_entries: self.mlocked_count,
            burned_total: self.burned_total,
            sealed: matches!(self.lifecycle, VaultLifecycle::Sealed),
        }
    }

    fn allocate_unique_handle(&self, kind: RefKind, raw: &[u8]) -> Result<RefHandle, VaultError> {
        for disambiguator in 0u32..256u32 {
            let hex_id = self.derive_handle_id(kind, raw, disambiguator);
            let candidate = RefHandle::build(kind, &hex_id, raw)?;
            if !self.entries.contains_key(&candidate.lookup_key()) {
                return Ok(candidate);
            }
        }
        Err(VaultError::CapacityExceeded {
            limit: self.config.max_entries,
        })
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        let _burned = self.burn();
    }
}
impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault").field("stats", &self.stats()).finish()
    }
}

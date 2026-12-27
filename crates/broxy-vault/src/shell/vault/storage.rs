//! Vault configuration, telemetry snapshots, and session hashing helpers.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::domain::error::VaultError;
use crate::domain::handle::RefKind;
use crate::domain::salt::SessionSalt;
use crate::shell::mlock::MlockPolicy;

/// Configuration limits for a session vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultConfig {
    /// Entry time-to-live in milliseconds (default 30 minutes).
    pub ttl_ms: u64,
    /// Maximum number of concurrent live entries in RAM.
    pub max_entries: usize,
    /// Whether `mlock` failure rejects insertions ([`MlockPolicy::Strict`]) or falls back.
    pub mlock_policy: MlockPolicy,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            ttl_ms: 30 * 60 * 1000,
            max_entries: 4096,
            mlock_policy: MlockPolicy::BestEffort,
        }
    }
}

/// Non-secret telemetry snapshot of the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultStats {
    pub live_entries: usize,
    pub tainted_entries: usize,
    pub mlocked_entries: usize,
    pub burned_total: usize,
    pub sealed: bool,
}

pub(super) fn fresh_session_salt() -> Result<SessionSalt, VaultError> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(bytes.as_mut())
        .map_err(|err| VaultError::EntropyUnavailable(err.to_string()))?;
    Ok(SessionSalt::from_bytes(*bytes))
}

pub(super) fn compute_dedup_key(kind: RefKind, raw: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(kind.tag().as_bytes());
    hasher.update(b":");
    hasher.update(raw);
    hasher.finalize().into()
}

use super::MlockPolicy;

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

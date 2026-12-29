//! Vault initialization, teardown, handle derivation, and session hashing helpers.

use std::fmt;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{Vault, VaultConfig};
use crate::domain::error::VaultError;
use crate::domain::handle::{RefHandle, RefKind};
use crate::domain::salt::SessionSalt;

impl Vault {
    pub fn new(config: VaultConfig) -> Result<Self, VaultError> {
        Ok(Self::with_salt(config, fresh_session_salt()?))
    }

    /// Scoped IDs embed namespace + generation (15/19/23 hex chars, disjoint from legacy 4/8/16).
    pub fn new_scoped(config: VaultConfig, ns: std::num::NonZeroU32) -> Result<Self, VaultError> {
        let mut vault = Self::new(config)?;
        vault.namespace = Some(ns);
        Ok(vault)
    }

    /// Atomic single-transition burn + fresh session reseed.
    /// If fresh OS entropy fails, the vault stays sealed and returns `Err`.
    pub fn burn_and_reseed(&mut self) -> Result<usize, VaultError> {
        self.burn_and_reseed_with(fresh_session_salt)
    }

    pub fn derive_handle_id(&self, kind: RefKind, value: &[u8], disambiguator: u32) -> String {
        let id = self.salt.derive_hex_id(kind, value, disambiguator);
        match (self.namespace, self.generation, kind) {
            (Some(ns), g, RefKind::Log) => {
                format!("{ns:08x}{g:03x}{disambiguator:08x}{id:.4}")
            }
            (
                Some(ns),
                g,
                RefKind::Secret
                | RefKind::Pem
                | RefKind::Jwt
                | RefKind::Pii
                | RefKind::Org
                | RefKind::Patient
                | RefKind::Account,
            ) => format!("{ns:08x}{g:03x}{id:.8}"),
            (Some(ns), g, _) => format!("{ns:08x}{g:03x}{id:.4}"),
            (None, 0, RefKind::Log) => format!("{disambiguator:08x}{id:.8}"),
            (None, 0, _) => id,
            (None, g, RefKind::Log) => format!("{g:03x}{disambiguator:08x}{id:.8}"),
            (None, g, _) => format!("{g:03x}{id:.10}"),
        }
    }

    pub(super) fn allocate_unique_handle(
        &self,
        kind: RefKind,
        raw: &[u8],
    ) -> Result<RefHandle, VaultError> {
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
        f.debug_struct("Vault")
            .field("stats", &self.stats())
            .finish()
    }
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

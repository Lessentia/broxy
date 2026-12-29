use super::{BroxyConfig, ConfigError, ModulesConfig, Profile, ProxySettings};
use broxy_proxy::SessionScope;

const DEFAULT_UPSTREAM: &str = "https://api.openai.com";

/// Source state of `[proxy].upstream` for monotonic baseline locking (P3: enum over flags).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum UpstreamState {
    #[default]
    Defaulted,
    Configured,
    LockedByBaseline,
}

/// Whether an optional `[proxy]` field was explicitly provided in TOML.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum FieldPresence {
    #[default]
    Defaulted,
    Explicit,
}

impl FieldPresence {
    pub(super) const fn from_present(present: bool) -> Self {
        if present {
            Self::Explicit
        } else {
            Self::Defaulted
        }
    }

    pub(super) const fn is_explicit(self) -> bool {
        matches!(self, Self::Explicit)
    }
}

/// Tracks which `[proxy]` keys were explicitly supplied in TOML or pinned by policy baseline.
/// Equality is transparent so config serialization round-trips preserve `BroxyConfig` equality.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct ProxyExplicit {
    pub(super) upstream: UpstreamState,
    pub(super) listen: FieldPresence,
    pub(super) ipc_socket: FieldPresence,
}

impl PartialEq for ProxyExplicit {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for ProxyExplicit {}

impl Profile {
    /// Returns the stricter of two profiles (`Strict > Dev > Minimal`).
    #[must_use]
    pub const fn tighter(self, other: Self) -> Self {
        match (self, other) {
            (Self::Strict, _) | (_, Self::Strict) => Self::Strict,
            (Self::Dev, _) | (_, Self::Dev) => Self::Dev,
            (Self::Minimal, Self::Minimal) => Self::Minimal,
        }
    }
}

impl ProxySettings {
    /// Returns true when `[proxy].upstream` was explicitly set in config or differs from built-in default.
    #[must_use]
    pub fn has_configured_upstream(&self) -> bool {
        !matches!(self.explicit.upstream, UpstreamState::Defaulted)
            || self.upstream != DEFAULT_UPSTREAM
    }

    /// Returns true when a policy baseline pinned `[proxy].upstream` against CLI override.
    #[must_use]
    pub const fn is_upstream_locked_by_baseline(&self) -> bool {
        matches!(self.explicit.upstream, UpstreamState::LockedByBaseline)
    }

    /// Marks `[proxy].upstream` as locked by a policy-owner baseline.
    pub fn lock_upstream_from_baseline(&mut self) {
        self.explicit.upstream = UpstreamState::LockedByBaseline;
    }
}

impl BroxyConfig {
    fn baseline_locks_routing(&self) -> bool {
        let baseline_ru = &self.compliance.ru_152fz;
        self.modules.mitm_proxy.is_on()
            || baseline_ru.enabled.is_on()
            || !self.proxy.routes.is_empty()
            || self.proxy.has_configured_upstream()
    }

    /// Merges a lower-layer invocation/project `overlay` over a policy-owner `self` baseline
    /// monotonically: security posture, numeric limits, and any baseline-configured `upstream`
    /// or routing table can NEVER be weakened or hijacked by lower layers (INV-7 Armored Lock).
    #[must_use]
    pub fn merge_overlay_tightening(&self, overlay: &Self) -> Self {
        let mut merged = overlay.clone();
        merged.profile = self.profile.tighter(overlay.profile);
        merged.modules = self.modules.tighten(overlay.modules);
        merged.proxy.max_body_bytes = self.proxy.max_body_bytes.min(overlay.proxy.max_body_bytes);
        merged.vault.ttl_seconds = self.vault.ttl_seconds.min(overlay.vault.ttl_seconds);
        merged.vault.max_entries = self.vault.max_entries.min(overlay.vault.max_entries);
        merged.anti_spin.trip_threshold = self
            .anti_spin
            .trip_threshold
            .min(overlay.anti_spin.trip_threshold);

        if self.modules.mitm_proxy.is_on()
            || !self.proxy.mitm.ca_dir.is_empty()
            || !self.proxy.mitm.watch_hosts.is_empty()
        {
            merged.proxy.mitm = self.proxy.mitm.clone();
        }
        merged.proxy.mitm.max_tool_call_bytes = self
            .proxy
            .mitm
            .max_tool_call_bytes
            .min(overlay.proxy.mitm.max_tool_call_bytes);

        let baseline_ru = &self.compliance.ru_152fz;
        if self.baseline_locks_routing() {
            merged.proxy.routes = self.proxy.routes.clone();
        }
        if matches!(merged.proxy.session_scope, SessionScope::DefaultLegacy) {
            merged.proxy.session_scope = self.proxy.session_scope.clone();
        }
        if self.proxy.has_configured_upstream() {
            merged.proxy.upstream = self.proxy.upstream.clone();
            merged.proxy.lock_upstream_from_baseline();
        } else {
            merged.proxy.explicit.upstream = overlay.proxy.explicit.upstream;
        }
        if self.proxy.explicit.listen.is_explicit() && !overlay.proxy.explicit.listen.is_explicit()
        {
            merged.proxy.listen = self.proxy.listen.clone();
            merged.proxy.explicit.listen = FieldPresence::Explicit;
        }
        if self.proxy.explicit.ipc_socket.is_explicit()
            && !overlay.proxy.explicit.ipc_socket.is_explicit()
        {
            merged.proxy.ipc_socket = self.proxy.ipc_socket.clone();
            merged.proxy.explicit.ipc_socket = FieldPresence::Explicit;
        }
        merged.compliance.ru_152fz = baseline_ru.tighten(&overlay.compliance.ru_152fz);
        merged
    }

    /// Applies an optional CLI profile override monotonically (Armored Lock: can tighten only).
    #[must_use]
    pub fn apply_cli_profile(&self, requested: Profile) -> Self {
        let mut next = self.clone();
        next.profile = self.profile.tighter(requested);
        next.modules = self.modules.tighten(ModulesConfig::for_profile(requested));
        next
    }

    /// Verifies that `candidate` does not weaken any security module, limit, or pinned upstream
    /// configured in `self` (INV-7).
    pub fn verify_no_downgrade(&self, candidate: &Self) -> Result<(), ConfigError> {
        if let Some(name) = self.modules.first_downgrade(candidate.modules) {
            return Err(ConfigError::ArmoredLock(format!(
                "module `{name}` is enabled by policy and cannot be downgraded"
            )));
        }
        if self.profile.tighter(candidate.profile) != candidate.profile {
            return Err(ConfigError::ArmoredLock(
                "profile cannot be downgraded below policy baseline".into(),
            ));
        }
        if candidate.proxy.max_body_bytes > self.proxy.max_body_bytes {
            return Err(ConfigError::ArmoredLock(
                "proxy.max_body_bytes cannot exceed policy baseline".into(),
            ));
        }
        if candidate.proxy.mitm.max_tool_call_bytes > self.proxy.mitm.max_tool_call_bytes {
            return Err(ConfigError::ArmoredLock(
                "proxy.mitm.max_tool_call_bytes cannot exceed policy baseline".into(),
            ));
        }
        if candidate.vault.ttl_seconds > self.vault.ttl_seconds
            || candidate.vault.max_entries > self.vault.max_entries
        {
            return Err(ConfigError::ArmoredLock(
                "vault retention limits cannot exceed policy baseline".into(),
            ));
        }
        if candidate.anti_spin.trip_threshold > self.anti_spin.trip_threshold {
            return Err(ConfigError::ArmoredLock(
                "anti_spin.trip_threshold cannot exceed policy baseline".into(),
            ));
        }
        if self.proxy.has_configured_upstream() && candidate.proxy.upstream != self.proxy.upstream {
            return Err(ConfigError::ArmoredLock(
                "proxy.upstream is locked by policy".into(),
            ));
        }
        if self.baseline_locks_routing() && candidate.proxy.routes != self.proxy.routes {
            return Err(ConfigError::ArmoredLock(
                "proxy.routes are locked by policy".into(),
            ));
        }
        self.compliance
            .ru_152fz
            .verify_no_downgrade(&candidate.compliance.ru_152fz)?;
        Ok(())
    }
}

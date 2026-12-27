use crate::domain::config::{BroxyConfig, Profile};
use std::{
    fs,
    path::{Path, PathBuf},
};

/// Loads the system baseline first, then falls back to the user baseline (optionally tightened by
/// `BROXY_POLICY_PATH`) before merging the project/CLI overlay (INV-7).
pub(in crate::shell) fn load_config(
    path: Option<&Path>,
    cli_profile: Option<Profile>,
) -> Result<BroxyConfig, String> {
    let baseline = load_policy_owner_baseline()?;
    let overlay = match path {
        Some(p) => {
            let text =
                fs::read_to_string(p).map_err(|err| static_config_read_error(&err).to_owned())?;
            Some(BroxyConfig::parse_toml(&text).map_err(|err| err.to_string())?)
        }
        None if Path::new("broxy.toml").exists() => {
            let text = fs::read_to_string("broxy.toml")
                .map_err(|err| static_config_read_error(&err).to_owned())?;
            Some(BroxyConfig::parse_toml(&text).map_err(|err| err.to_string())?)
        }
        None => None,
    };

    let merged = match (&baseline, overlay) {
        (Some(base), Some(ov)) => base.merge_overlay_tightening(&ov),
        (Some(base), None) => {
            let mut next = base.clone();
            if next.proxy.has_configured_upstream() {
                next.proxy.lock_upstream_from_baseline();
            }
            next
        }
        (None, ov) => {
            // Preserve the v0.1 implicit strict floor for existing modules and limits.
            let mut candidate = ov.unwrap_or_default();
            let mut floor = BroxyConfig::default();
            floor.modules.mitm_proxy = candidate.modules.mitm_proxy;
            floor.modules.tool_guard = candidate.modules.tool_guard;
            candidate.modules = floor.modules.tighten(candidate.modules);
            candidate.proxy.max_body_bytes = floor
                .proxy
                .max_body_bytes
                .min(candidate.proxy.max_body_bytes);
            candidate.proxy.mitm.max_tool_call_bytes = floor
                .proxy
                .mitm
                .max_tool_call_bytes
                .min(candidate.proxy.mitm.max_tool_call_bytes);
            candidate.vault.ttl_seconds = floor
                .vault
                .ttl_seconds
                .min(candidate.vault.ttl_seconds);
            candidate.vault.max_entries = floor
                .vault
                .max_entries
                .min(candidate.vault.max_entries);
            candidate.anti_spin.trip_threshold = floor
                .anti_spin
                .trip_threshold
                .min(candidate.anti_spin.trip_threshold);
            candidate
        }
    };
    let effective = match cli_profile {
        Some(profile) => merged.apply_cli_profile(profile),
        None => merged,
    };
    if let Some(base) = baseline {
        base.verify_no_downgrade(&effective)
            .map_err(|err| err.to_string())?;
    }
    Ok(effective)
}

fn static_config_read_error(err: &std::io::Error) -> &'static str {
    let kind = err.kind();
    if kind == std::io::ErrorKind::NotFound {
        "failed to load config: file not found"
    } else if kind == std::io::ErrorKind::PermissionDenied {
        "failed to load config: permission denied"
    } else if kind == std::io::ErrorKind::IsADirectory {
        "failed to load config: path is a directory"
    } else if kind == std::io::ErrorKind::InvalidData {
        "failed to load config: file is not valid UTF-8"
    } else {
        "failed to load config"
    }
}

fn read_policy(path: &Path) -> Result<BroxyConfig, String> {
    let text =
        fs::read_to_string(path).map_err(|err| static_config_read_error(&err).to_owned())?;
    BroxyConfig::parse_toml(&text).map_err(|e| e.to_string())
}

fn load_policy_owner_baseline() -> Result<Option<BroxyConfig>, String> {
    let system = Path::new("/etc/broxy/broxy.toml");
    if system
        .try_exists()
        .map_err(|err| static_config_read_error(&err).to_owned())?
    {
        return read_policy(system).map(Some);
    }
    let user = match user_config_policy_path() {
        Some(p)
            if p.try_exists()
                .map_err(|err| static_config_read_error(&err).to_owned())? =>
        {
            Some(read_policy(&p)?)
        }
        _ => None,
    };
    let explicit = std::env::var_os("BROXY_POLICY_PATH").filter(|v| !v.is_empty());
    if let Some(path) = explicit {
        let extra = read_policy(Path::new(&path))?;
        return Ok(Some(match user {
            Some(owner) => owner.merge_overlay_tightening(&extra),
            None => extra,
        }));
    }
    Ok(user)
}

pub(in crate::shell) fn user_config_policy_path() -> Option<PathBuf> {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let base = config.or_else(|| {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join(".config"))
    })?;
    Some(base.join("broxy/broxy.toml"))
}

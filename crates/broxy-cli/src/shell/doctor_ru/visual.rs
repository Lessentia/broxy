//! Opt-in visual sidecar readiness. Only a sanitized synthetic attachment proves readiness.

use crate::shell::Outcome;
use broxy_proxy::{
    ContourToggle, MAX_VISUAL_OUTPUT_BYTES, ProxyError, RuGuardActor, RuGuardConfig,
    decode_base64_bounded, encode_base64, verify_visual_socket_security,
};
use broxy_vault::VaultConfig;
use serde_json::{Value, json};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisualReadiness {
    Disabled,
    UnsafePermissions,
    Unreachable,
    ProbeFailed,
    Ready,
}

impl VisualReadiness {
    pub(super) const fn status_code(self) -> &'static str {
        match self {
            Self::Disabled => "DISABLED",
            Self::UnsafePermissions => "UNSAFE_PERMISSIONS",
            Self::Unreachable => "UNREACHABLE",
            Self::ProbeFailed => "PROBE_FAILED",
            Self::Ready => "READY",
        }
    }
}

pub(super) fn probe(socket: &str, timeout_ms: u64) -> VisualReadiness {
    if socket.trim().is_empty() {
        return VisualReadiness::Disabled;
    }
    let path = Path::new(socket);
    match verify_visual_socket_security(path) {
        Err(ProxyError::Io(_)) => VisualReadiness::Unreachable,
        Err(_) => VisualReadiness::UnsafePermissions,
        Ok(()) if matches!(sanitized(path, timeout_ms), Ok(true)) => VisualReadiness::Ready,
        Ok(()) => VisualReadiness::ProbeFailed,
    }
}

// 320x84 monochrome "TEST PAGE". Text gives OCR a readable page. The PNG tEXt
// comment is a deterministic canary that must disappear during sanitization.
const PROBE_PNG: &[u8] = b"\x89PNG\x0d\x0a\x1a\x0a\
    \x00\x00\x00\x0dIHDR\x00\x00\x01\x40\x00\x00\x00\x54\
    \x01\x00\x00\x00\x00\xdb\xdb\xd3\x3e\x00\x00\x00\x1c\
    tEXtComment\x00broxy-probe-metadata\
    \x87\x94\x3f\xfe\x00\x00\x00\x87IDAT\x78\xda\xed\xd5\
    \x61\x0a\xc0\x20\x08\x06\x50\xa1\x83\x79\x75\xa1\x6b\x09\xcd\x4f\
    \x12\xda\xd8\x60\xff\x72\xc3\x16\x0a\xed\x05\x21\xb6\xd1\x78\x39\
    \xa8\x60\xc1\x82\x9f\x82\x4a\xc4\x42\x6d\x88\x4d\x4b\x36\x84\x78\
    \xa8\x4d\x62\xbc\x4b\x04\xc3\x3b\x8c\x6d\x59\x20\xce\xdd\x3d\x0e\
    \x64\x8f\xf6\x78\xf0\xc5\xac\x50\x59\x39\x16\x93\x40\xb4\x81\x95\
    \x78\x42\x54\x1a\x50\xac\xe0\x2d\x0d\xec\x6b\xc6\x36\x74\xc3\x43\
    \xc1\x73\x40\xaf\xb4\x66\x83\x71\x8f\x4e\xf0\xee\x72\xed\x85\x4b\
    \x53\x4c\x78\xfd\x48\xed\x84\xf5\x8b\x2b\x58\xf0\x4f\xf0\x00\x7e\
    \x2a\xa7\x4e\x98\xf3\x66\x94\
    \x00\x00\x00\x00IEND\xae\x42\x60\x82";
const CANARY: &[u8] = b"broxy-probe-metadata";

fn sanitized(socket: &Path, timeout_ms: u64) -> Outcome<bool> {
    // Isolate the probe from the user's audit log, dictionary, sinks and Gate 2.
    let config = RuGuardConfig {
        enabled: ContourToggle::On,
        visual_socket: Some(socket.to_owned()),
        visual_timeout_ms: timeout_ms,
        ..RuGuardConfig::default()
    };
    let actor = RuGuardActor::spawn(config, VaultConfig::default())?;
    let input = json!({"image_url": format!("data:image/png;base64,{}", encode_base64(PROBE_PNG))});
    let (wire, _ctx) = actor
        .client()
        .redact_outbound_json_scoped(serde_json::to_vec(&input)?)?;
    let output: Value = serde_json::from_slice(&wire)?;
    let payload = output
        .get("image_url")
        .and_then(Value::as_str)
        .and_then(|uri| uri.strip_prefix("data:image/png;base64,"))
        .ok_or("missing sanitized PNG")?;
    let png =
        decode_base64_bounded(payload, MAX_VISUAL_OUTPUT_BYTES).ok_or("invalid PNG encoding")?;
    Ok(png.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")
        && png.ends_with(b"\0\0\0\0IEND\xae\x42\x60\x82")
        && png.windows(4).any(|part| part == b"IDAT")
        && !png.windows(CANARY.len()).any(|part| part == CANARY))
}

#[test]
fn disabled_is_explicit_in_the_verdict_even_when_silent_in_the_report() {
    use crate::{
        domain::config::{BroxyConfig, Toggle},
        shell::io::ShellIo,
    };
    for (enabled, socket) in [(Toggle::Off, "missing"), (Toggle::On, "")] {
        let mut cfg = BroxyConfig::default();
        let ru = &mut cfg.compliance.ru_152fz;
        ru.enabled = enabled;
        ru.visual_socket = socket.into();
        let mut terminal = ShellIo::new(std::io::sink(), std::io::sink());
        assert_eq!(
            super::report(&mut terminal, &cfg).visual,
            VisualReadiness::Disabled
        );
    }
}

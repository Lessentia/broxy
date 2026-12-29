use super::classify::{classify_negotiation_error, classify_transport_error};
use std::{
    fmt, fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};

use broxy_proxy::{
    CaptureId, DaemonCapabilities, IpcRequest, IpcResponse, ProxyError, send_ipc_capabilities,
    send_ipc_request, send_scoped_ipc_request,
};
use broxy_vault::SessionId;

use crate::{domain::efficiency::FailureReason, shell::Outcome};

#[derive(PartialEq, Eq)]
pub(in crate::shell) struct SocketId {
    inode: (u64, u64),
    changed: (i64, i64),
    uid: u32,
    mode: u32,
}

impl SocketId {
    fn read(socket: &Path) -> io::Result<Self> {
        let meta = fs::symlink_metadata(socket)?;
        if !meta.file_type().is_socket() {
            return Err(io::Error::other("expected a private session socket"));
        }
        Ok(Self {
            inode: (meta.dev(), meta.ino()),
            changed: (meta.ctime(), meta.ctime_nsec()),
            uid: meta.uid(),
            mode: meta.mode() & 0o777,
        })
    }

    pub(in crate::shell) fn private(socket: &Path, uid: u32) -> Outcome<Option<Self>> {
        match Self::read(socket) {
            Ok(id) if id.uid == uid && id.mode == 0o600 => Ok(Some(id)),
            Ok(_) => Err("expected a private session socket".into()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }
}

pub(in crate::shell) struct CachedCaps {
    socket_id: SocketId,
    caps: DaemonCapabilities,
}

impl CachedCaps {
    pub(in crate::shell) const fn new(socket_id: SocketId, caps: DaemonCapabilities) -> Self {
        Self { socket_id, caps }
    }

    pub(super) fn probe(socket: &Path) -> Option<Self> {
        let socket_id = SocketId::read(socket).ok()?;
        let caps = send_ipc_capabilities(socket).ok()?;
        (SocketId::read(socket).ok()? == socket_id).then_some(Self { socket_id, caps })
    }

    pub(super) fn matches_socket(&self, socket: &Path) -> bool {
        SocketId::read(socket).is_ok_and(|id| id == self.socket_id)
    }

    pub(super) const fn caps(&self) -> &DaemonCapabilities {
        &self.caps
    }
}

#[derive(Clone, Copy)]
pub(super) enum Capability {
    Reports,
    VaultCheck,
    CaptureWindow,
    LogGrepNotice,
}

impl Capability {
    pub(super) fn supported_by(self, caps: &DaemonCapabilities) -> bool {
        match self {
            Self::Reports => caps.supports_reports(),
            Self::VaultCheck => caps.capabilities.iter().any(|c| c == "vault_check.v1"),
            Self::CaptureWindow => caps.supports_capture_window(),
            Self::LogGrepNotice => caps.supports_log_grep_notice(),
        }
    }

    pub(super) fn query_manual(self, socket: &Path) -> Result<bool, EndpointError> {
        match send_ipc_capabilities(socket) {
            Ok(caps) => Ok(self.supported_by(&caps)),
            Err(ProxyError::IpcProtocol(_)) if matches!(self, Self::LogGrepNotice) => Ok(false),
            Err(err) => Err(match self {
                Self::Reports => classify_negotiation_error(err),
                Self::VaultCheck | Self::CaptureWindow | Self::LogGrepNotice => {
                    classify_transport_error(err)
                }
            }),
        }
    }
}

#[derive(Debug)]
pub struct EndpointError {
    pub reason: FailureReason,
    pub message: String,
}

impl EndpointError {
    pub(in crate::shell) fn new(reason: FailureReason, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }
}

impl fmt::Display for EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<EndpointError> for String {
    fn from(error: EndpointError) -> Self {
        error.message
    }
}

/// Owned IPC route target used by command-scoped capture keepalive and abort cleanup.
#[derive(Clone)]
pub struct KeepaliveTarget {
    socket: PathBuf,
    session_id: Option<SessionId>,
}

impl KeepaliveTarget {
    #[must_use]
    pub(in crate::shell) fn new(socket: PathBuf, session_id: Option<SessionId>) -> Self {
        Self { socket, session_id }
    }

    pub(in crate::shell) fn ping(&self, capture_id: &CaptureId) -> bool {
        let req = IpcRequest::CaptureChunk {
            capture_id: Some(capture_id.clone()),
            chunk: String::new(),
        };
        matches!(self.send(&req), Ok(IpcResponse::Ok))
    }

    pub(in crate::shell) fn abort(&self, capture_id: CaptureId) {
        let _ignored = self.send(&IpcRequest::CaptureAbort { capture_id });
    }

    fn send(&self, req: &IpcRequest) -> Result<IpcResponse, ProxyError> {
        match &self.session_id {
            Some(id) => send_scoped_ipc_request(&self.socket, id, req),
            None => send_ipc_request(&self.socket, req),
        }
    }
}

pub(super) fn offline_agent_error() -> EndpointError {
    EndpointError::new(
        FailureReason::IpcError,
        "offline agent needs a Git worktree or explicit session",
    )
}

pub(super) fn no_workspace_error() -> EndpointError {
    EndpointError::new(
        FailureReason::IpcError,
        "no active workspace session; run or scan again to create fresh references",
    )
}

pub(super) fn workspace_error(error: impl fmt::Display) -> EndpointError {
    let msg = error.to_string();
    let reason = if msg.contains("incompatible workspace session") {
        FailureReason::UnsupportedDaemon
    } else {
        FailureReason::IpcError
    };
    EndpointError::new(reason, format!("workspace session: {msg}"))
}

//! A command negotiates its namespace before doing work. Every request uses that same namespace.
use std::{
    fmt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use broxy_proxy::{
    CaptureId, DaemonCapabilities, IpcRequest, IpcResponse, ProxyError, SessionBinding,
    SessionScope, send_ipc_capabilities, send_ipc_request, send_scoped_ipc_request,
};
use broxy_vault::SessionId;

use super::session::{Access, CachedCaps, Workspace};
use crate::domain::efficiency::FailureReason;

#[derive(Debug)]
pub struct EndpointError {
    pub reason: FailureReason,
    pub message: String,
}

impl EndpointError {
    pub(super) fn new(reason: FailureReason, message: impl Into<String>) -> Self {
        Self { reason, message: message.into() }
    }
}

impl fmt::Display for EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.message) }
}

impl From<EndpointError> for String {
    fn from(error: EndpointError) -> Self { error.message }
}

enum Route {
    Offline,
    Manual(SessionScope),
    Workspace(Option<std::fs::File>),
}

/// Owned IPC route target used by command-scoped capture keepalive and abort cleanup.
#[derive(Clone)]
pub struct KeepaliveTarget {
    socket: PathBuf,
    session_id: Option<SessionId>,
}

impl KeepaliveTarget {
    #[must_use]
    pub(super) fn new(socket: PathBuf, session_id: Option<SessionId>) -> Self {
        Self { socket, session_id }
    }

    pub(super) fn ping(&self, capture_id: &CaptureId) -> bool {
        let req = IpcRequest::CaptureChunk {
            capture_id: Some(capture_id.clone()),
            chunk: String::new(),
        };
        matches!(self.send(&req), Ok(IpcResponse::Ok))
    }

    pub(super) fn abort(&self, capture_id: CaptureId) {
        let _ignored = self.send(&IpcRequest::CaptureAbort { capture_id });
    }

    fn send(&self, req: &IpcRequest) -> Result<IpcResponse, ProxyError> {
        match &self.session_id {
            Some(id) => send_scoped_ipc_request(&self.socket, id, req),
            None => send_ipc_request(&self.socket, req),
        }
    }
}

pub struct Endpoint {
    socket: PathBuf,
    route: Route,
    cached_caps: Option<CachedCaps>,
    caps_stale: AtomicBool,
}

pub fn socket_path(config: &str, explicit: Option<PathBuf>) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    if !config.is_empty() {
        return PathBuf::from(config);
    }
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        let path = Path::new(&dir).join("broxy.sock");
        if path.is_absolute() && path.as_os_str().as_encoded_bytes().len() < 100 {
            return path;
        }
    }
    let uid = super::effective_uid();
    PathBuf::from(format!("/tmp/broxy-{uid}.sock"))
}

impl Endpoint {
    const fn new(socket: PathBuf, route: Route, cached_caps: Option<CachedCaps>) -> Self {
        Self { socket, route, cached_caps, caps_stale: AtomicBool::new(false) }
    }

    pub fn open(explicit: Option<PathBuf>) -> Result<Self, EndpointError> {
        Self::select("", explicit, Access::Read)
    }

    pub fn scan(explicit: Option<PathBuf>, rehydrate: bool) -> Result<Self, EndpointError> {
        let access = if rehydrate { Access::Read } else { Access::Scan };
        Self::select("", explicit, access)
    }

    pub fn for_run(
        config: &str,
        explicit: Option<PathBuf>,
        path: Option<PathBuf>,
    ) -> Result<Self, EndpointError> {
        Self::select(config, explicit, Access::Run(path))
    }

    fn select(config: &str, explicit: Option<PathBuf>, access: Access) -> Result<Self, EndpointError> {
        let binding = SessionBinding::from_env()
            .map_err(|e| EndpointError::new(FailureReason::IpcError, e.to_string()))?;
        if explicit.is_none() && config.is_empty() && binding == SessionBinding::Legacy {
            if let Some(ws) = Workspace::automatic()
                .map_err(|e| EndpointError::new(FailureReason::IpcError, e.to_string()))?
            {
                let leased = ws.lease(access).map_err(|e| {
                    let msg = e.to_string();
                    let reason = if msg.contains("incompatible workspace session") {
                        FailureReason::UnsupportedDaemon
                    } else {
                        FailureReason::IpcError
                    };
                    EndpointError::new(reason, format!("workspace session: {msg}"))
                })?;
                let (lease, cached_caps) = leased.unzip();
                return Ok(Self::new(ws.socket(), Route::Workspace(lease), cached_caps));
            }
            // Agent output must not silently enter a machine-wide legacy namespace.
            if crate::shell::io::agent_mode() {
                return Ok(Self::new(PathBuf::new(), Route::Offline, None));
            }
        }
        let socket = socket_path(config, explicit);
        let fetch_caps = matches!(access, Access::Run(_));
        let scope = match access {
            Access::Run(_) => binding.negotiate_run(&socket),
            Access::Read | Access::Scan => binding.negotiate(&socket),
        }
        .map_err(classify_negotiation_error)?;
        let cached_caps = if fetch_caps
            && (matches!(scope, SessionScope::Scoped(_)) || socket.try_exists().unwrap_or(false))
        {
            CachedCaps::probe(&socket)
        } else {
            None
        };
        Ok(Self::new(socket, Route::Manual(scope), cached_caps))
    }

    fn invalidate_caps(&self) {
        self.caps_stale.store(true, Ordering::Release);
    }

    fn valid_caps(&self) -> Option<&DaemonCapabilities> {
        if self.caps_stale.load(Ordering::Acquire) {
            return None;
        }
        let cached = self.cached_caps.as_ref()?;
        if cached.matches_socket(&self.socket) {
            Some(cached.caps())
        } else {
            self.invalidate_caps();
            None
        }
    }

    pub fn require_reports(&self) -> Result<(), EndpointError> {
        if matches!(self.route, Route::Offline | Route::Workspace(None)) {
            return Ok(());
        }
        let supported = match self.valid_caps() {
            Some(caps) => caps.supports_reports(),
            None => send_ipc_capabilities(&self.socket)
                .map_err(classify_negotiation_error)?
                .supports_reports(),
        };
        if !supported {
            return Err(EndpointError::new(
                FailureReason::UnsupportedDaemon,
                "diagnostics require a matching Broxy daemon",
            ));
        }
        Ok(())
    }

    pub fn online(&self) -> Result<bool, EndpointError> {
        match &self.route {
            Route::Offline => Ok(false),
            Route::Workspace(lease) => Ok(lease.is_some()),
            Route::Manual(SessionScope::Scoped(_)) => Ok(true),
            Route::Manual(SessionScope::DefaultLegacy) => self
                .socket
                .try_exists()
                .map_err(|e| EndpointError::new(FailureReason::IpcError, e.to_string())),
        }
    }

    pub fn socket_path(&self) -> Option<&Path> {
        (!self.socket.as_os_str().is_empty()).then_some(self.socket.as_path())
    }

    pub fn supports_vault_check(&self) -> bool {
        if let Some(caps) = self.valid_caps() {
            return caps.capabilities.iter().any(|c| c == "vault_check.v1");
        }
        matches!(self.online(), Ok(true))
            && send_ipc_capabilities(&self.socket)
                .is_ok_and(|caps| caps.capabilities.iter().any(|c| c == "vault_check.v1"))
    }

    pub fn supports_capture_window(&self) -> bool {
        if let Some(caps) = self.valid_caps() {
            return caps.supports_capture_window();
        }
        self.cached_caps.is_some()
            && matches!(self.online(), Ok(true))
            && send_ipc_capabilities(&self.socket).is_ok_and(|caps| caps.supports_capture_window())
    }

    pub fn supports_log_grep_notice(&self) -> Result<bool, EndpointError> {
        if let Some(caps) = self.valid_caps() {
            return Ok(caps.supports_log_grep_notice());
        }
        match &self.route {
            Route::Offline => return Err(offline_agent_error()),
            Route::Workspace(None) => return Err(no_workspace_error()),
            Route::Workspace(Some(_)) | Route::Manual(_) => {}
        }
        match send_ipc_capabilities(&self.socket) {
            Ok(caps) => Ok(caps.supports_log_grep_notice()),
            Err(ProxyError::IpcProtocol(_)) => Ok(false),
            Err(err) => Err(classify_transport_error(err)),
        }
    }

    pub fn keepalive_target(&self) -> Option<KeepaliveTarget> {
        match &self.route {
            Route::Offline | Route::Workspace(None) => None,
            Route::Workspace(Some(_)) | Route::Manual(SessionScope::DefaultLegacy) => {
                Some(KeepaliveTarget::new(self.socket.clone(), None))
            }
            Route::Manual(SessionScope::Scoped(id)) => {
                Some(KeepaliveTarget::new(self.socket.clone(), Some(id.clone())))
            }
        }
    }

    pub fn request(&self, req: &IpcRequest) -> Result<IpcResponse, EndpointError> {
        let response = match &self.route {
            Route::Offline => return Err(offline_agent_error()),
            Route::Workspace(None) => return Err(no_workspace_error()),
            Route::Workspace(Some(_)) | Route::Manual(SessionScope::DefaultLegacy) => {
                send_ipc_request(&self.socket, req)
            }
            Route::Manual(SessionScope::Scoped(id)) => {
                send_scoped_ipc_request(&self.socket, id, req)
            }
        };
        let reply = response.map_err(|err| {
            self.invalidate_caps();
            classify_transport_error(err)
        })?;
        if let IpcResponse::Error { message, code } = reply {
            Err(EndpointError::new(FailureReason::from_ipc_code(code), message))
        } else {
            Ok(reply)
        }
    }

    pub fn text(&self, req: &IpcRequest) -> Result<String, EndpointError> {
        let IpcResponse::Text { text } = self.request(req)? else {
            return Err(EndpointError::new(FailureReason::IpcError, "expected text from daemon"));
        };
        Ok(text)
    }

    pub fn resolve(&self, handle: &broxy_vault::RefHandle) -> Result<String, EndpointError> {
        if handle.is_tainted() || handle.kind() == broxy_vault::RefKind::Log {
            return Err(EndpointError::new(
                FailureReason::PolicyBlocked, "only clean precision handles may be resolved",
            ));
        }
        self.text(&IpcRequest::ResolveCleanHandle { handle: handle.as_str().into() })
    }
}

fn offline_agent_error() -> EndpointError {
    EndpointError::new(
        FailureReason::IpcError,
        "offline agent needs a Git worktree or explicit session",
    )
}

fn no_workspace_error() -> EndpointError {
    EndpointError::new(
        FailureReason::IpcError,
        "no active workspace session; run or scan again to create fresh references",
    )
}

fn classify_negotiation_error(error: ProxyError) -> EndpointError {
    let reason = match &error {
        ProxyError::IpcProtocol(msg) if msg.contains("advertise") && msg.contains("support") => {
            FailureReason::UnsupportedDaemon
        }
        ProxyError::IpcProtocol(_) | ProxyError::Io(_) | ProxyError::ActorClosed
        | ProxyError::InvalidHttp(_) | ProxyError::InvalidUpstream(_)
        | ProxyError::BodyTooLarge { .. } | ProxyError::Scanner(_) | ProxyError::Vault(_)
        | ProxyError::ResidualPii | ProxyError::ServiceUnavailable(_) => FailureReason::IpcError,
    };
    EndpointError::new(reason, error.to_string())
}

fn classify_transport_error(error: ProxyError) -> EndpointError {
    let reason = match &error {
        ProxyError::IpcProtocol(msg) if msg.contains("advertise") && msg.contains("support") => {
            FailureReason::UnsupportedDaemon
        }
        ProxyError::BodyTooLarge { .. } => FailureReason::SizeLimit,
        ProxyError::InvalidHttp(_) => FailureReason::MalformedJson,
        ProxyError::ResidualPii | ProxyError::Scanner(_) | ProxyError::Vault(_) => {
            FailureReason::RedactionError
        }
        ProxyError::Io(_) | ProxyError::ActorClosed | ProxyError::IpcProtocol(_)
        | ProxyError::InvalidUpstream(_) | ProxyError::ServiceUnavailable(_) => {
            FailureReason::IpcError
        }
    };
    EndpointError::new(reason, error.to_string())
}

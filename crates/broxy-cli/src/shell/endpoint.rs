//! A command negotiates its namespace before doing work. Every request uses that same namespace.
use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use broxy_proxy::{
    DaemonCapabilities, IpcRequest, IpcResponse, ProxyError, SessionBinding, SessionScope,
    send_ipc_request, send_scoped_ipc_request,
};

use super::session::{Access, Workspace};
use crate::domain::efficiency::FailureReason;

mod classify;
mod support;
use classify::{classify_negotiation_error, classify_transport_error};
pub(super) use support::{CachedCaps, SocketId};
use support::{Capability, no_workspace_error, offline_agent_error, workspace_error};
pub use support::{EndpointError, KeepaliveTarget};

enum Route {
    Offline,
    Manual(SessionScope),
    Workspace(Option<(std::fs::File, Workspace)>),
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
        Self {
            socket,
            route,
            cached_caps,
            caps_stale: AtomicBool::new(false),
        }
    }

    pub fn open(explicit: Option<PathBuf>) -> Result<Self, EndpointError> {
        Self::select("", explicit, Access::Read)
    }

    pub fn scan(explicit: Option<PathBuf>, rehydrate: bool) -> Result<Self, EndpointError> {
        let access = if rehydrate {
            Access::Read
        } else {
            Access::Scan
        };
        Self::select("", explicit, access)
    }

    pub fn for_run(
        config: &str,
        explicit: Option<PathBuf>,
        path: Option<PathBuf>,
    ) -> Result<Self, EndpointError> {
        Self::select(config, explicit, Access::Run(path))
    }

    fn select(
        config: &str,
        explicit: Option<PathBuf>,
        access: Access,
    ) -> Result<Self, EndpointError> {
        let binding = SessionBinding::from_env()
            .map_err(|e| EndpointError::new(FailureReason::IpcError, e.to_string()))?;
        if explicit.is_none() && config.is_empty() && binding == SessionBinding::Legacy {
            if let Some(ws) = Workspace::automatic()
                .map_err(|e| EndpointError::new(FailureReason::IpcError, e.to_string()))?
            {
                let (lease, cached_caps) = ws.lease(access).map_err(workspace_error)?.unzip();
                let socket = ws.socket();
                let route = Route::Workspace(lease.map(|lock| (lock, ws)));
                return Ok(Self::new(socket, route, cached_caps));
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
        let cached_caps = if fetch_caps {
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

    fn supports(&self, capability: Capability) -> Result<bool, EndpointError> {
        if let Some(caps) = self.valid_caps() {
            return Ok(capability.supported_by(caps));
        }
        match &self.route {
            Route::Offline => Err(offline_agent_error()),
            Route::Workspace(None) => Err(no_workspace_error()),
            Route::Workspace(Some((_, ws))) => {
                let fresh = ws
                    .ready()
                    .map_err(workspace_error)?
                    .ok_or_else(no_workspace_error)?;
                Ok(capability.supported_by(fresh.caps()))
            }
            Route::Manual(_)
                if matches!(
                    capability,
                    Capability::VaultCheck | Capability::CaptureWindow
                ) && !self.online()? =>
            {
                Ok(false)
            }
            // Explicit routes may point through a symlink and never have a cache entry.
            Route::Manual(_) => capability.query_manual(&self.socket),
        }
    }

    pub fn require_reports(&self) -> Result<(), EndpointError> {
        if matches!(self.route, Route::Offline | Route::Workspace(None)) {
            return Ok(());
        }
        if !self.supports(Capability::Reports)? {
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
        matches!(self.supports(Capability::VaultCheck), Ok(true))
    }

    pub fn supports_capture_window(&self) -> bool {
        matches!(self.supports(Capability::CaptureWindow), Ok(true))
    }

    pub fn supports_log_grep_notice(&self) -> Result<bool, EndpointError> {
        self.supports(Capability::LogGrepNotice)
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
            Err(EndpointError::new(
                FailureReason::from_ipc_code(code),
                message,
            ))
        } else {
            Ok(reply)
        }
    }

    pub fn text(&self, req: &IpcRequest) -> Result<String, EndpointError> {
        let IpcResponse::Text { text } = self.request(req)? else {
            return Err(EndpointError::new(
                FailureReason::IpcError,
                "expected text from daemon",
            ));
        };
        Ok(text)
    }

    pub fn resolve(&self, handle: &broxy_vault::RefHandle) -> Result<String, EndpointError> {
        if handle.is_tainted() || handle.kind() == broxy_vault::RefKind::Log {
            return Err(EndpointError::new(
                FailureReason::PolicyBlocked,
                "only clean precision handles may be resolved",
            ));
        }
        self.text(&IpcRequest::ResolveCleanHandle {
            handle: handle.as_str().into(),
        })
    }
}

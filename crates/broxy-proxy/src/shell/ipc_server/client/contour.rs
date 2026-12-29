use super::*;

/// Mints a fresh 128-bit OS-entropy [`crate::domain::ipc::ContourToken`].
pub fn mint_contour_token() -> Result<crate::domain::ipc::ContourToken, ProxyError> {
    let mut raw = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut raw)
        .map_err(|_| ProxyError::Io("OS entropy unavailable for contour token".into()))?;
    Ok(crate::domain::ipc::ContourToken::from_entropy(raw))
}

/// Returns the conventional `0600` owner-only contour key path paired with a daemon socket.
#[must_use]
pub fn contour_key_path_for_socket(socket_path: &Path) -> PathBuf {
    let mut os = socket_path.as_os_str().to_os_string();
    os.push(".contour.key");
    PathBuf::from(os)
}

/// Persists the daemon's owner-only `ContourToken` to a `0600` file (never exposed to agents).
pub fn write_contour_key_file(
    socket_path: &Path,
    token: &crate::domain::ipc::ContourToken,
) -> Result<PathBuf, ProxyError> {
    let path = contour_key_path_for_socket(socket_path);
    let mut file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .map_err(ipc_io)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(ipc_io)?;
    file.write_all(token.as_str().as_bytes()).map_err(ipc_io)?;
    file.write_all(b"\n").map_err(ipc_io)?;
    file.flush().map_err(ipc_io)?;
    Ok(path)
}

/// Loads and validates the owner-only `0600` `ContourToken` for cross-process contour sharing.
pub fn read_contour_key_file(
    socket_path: &Path,
) -> Result<crate::domain::ipc::ContourToken, ProxyError> {
    let path = contour_key_path_for_socket(socket_path);
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .map_err(ipc_io)?;
    let meta = file.metadata().map_err(ipc_io)?;
    if !meta.is_file()
        || meta.mode() & 0o077 != 0
        || meta.uid() != broxy_ops::shell::effective_uid()
    {
        return Err(ProxyError::IpcProtocol(
            "contour key file must be a 0600 regular file owned by current user".into(),
        ));
    }
    let mut raw = Zeroizing::new(String::new());
    file.take(64).read_to_string(&mut raw).map_err(ipc_io)?;
    crate::domain::ipc::ContourToken::parse(&raw).map_err(|e| ProxyError::IpcProtocol(e.to_owned()))
}

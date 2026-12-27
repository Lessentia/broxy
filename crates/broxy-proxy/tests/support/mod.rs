use std::{fs::Permissions, os::unix::fs::PermissionsExt};

pub fn socket_dir() -> std::io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .prefix("b")
        .rand_bytes(4)
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir())
}

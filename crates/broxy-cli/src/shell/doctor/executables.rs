use super::Terminal;
use std::{
    env, fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

fn executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
}

pub(super) fn report(terminal: &mut dyn Terminal) {
    let path = env::var_os("PATH").and_then(|v| {
        env::split_paths(&v)
            .map(|d| d.join("broxy"))
            .find(|p| executable(p))
    });
    let local = env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/bin/broxy"));
    terminal.out_line(format_args!(
        "PATH executable={} ~/.local/bin/broxy={}",
        path.as_deref()
            .map_or_else(|| "missing".into(), |p| p.display().to_string()),
        local.as_deref().is_some_and(executable)
    ));
}

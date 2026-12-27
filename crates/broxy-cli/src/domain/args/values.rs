use crate::domain::config::Profile;
use std::ffi::OsStr;

pub(super) fn text(value: &OsStr) -> Result<String, String> {
    value
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| "expected UTF-8 text".into())
}

pub(super) fn help(word: &OsStr) -> bool {
    word == "--help" || word == "-h"
}

pub(super) fn parse_profile(raw: String) -> Result<Profile, String> {
    match raw.to_ascii_lowercase().as_str() {
        "strict" => Ok(Profile::Strict),
        "dev" => Ok(Profile::Dev),
        "minimal" => Ok(Profile::Minimal),
        _ => Err(format!(
            "unknown profile {raw} (expected strict|dev|minimal)"
        )),
    }
}

pub(super) fn parse_range(raw: &str) -> Result<(usize, usize), String> {
    let (a, b) = raw.split_once("..").ok_or("expected <start>..<end>")?;
    let start = a.parse().map_err(|_| "invalid start line")?;
    let end = b
        .strip_prefix('=')
        .unwrap_or(b)
        .parse()
        .map_err(|_| "invalid end line")?;
    if start == 0 || end < start {
        return Err("expected 1 <= start <= end".into());
    }
    Ok((start, end))
}

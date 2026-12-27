use super::{
    clippy_pass, metrics, oracles,
    process::{Error, Result, cargo_with_target, checked},
    standalone,
};
use crate::domain::{cli::StandaloneMode, report::Status};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    path::{Path, PathBuf},
    process::Command,
};

pub(super) fn fplint_bin() -> PathBuf {
    if let Some(home) = env::var_os("HOME") {
        let fallback = PathBuf::from(home).join(".cargo/bin/fplint");
        if fallback.is_file() {
            return fallback;
        }
    }
    PathBuf::from("fplint")
}

fn lint_ast_only(root: &Path, scope: Option<&BTreeSet<String>>) -> Result<()> {
    if scope.is_some_and(BTreeSet::is_empty) {
        return Ok(());
    }
    let mut cmd = Command::new(fplint_bin());
    cmd.current_dir(root)
        .arg("--no-clippy")
        .env("CARGO_NET_OFFLINE", "true")
        .env("RUSTC_WRAPPER", "");
    if let Some(pkgs) = scope {
        let mut added = false;
        for pkg in pkgs {
            let dir = root.join("crates").join(pkg);
            if dir.is_dir() {
                cmd.arg(dir);
                added = true;
            }
        }
        if !added {
            return Ok(());
        }
    }
    checked(&mut cmd)?;
    Ok(())
}

fn record(result: std::result::Result<&(), &Error>) -> Value {
    match result {
        Ok(()) => json!({"status": "pass"}),
        Err(e) => json!({"status": "fail", "error": e.to_string()}),
    }
}

fn run_oracles_batch(root: &Path, target_dir: &Path) -> Result<BTreeMap<&'static str, Value>> {
    let oracle_dir = oracles::OracleDir::new(root)?;
    let map = oracles::run_all(target_dir, oracle_dir.path());
    oracle_dir.clean()?;
    Ok(map)
}

fn build_cli_if_needed(
    root: &Path,
    target_dir: &Path,
    run_oracles: bool,
    reused_cli: bool,
    linker_flag: Option<&str>,
) -> Option<Result<bool>> {
    if !run_oracles {
        return None;
    }
    if reused_cli {
        return Some(Ok(true));
    }
    Some(
        checked(
            cargo_with_target(root, target_dir, "build", linker_flag)
                .args(["-p", "broxy-cli", "--bin", "broxy"]),
        )
        .map(|_| false),
    )
}

fn ratchet_valid(ratchet: &Value) -> Result<bool> {
    let crates = ratchet
        .get("crates")
        .and_then(Value::as_object)
        .ok_or("missing crate metrics")?;
    Ok(!crates.is_empty()
        && crates.values().all(|entry| {
            entry
                .get("max_src_file_loc")
                .and_then(Value::as_u64)
                .is_some_and(|n| n <= 350)
                && entry.get("fplint_allow_count").and_then(Value::as_u64) == Some(0)
                && entry.get("unsafe_in_domain_count").and_then(Value::as_u64) == Some(0)
        }))
}

pub fn run(
    root: &Path,
    target_dir: &Path,
    scope: Option<&BTreeSet<String>>,
    linker_flag: Option<&str>,
) -> Result<(Status, Value)> {
    let run_oracles = scope.is_none_or(|s| s.contains("broxy-cli"));
    let reused_cli = run_oracles && target_dir.join("debug/broxy").is_file();
    let (ratchet_res, ast_res, defaults, all, cli_res, oracle_map) = std::thread::scope(|s| {
        let ratchet_handle = s.spawn(|| metrics::scratch(root));
        let ast_handle = s.spawn(|| lint_ast_only(root, scope));
        let oracle_handle = reused_cli.then(|| s.spawn(|| run_oracles_batch(root, target_dir)));
        // --all-features excludes code guarded by cfg(not(feature = "...")).
        // Omit explicit --lib/--bins on the default pass so bin-only packages (broxy-cli) work.
        let check = |targets: &[&str]| {
            clippy_pass::run_unified_clippy(root, target_dir, scope, linker_flag, targets)
        };
        let defaults = check(&[]);
        let all = check(&["--all-targets", "--all-features"]);
        let cli_build_res = build_cli_if_needed(root, target_dir, run_oracles, reused_cli, linker_flag);
        let oracles_out = match oracle_handle {
            Some(h) => h.join().unwrap_or_else(|_| Err("oracle thread panic".into())),
            None if run_oracles => run_oracles_batch(root, target_dir),
            None => Ok(BTreeMap::new()),
        };
        let ast = ast_handle.join().unwrap_or_else(|_| Err("fplint ast thread panic".into()));
        let rat = ratchet_handle.join().unwrap_or_else(|_| Err("ratchet thread panic".into()));
        (rat, ast, defaults, all, cli_build_res, oracles_out)
    });

    let mut data: BTreeMap<&'static str, Value> = BTreeMap::new();
    let compiler = defaults.as_ref().and(all.as_ref());
    let fplint_val = record(ast_res.as_ref().and(compiler));
    let mut clippy_val = record(compiler);
    if let Some(obj) = clippy_val.as_object_mut() {
        obj.insert("default_features".into(), record(defaults.as_ref()));
        obj.insert("all_features".into(), record(all.as_ref()));
    }
    data.insert("fplint", fplint_val);
    data.insert("clippy", clippy_val);
    if let Some(build) = cli_res {
        let val = match build {
            Ok(reused) => json!({"status": "pass", "reused": reused}),
            Err(e) => json!({"status": "fail", "error": e.to_string()}),
        };
        data.insert("cli_build", val);
    }
    match oracle_map {
        Ok(map) => data.extend(map),
        Err(e) => {
            data.insert("oracles", json!({"status": "fail", "error": e.to_string()}));
        }
    }
    let (_, standalone_val) =
        standalone::verify_standalone_manifests(root, StandaloneMode::StaticOnly);
    data.insert("standalone", standalone_val);
    let failed = data.values().any(|v| v.get("status").is_some_and(|s| s == "fail"));
    let ratchet = ratchet_res?;
    let valid = ratchet_valid(&ratchet)?;
    data.insert("ratchet", ratchet);
    Ok((if failed || !valid { Status::Fail } else { Status::Pass }, json!(data)))
}

fn skip_comment(source: &str) -> Option<&str> {
    if let Some(line) = source.strip_prefix("//") {
        return Some(line.split_once('\n').map_or("", |(_, tail)| tail));
    }
    let mut cur = source.strip_prefix("/*")?;
    let mut depth = 1usize;
    while let Some(i) = cur.find(['/', '*']) {
        cur = cur.get(i..)?;
        if let Some(next) = cur.strip_prefix("*/") {
            depth -= 1;
            if depth == 0 { return Some(next); }
            cur = next;
        } else if let Some(next) = cur.strip_prefix("/*") {
            depth += 1;
            cur = next;
        } else {
            cur = cur.get(1..)?;
        }
    }
    Some("")
}

fn skip_raw_string(source: &str) -> Option<&str> {
    let suffix = ["br", "cr", "r"].iter().find_map(|p| source.strip_prefix(p))?;
    let rest = suffix.trim_start_matches('#');
    let body = rest.strip_prefix('"')?;
    let hashes = suffix.get(..suffix.len() - rest.len())?;
    Some(body.split_once(&format!("\"{hashes}")).map_or("", |(_, tail)| tail))
}

fn skip_string(source: &str) -> Option<&str> {
    let body = source
        .strip_prefix("b\"")
        .or_else(|| source.strip_prefix("c\""))
        .or_else(|| source.strip_prefix('"'))?;
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c == '"' { break; }
        if c == '\\' { chars.next(); }
    }
    Some(chars.as_str())
}

fn skip_char(source: &str) -> Option<&str> {
    let body = source.strip_prefix("b'").or_else(|| source.strip_prefix('\''))?;
    let mut chars = body.chars();
    match chars.next()? {
        '\\' => match chars.next()? {
            'x' => { let _ = (chars.next()?, chars.next()?); }
            'u' => {
                if chars.next()? != '{' { return None; }
                return chars.as_str().split_once('}')?.1.strip_prefix('\'');
            }
            _ => (),
        },
        '\'' | '\n' | '\r' => return None,
        _ => (),
    }
    chars.as_str().strip_prefix('\'')
}

fn is_rust_pattern_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{0009}'..='\u{000D}'
            | '\u{0020}'
            | '\u{0085}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

fn skip_ws_and_comments(mut rest: &str) -> &str {
    loop {
        rest = rest.trim_start_matches(is_rust_pattern_whitespace);
        let Some(after) = skip_comment(rest) else { return rest; };
        rest = after;
    }
}

fn is_ident_char(c: char) -> bool {
    !is_rust_pattern_whitespace(c) && (c.is_ascii_alphanumeric() || c == '_' || !c.is_ascii())
}

fn skip_non_code(rest: &str) -> Option<&str> {
    skip_comment(rest)
        .or_else(|| skip_raw_string(rest))
        .or_else(|| skip_string(rest))
        .or_else(|| skip_char(rest))
}

fn scan_attr_allows(after_hash: &str) -> Option<(usize, &str)> {
    let mut rest = skip_ws_and_comments(after_hash);
    if let Some(after_bang) = rest.strip_prefix('!') { rest = skip_ws_and_comments(after_bang); }
    rest = rest.strip_prefix('[')?;
    let (mut depth, mut allows) = (1usize, 0usize);
    while let Some(first) = rest.chars().next() {
        if let Some(next) = skip_non_code(rest) { rest = next; }
        else if let Some(next) = rest.strip_prefix('[') { depth += 1; rest = next; }
        else if let Some(next) = rest.strip_prefix(']') {
            depth -= 1;
            rest = next;
            if depth == 0 { return Some((allows, rest)); }
        } else if let Some(ident_start) = rest
            .strip_prefix("r#")
            .or_else(|| is_ident_char(first).then_some(rest))
        {
            let tail = ident_start.trim_start_matches(is_ident_char);
            if ident_start.strip_suffix(tail) == Some("allow")
                && skip_ws_and_comments(tail).starts_with('(')
            {
                allows += 1;
            }
            rest = tail;
        } else { rest = rest.get(first.len_utf8()..).unwrap_or(""); }
    }
    Some((allows, rest))
}

pub(super) fn count_rust_allow_attrs(source: &str) -> Result<i64> {
    let mut rest = source.strip_prefix('\u{feff}').unwrap_or(source);
    if let Some(shebang) = rest.strip_prefix("#!") && !skip_ws_and_comments(shebang).starts_with('[') {
        rest = shebang.split_once('\n').map_or("", |(_, tail)| tail);
    }
    let mut count = 0usize;
    while let Some(first) = rest.chars().next() {
        if let Some(next) = skip_non_code(rest) { rest = next; }
        else if let Some(after_hash) = rest.strip_prefix('#') {
            if let Some((found, after_attr)) = scan_attr_allows(after_hash) {
                count += found;
                rest = after_attr;
            } else { rest = after_hash; }
        } else { rest = rest.get(first.len_utf8()..).unwrap_or(""); }
    }
    Ok(i64::try_from(count)?)
}

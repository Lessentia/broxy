//! Sed programs have their own write operations, independent of in-place input files.

use super::effects::Effect;
use super::options::Options;
use super::{Arguments, Word, WordKind};

pub(super) fn effects(
    opts: &Options,
    args: &[Word],
    operands: &[&Word],
    arguments: Arguments,
) -> Vec<Effect> {
    if opts.unknown() || opts.has(&["-f", "--file"]) {
        return vec![Effect::UnverifiedWrite(
            "unverified sed option or external program",
        )];
    }
    let mut scripts: Vec<_> = opts
        .flags
        .iter()
        .filter(|f| matches!(f.name.as_str(), "-e" | "--expression"))
        .map(|f| (f.value(args), f.separate_value(args)))
        .collect();
    let mut files = operands.iter();
    if scripts.is_empty()
        && let Some(script) = files.next()
    {
        scripts.push((script.literal(), Some(*script)));
    }
    let mut effects = Vec::new();
    for file in files {
        effects.push(if opts.has(&["-i", "--in-place"]) {
            Effect::write(file.value.kind.clone())
        } else {
            Effect::Read(file.value.kind.clone())
        });
    }
    // Recognize one complete read program only. Separate -e arguments can
    // continue each other, and an unresolved argument could supply -i.
    if let [(None, Some(program))] = scripts.as_slice()
        && arguments == Arguments::Complete
        && !opts.has(&["-i", "--in-place"])
        && numeric_print(&program.raw)
        && args.iter().filter(|w| w.fixed_literal().is_none()).count() == 1
    {
        return effects;
    }
    for (program, _) in scripts {
        if let Some(script) = program {
            effects.extend(
                script
                    .split([';', '\n'])
                    .filter_map(write_target)
                    .map(|s| Effect::write(WordKind::from_literal(Some(s)))),
            );
        } else {
            effects.push(Effect::UnverifiedWrite("unresolved sed program"));
        }
    }
    effects
}

fn numeric_print(raw: &str) -> bool {
    let Some(range) = raw.strip_prefix('"').and_then(|s| s.strip_suffix("p\"")) else {
        return false;
    };
    match range.split_once(',') {
        Some((start, end)) => numeric_address(start) && numeric_address(end),
        None => numeric_address(range),
    }
}

fn numeric_address(raw: &str) -> bool {
    if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let Some(expr) = raw.strip_prefix("$((").and_then(|s| s.strip_suffix("))")) else {
        return false;
    };
    !expr.trim().is_empty()
        && !expr.contains("++")
        && !expr.contains("--")
        && expr.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'_' | b'+' | b'-' | b'*' | b'/' | b'%' | b' ' | b'\t')
        })
}

#[test]
fn only_a_complete_quoted_numeric_print_is_a_known_read() {
    for program in [r#""1,$((i + 2))p""#, r#""$((n-1))p""#] {
        assert!(numeric_print(program), "{program}");
    }
    for program in [
        r#""$((i-2))p;w broxy.toml""#,
        r#""$((i))w .git/config""#,
        r#""$((i)),$EXPR""#,
        r#""$((i))$(echo p)p""#,
        r#""$((i))p" "$((n))p""#,
        r#""$(echo 2)p""#,
        r#""$((i=3))p""#,
        r#""$((n))p;""#,
        "$((i))p",
    ] {
        assert!(!numeric_print(program), "{program}");
    }
}

fn write_target(sub: &str) -> Option<&str> {
    let cmd = strip_sed_prefix(sub);
    if let Some(target) = cmd.strip_prefix(['w', 'W']) {
        return Some(target.trim());
    }
    let flags = extract_sed_subst_flags(cmd)?;
    flags.get(flags.find(['w', 'W'])? + 1..).map(str::trim)
}

fn strip_sed_prefix(sub: &str) -> &str {
    let mut rest = sub.trim();
    loop {
        let before = rest;
        rest = rest.trim_start_matches(|c: char| {
            c.is_ascii_whitespace()
                || c.is_ascii_digit()
                || matches!(c, ',' | '$' | '!' | '{' | '}')
        });
        if let Some(after_slash) = rest.strip_prefix('/') {
            let mut escaped = false;
            for (idx, ch) in after_slash.char_indices() {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '/' {
                    rest = after_slash.get(idx + 1..).unwrap_or("");
                    break;
                }
            }
        }
        if rest == before {
            break;
        }
    }
    rest.trim_end_matches(['}', ' ', '\t'])
}

fn extract_sed_subst_flags(cmd: &str) -> Option<&str> {
    let after_s = cmd.strip_prefix('s')?;
    let delim = after_s.chars().next()?;
    let mut delim_count = 0usize;
    let mut escaped = false;
    for (idx, ch) in after_s.char_indices().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == delim {
            delim_count += 1;
            if delim_count == 2 {
                return after_s.get(idx + ch.len_utf8()..);
            }
        }
    }
    None
}

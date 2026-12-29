//! Independent inventory using one git show per path, as on main.
use super::git_text;
use broxy_gate::domain::ratchet::{Metrics, Table, add};
use serde_json::json;
use std::{collections::BTreeSet, fs, path::Path};

fn reference_worktree_table(repo: &Path) -> Result<Table, Box<dyn std::error::Error>> {
    let paths = git_text(
        repo,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--deduplicate",
            "--",
            "crates",
        ],
    )?;
    let mut totals = Table::new();
    for path in paths.split_terminator('\0').filter(|p| p.ends_with(".rs")) {
        let full = repo.join(path);
        if full.try_exists()? {
            add(&mut totals, path, &fs::read_to_string(full)?)?;
        }
    }
    Ok(totals)
}

fn reference_git_show_table(
    repo: &Path,
    commit: &str,
) -> Result<Table, Box<dyn std::error::Error>> {
    let paths = git_text(
        repo,
        &["ls-tree", "-rz", "--name-only", commit, "--", "crates"],
    )?;
    let mut totals = Table::new();
    for path in paths.split_terminator('\0').filter(|p| p.ends_with(".rs")) {
        let content = git_text(repo, &["show", &format!("{commit}:{path}")])?;
        add(&mut totals, path, &content)?;
    }
    Ok(totals)
}

pub(super) fn reference_ratchet_json(
    repo: &Path,
    baseline: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let table = reference_worktree_table(repo)?;
    let commit = git_text(
        repo,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{baseline}^{{commit}}"),
        ],
    )?;
    let baseline_sha = commit.trim();
    let old = reference_git_show_table(repo, baseline_sha)?;
    let zero = Metrics::default();
    let mut changes = Table::new();
    for key in table.keys().chain(old.keys()).collect::<BTreeSet<_>>() {
        changes.insert(
            key.clone(),
            table
                .get(key)
                .unwrap_or(&zero)
                .delta(old.get(key).unwrap_or(&zero)),
        );
    }
    let head_sha = git_text(repo, &["rev-parse", "--verify", "HEAD^{commit}"])?
        .trim()
        .to_owned();
    let tree_sha = git_text(
        repo,
        &["rev-parse", "--verify", &format!("{head_sha}^{{tree}}")],
    )?
    .trim()
    .to_owned();
    let dirty = !git_text(repo, &["status", "--porcelain", "--untracked-files=normal"])?
        .trim()
        .is_empty();
    let mut value = json!({
        "crates": table,
        "baseline": baseline_sha,
        "delta": changes,
    });
    if let Some(obj) = value.as_object_mut() {
        obj.insert("git_commit_sha".into(), json!(head_sha));
        obj.insert("git_tree_sha".into(), json!(tree_sha));
        obj.insert("git_dirty".into(), json!(dirty));
    }
    let mut bytes = serde_json::to_vec(&value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

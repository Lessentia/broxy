use super::{Command, Path, Result, Value, checked, json};

pub struct GitStamp {
    pub commit_sha: String,
    pub tree_sha: String,
    pub dirty: bool,
}

fn git_readonly(repo: &Path, args: &[&str]) -> Result<String> {
    let mut cmd = Command::new("git");
    cmd.current_dir(repo)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .arg("--no-optional-locks")
        .args(args);
    Ok(String::from_utf8(checked(&mut cmd)?.stdout)?)
}

fn is_valid_git_oid(oid: &str) -> bool {
    matches!(oid.len(), 40 | 64)
        && oid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl GitStamp {
    pub fn capture(repo: &Path) -> Result<Self> {
        let commit_sha = git_readonly(
            repo,
            &["rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"],
        )?
        .trim()
        .to_owned();
        if !is_valid_git_oid(&commit_sha) {
            return Err(format!("invalid git commit sha: {commit_sha}").into());
        }
        let tree_ref = format!("{commit_sha}^{{tree}}");
        let tree_sha = git_readonly(
            repo,
            &["rev-parse", "--verify", "--end-of-options", &tree_ref],
        )?
        .trim()
        .to_owned();
        if !is_valid_git_oid(&tree_sha) {
            return Err(format!("invalid git tree sha: {tree_sha}").into());
        }
        let status = git_readonly(repo, &["status", "--porcelain", "--untracked-files=normal"])?;
        Ok(Self {
            commit_sha,
            tree_sha,
            dirty: !status.trim().is_empty(),
        })
    }

    pub fn stamp_into(&self, value: &mut Value) {
        if let Some(obj) = value.as_object_mut() {
            obj.insert("git_commit_sha".into(), json!(self.commit_sha));
            obj.insert("git_tree_sha".into(), json!(self.tree_sha));
            obj.insert("git_dirty".into(), json!(self.dirty));
        }
    }
}

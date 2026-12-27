use super::changed_files;
use crate::domain::dag::{AffectedScope, PackageNode, affected_packages};
use std::{fs, process::Command};

fn run_git(repo: &std::path::Path, args: &[&str]) -> super::Result<()> {
    let out = Command::new("git").args(args).current_dir(repo).output()?;
    if !out.status.success() {
        return Err(format!("git {args:?}: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    Ok(())
}

#[test]
fn r100_rename_out_of_shared_dir_preserves_source_and_forces_full_scope() -> super::Result<()> {
    let dir = std::env::temp_dir().join(format!(
        "broxy-gate-r100-rename-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    fs::create_dir_all(dir.join("fixtures"))?;
    fs::create_dir_all(dir.join("crates/broxy-gate/src"))?;
    let outcome = (|| -> super::Result<()> {
        run_git(&dir, &["init", "-q"])?;
        fs::write(dir.join("fixtures/shared.txt"), "shared-fixture-v1\n")?;
        fs::write(dir.join("crates/broxy-gate/src/lib.rs"), "pub fn ok() {}\n")?;
        run_git(&dir, &["add", "."])?;
        run_git(
            &dir,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@localhost",
                "commit",
                "-qm",
                "init",
            ],
        )?;

        // Pure 100% rename (R100) from shared non-crate directory into a single crate.
        run_git(
            &dir,
            &["mv", "fixtures/shared.txt", "crates/broxy-gate/shared.txt"],
        )?;
        let nodes = vec![PackageNode {
            name: "broxy-gate".into(),
            manifest_rel_dir: "crates/broxy-gate".into(),
            local_deps: Vec::new(),
        }];

        // 1. Staged R100 move (diff vs HEAD).
        let (_, staged_paths) = changed_files(&dir, Some("HEAD"))?;
        assert!(staged_paths.iter().any(|p| p == "fixtures/shared.txt"));
        assert!(
            staged_paths
                .iter()
                .any(|p| p == "crates/broxy-gate/shared.txt")
        );
        assert_eq!(affected_packages(&nodes, &staged_paths), AffectedScope::All);

        // 2. Committed R100 move (diff vs HEAD~1).
        run_git(
            &dir,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@localhost",
                "commit",
                "-qm",
                "move shared fixture",
            ],
        )?;
        let (_, committed_paths) = changed_files(&dir, Some("HEAD~1"))?;
        assert!(committed_paths.iter().any(|p| p == "fixtures/shared.txt"));
        assert!(
            committed_paths
                .iter()
                .any(|p| p == "crates/broxy-gate/shared.txt")
        );
        assert_eq!(
            affected_packages(&nodes, &committed_paths),
            AffectedScope::All
        );
        Ok(())
    })();
    fs::remove_dir_all(&dir)?;
    outcome
}

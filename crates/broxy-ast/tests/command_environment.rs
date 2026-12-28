//! Prefix assignments belong to one command. Arguments still expand in the parent.

use broxy_ast::{AstGuard, GuardVerdict, ViolationKind, inspect_git_script};

#[test]
fn guard_checks_the_local_environment_without_exporting_it_to_the_next_command() {
    let guard = AstGuard::default();
    assert_eq!(guard.check("git status; git status"), GuardVerdict::Allow);

    let prefixed = "GIT_CONFIG_COUNT=0 TAG=temporary git status";
    let verdict = guard.check(prefixed);
    let findings = verdict.violations();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, ViolationKind::PolicyTampering);
    assert_eq!(guard.check(&format!("{prefixed}; git status")), verdict);
}

#[test]
fn arguments_expand_in_the_parent_and_the_child_sees_all_prefix_assignments() {
    let intent = inspect_git_script(
        r#"MSG=outer
MSG=local git commit -m "$MSG"
MSG=inner COPY="$MSG" sh -c 'git commit -m "$MSG" -m "$COPY"'
git commit -m "$MSG""#,
    );
    assert!(intent.invokes_git);
    assert!(!intent.has_unresolved_git);
    assert_eq!(intent.commits.len(), 3);
    assert_eq!(intent.commits[0].messages, ["outer"]);
    assert_eq!(intent.commits[1].messages, ["inner", "inner"]);
    assert_eq!(intent.commits[2].messages, ["outer"]);
}

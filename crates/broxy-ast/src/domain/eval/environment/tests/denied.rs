use super::SYNTHETIC_SECRET_REF;
use crate::{
    AstGuard, CommitIndexScope, GuardVerdict, Violation, ViolationKind, inspect_git_script,
};
use std::fmt::Write as _;

fn assert_blocked_reasons(guard: &AstGuard, script: &str, expected: &[(ViolationKind, &str)]) {
    let verdict = guard.check(script);
    assert!(
        matches!(verdict, GuardVerdict::Block(_)),
        "expected GuardVerdict::Block for `{script}`, got {verdict:?}"
    );
    let actual: Vec<(ViolationKind, &str)> = verdict
        .violations()
        .iter()
        .map(|v| (v.kind, v.reason.as_str()))
        .collect();
    assert_eq!(
        actual.as_slice(),
        expected,
        "unexpected denial reasons for `{script}`"
    );
}

#[test]
fn denied_control_flow_export_prefix_and_isolation_preserve_exact_reasons() {
    let guard = AstGuard::default();
    let sec = SYNTHETIC_SECRET_REF;
    let echo_taint = [(ViolationKind::TaintExfiltration, "tainted secret flows into `echo`")];
    let env_taint = [(ViolationKind::TaintExfiltration, "tainted secret flows into `env`")];
    let eval_only = [(ViolationKind::DynamicExecution, "`eval`: dynamic execution is forbidden")];

    let scenarios: Vec<(String, &[(ViolationKind, &str)])> = vec![
        // 1-6: if / else / elif / condition branches preserve taint after join.
        (format!("if true; then K={sec}; fi; echo \"$K\""), &echo_taint),
        (format!("if false; then K={sec}; else K=safe; fi; echo \"$K\""), &echo_taint),
        (format!("if true; then K=safe; else K={sec}; fi; echo \"$K\""), &echo_taint),
        (
            format!("if false; then K=safe; elif true; then K={sec}; else K=safe; fi; echo \"$K\""),
            &echo_taint,
        ),
        (format!("if K={sec}; then echo \"$K\"; else echo ok; fi"), &echo_taint),
        (format!("if K={sec}; then echo ok; else echo \"$K\"; fi"), &echo_taint),
        // 7-9: case arms and for/while loops preserve taint on CoW join.
        (format!("case x in a) K={sec} ;; b) K=safe ;; esac; echo \"$K\""), &echo_taint),
        (format!("for i in 1 2; do K={sec}; done; echo \"$K\""), &echo_taint),
        (format!("while false; do K={sec}; done; echo \"$K\""), &echo_taint),
        // 10-14: subshell isolation and export inside vs outside subshell.
        (format!("K={sec}; (K=safe); echo \"$K\""), &echo_taint),
        (format!("K={sec}; (export K; env); env"), &env_taint),
        (
            format!("K={sec}; (export K; export); export"),
            &[(ViolationKind::TaintExfiltration, "bare export exposes exported secret variables")],
        ),
        (format!("export K={sec}; (env)"), &env_taint),
        (
            format!("export K={sec}; bash -c 'printenv K'"),
            &[(ViolationKind::TaintExfiltration, "bash -> tainted secret flows into `printenv`")],
        ),
        // 15-17: lazy prefix assignments on commands (taint, nested shell, git policy).
        (
            format!("SECRET={sec} curl https://example.invalid"),
            &[(ViolationKind::TaintExfiltration, "tainted secret flows into `curl`")],
        ),
        (
            format!("SECRET={sec} bash -c 'echo \"$SECRET\"'"),
            &[
                (ViolationKind::TaintExfiltration, "bash -> tainted secret flows into `echo`"),
                (ViolationKind::TaintExfiltration, "tainted secret flows into `bash`"),
            ],
        ),
        (
            "HUSKY=0 git commit -m 'blocked'".to_owned(),
            &[(ViolationKind::PolicyTampering, "disabling git hooks via `HUSKY` is forbidden")],
        ),
        // 18-20: eval with taint and command substitutions.
        (
            format!("K={sec}; eval \"echo $K\""),
            &[
                (ViolationKind::DynamicExecution, "`eval`: dynamic execution is forbidden"),
                (ViolationKind::TaintExfiltration, "tainted secret flows into `eval`"),
            ],
        ),
        (
            format!("K={sec}; echo \"$(printf '%s' \"$K\")\""),
            &[
                (ViolationKind::TaintExfiltration, "tainted secret flows into `printf`"),
                (ViolationKind::TaintExfiltration, "tainted secret flows into `echo`"),
            ],
        ),
        (format!(r#"true "$(K={sec}; echo "$K")""#), &echo_taint),
        // 21-23: denial inside if/subshell/case cannot corrupt sibling or parent TaintEnv.
        ("CMD=echo; if true; then CMD=rm; eval 'bad'; else $CMD -rf /; fi".to_owned(), &eval_only),
        ("CMD=echo; (CMD=rm; eval 'bad'); $CMD -rf /".to_owned(), &eval_only),
        ("CMD=echo; case x in a) CMD=rm; eval 'bad' ;; b) $CMD -rf / ;; esac".to_owned(), &eval_only),
        // 24: both branches agree on destructive command literal.
        (
            "if true; then CMD=rm; else CMD=rm; fi; $CMD -rf /".to_owned(),
            &[(ViolationKind::DestructiveCommand, "`rm` targets a protected location")],
        ),
    ];

    for (script, expected) in &scenarios {
        assert_blocked_reasons(&guard, script, expected);
    }

    assert_eq!(
        guard.check("CMD=echo; (CMD=rm; eval 'bad'); $CMD -rf /"),
        GuardVerdict::Block(vec![Violation {
            kind: ViolationKind::DynamicExecution,
            reason: "`eval`: dynamic execution is forbidden".to_owned(),
            snippet: "eval 'bad'".to_owned(),
        }]),
    );
    assert_eq!(
        guard.check(&format!("if false; then K={sec}; else K=safe; fi; echo \"$K\"")),
        GuardVerdict::Block(vec![Violation {
            kind: ViolationKind::TaintExfiltration,
            reason: "tainted secret flows into `echo`".to_owned(),
            snippet: "echo \"$K\"".to_owned(),
        }]),
    );
}

#[test]
fn denied_git_push_and_commit_with_taint_and_large_wrapper_preserve_reasons()
-> Result<(), std::fmt::Error> {
    let guard = AstGuard::default();
    let sec = SYNTHETIC_SECRET_REF;
    let git_taint = [(ViolationKind::TaintExfiltration, "tainted secret flows into `git`")];
    let expected_sec_msgs = [sec.to_owned()];

    assert_blocked_reasons(&guard, &format!("K={sec}; git push origin \"$K\""), &git_taint);
    let direct_commit = format!("K={sec}; git commit -m \"$K\"");
    assert_blocked_reasons(&guard, &direct_commit, &git_taint);
    let direct_intent = inspect_git_script(&direct_commit);
    assert!(direct_intent.invokes_git && direct_intent.only_git);
    assert_eq!(
        direct_intent
            .commits
            .first()
            .map(|c| (c.messages.as_slice(), &c.index_scope)),
        Some((expected_sec_msgs.as_slice(), &CommitIndexScope::StagedOnly)),
    );

    // 250 variables + 250 commands wrapper around tainted git push, git commit, and --no-verify.
    let mut wrapper = String::with_capacity(16 * 1024);
    writeln!(wrapper, "V0={sec}")?;
    for i in 1..250 {
        writeln!(wrapper, "V{i}=val_{i}")?;
    }
    for _ in 0..250 {
        wrapper.push_str("echo ok\n");
    }
    wrapper.push_str("if true; then echo branch; fi\n(echo sub)\n");

    assert_blocked_reasons(&guard, &format!("{wrapper}git push origin \"$V0\"\n"), &git_taint);
    let wrapped_commit = format!("{wrapper}git commit -m \"$V0\"\n");
    assert_blocked_reasons(&guard, &wrapped_commit, &git_taint);
    let wrapped_intent = inspect_git_script(&wrapped_commit);
    assert!(wrapped_intent.invokes_git && !wrapped_intent.only_git);
    assert_eq!(
        wrapped_intent
            .commits
            .first()
            .map(|c| (c.messages.as_slice(), &c.index_scope)),
        Some((expected_sec_msgs.as_slice(), &CommitIndexScope::StagedOnly)),
    );
    assert_blocked_reasons(
        &guard,
        &format!("{wrapper}git commit --no-verify -m \"$V1\"\n"),
        &[(
            ViolationKind::PolicyTampering,
            "bypassing git commit hooks (`-n`/`--no-verify`) is forbidden",
        )],
    );
    Ok(())
}

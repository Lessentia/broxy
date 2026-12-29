use super::*;

#[test]
fn git_message_overflow_survives_either_branch_order() -> TestResult {
    let big = "m".repeat(MAX_LITERAL_BYTES + 1);
    for (first, second) in [(big.as_str(), "ok"), ("ok", big.as_str())] {
        check_unresolved_message(&format!(
            "if cond; then MSG=\"{first}\"; else MSG=\"{second}\"; fi"
        ))?;
    }
    Ok(())
}

#[test]
fn git_intent_retains_skipped_branches_case_items_and_zero_iterations() -> TestResult {
    let big = "m".repeat(MAX_LITERAL_BYTES + 1);
    for branches in [
        "if cond; then MSG=ok; fi",
        "MSG=ok; if cond; then MSG=ok; elif other; then MSG=$big; else MSG=ok; fi",
        "MSG=ok; if cond; then MSG=ok; elif MSG=$big; other; then MSG=ok; else :; fi",
        "MSG=ok; case \"$key\" in a) MSG=$big ;; b) MSG=ok ;; esac",
        "case \"$key\" in a) MSG=ok ;; esac",
        "for key in a b; do MSG=ok; done",
        "for ((i=0; i<0; i++)); do MSG=ok; done",
        "MSG=ok; for MSG in \"$big\"; do :; done",
        "while cond; do MSG=ok; done",
        "MSG=ok; while MSG=$big; cond; do MSG=ok; done",
        "until cond; do MSG=ok; done",
    ] {
        check_unresolved_message(&format!("big='{big}'\nMSG=$big\n{branches}"))?;
    }
    Ok(())
}

#[test]
fn git_join_preserves_equal_literals_and_accumulates_staging_and_non_git() -> TestResult {
    let script = "if cond; then git add file; MSG=ok; else MSG=ok; fi\ngit commit -m \"$MSG\"";
    let intent = inspect_git_script(script);
    assert!(!intent.only_git);
    assert!(!intent.has_unresolved_git);
    let call = only_commit(&intent)?;
    assert_eq!(call.messages, ["ok"]);
    assert_eq!(call.index_scope, CommitIndexScope::PrecededByStaging);
    Ok(())
}

#[test]
fn git_case_carries_bindings_only_across_fallthrough() -> TestResult {
    let big = "m".repeat(MAX_LITERAL_BYTES + 1);
    let setup = format!("big='{big}'; MSG=ok; tmp=ok; case a in a) tmp=$big");
    for tail in [
        ";& b) MSG=$tmp ;; esac",
        ";;& a) MSG=$tmp ;; esac",
        ";;& b) : ;; a) MSG=$tmp ;; esac",
    ] {
        check_unresolved_message(&format!("{setup} {tail}"))?;
    }
    let separate = inspect_git_script(&format!(
        "{setup} ;; b) MSG=$tmp ;; esac; git commit -m \"$MSG\""
    ));
    assert!(!separate.has_unresolved_git);
    assert_eq!(only_commit(&separate)?.messages, ["ok"]);

    let exhaustive = inspect_git_script(
        "MSG=old; case \"$key\" in a) MSG=ok ;; *) MSG=ok ;; esac; git commit -m \"$MSG\"",
    );
    assert!(!exhaustive.has_unresolved_git);
    assert_eq!(only_commit(&exhaustive)?.messages, ["ok"]);
    Ok(())
}

#[test]
fn git_loop_propagates_later_iterations_inside_and_after_the_body() -> TestResult {
    let big = "m".repeat(MAX_LITERAL_BYTES + 1);
    for head in [
        "for k in a b",
        "while cond",
        "until cond",
        "for ((i=0; i<2; i++))",
    ] {
        let body = format!("big='{big}'; MSG=ok; next=ok; {head}; do MSG=$next; next=$big");
        check_unresolved_message(&format!("{body}; done"))?;
        let inside = inspect_git_script(&format!("{body}; git commit -m \"$MSG\"; done"));
        assert!(inside.has_unresolved_git);
        let call = only_commit(&inside)?;
        assert!(call.has_unresolved_args);
        // The first iteration still supplies a message that must be scanned.
        assert_eq!(call.messages, ["ok"]);
    }
    Ok(())
}

#[test]
fn git_loop_marks_unfinished_propagation_without_repeating_commits() -> TestResult {
    let intent = inspect_git_script(
        "a=ok; b=ok; c=ok; d=ok; e=ok; f=ok; g=ok; h=ok; i=ok; while cond; do \
         a=$b; b=$c; c=$d; d=$e; e=$f; f=$g; g=$h; h=$i; i=other; git commit -m ok; done",
    );
    assert!(intent.has_unresolved_git);
    assert_eq!(only_commit(&intent)?.messages, ["ok"]);
    Ok(())
}

#[test]
fn git_loop_keeps_earlier_calls_and_carries_staging_between_iterations() -> TestResult {
    let intent = inspect_git_script(
        "git commit -m before; while cond; do git commit -m inside; git add file; done",
    );
    assert!(!intent.has_unresolved_git);
    let [before, inside] = intent.commits.as_slice() else {
        return Err("expected one commit before and one inside the loop".into());
    };
    assert_eq!(before.messages, ["before"]);
    assert_eq!(before.index_scope, CommitIndexScope::StagedOnly);
    assert_eq!(inside.messages, ["inside"]);
    assert_eq!(inside.index_scope, CommitIndexScope::PrecededByStaging);
    Ok(())
}

#[test]
fn unresolved_git_subcommand_may_stage_a_later_commit() -> TestResult {
    let intent = inspect_git_script(
        "if cond; then op=add; else op=stage; fi; git \"$op\" file; git commit -m ok",
    );
    assert!(intent.has_unresolved_git);
    let call = only_commit(&intent)?;
    assert_eq!(call.index_scope, CommitIndexScope::PrecededByStaging);
    assert!(!call.has_unresolved_args);

    let known = inspect_git_script("op=status; git \"$op\" file; git commit -m ok");
    assert!(!known.has_unresolved_git);
    assert_eq!(
        only_commit(&known)?.index_scope,
        CommitIndexScope::StagedOnly
    );
    Ok(())
}

#[test]
fn git_loop_discovers_commit_on_a_later_iteration() -> TestResult {
    let intent =
        inspect_git_script(r#"op=add; for k in a b; do git "$op" -- file; op=commit; done"#);
    let call = only_commit(&intent)?;
    assert!(intent.has_unresolved_git && call.has_unresolved_args);
    assert_eq!(call.index_scope, CommitIndexScope::PrecededByStaging);
    Ok(())
}

#[test]
fn git_dynamic_subcommand_checks_whole_alternatives_and_keeps_the_repo() -> TestResult {
    let saturated = case_alternatives(16, "status");
    for setup in ["", saturated.as_str()] {
        let intent = inspect_git_script(&format!(r#"{setup}git -C sub "$v" -m fixed -- file"#));
        let call = only_commit(&intent)?;
        assert!(intent.has_unresolved_git && call.has_unresolved_args);
        assert_eq!(call.index_scope, CommitIndexScope::PrecededByStaging);
        assert_eq!(call.repo_dir.as_deref(), Some(std::path::Path::new("sub")));
        assert_eq!(call.messages, ["fixed"]);
    }
    for script in [
        r#"git "$HOME""#,
        r#"git "commit$unknown""#,
        r#"if cond; then op=committer; else op=add; fi; git "$op""#,
    ] {
        let intent = inspect_git_script(script);
        assert!(
            intent.has_unresolved_git && intent.commits.is_empty(),
            "{script}"
        );
    }
    Ok(())
}

#[test]
fn git_loop_retains_a_commit_when_its_subcommand_becomes_unknown() -> TestResult {
    let intent = inspect_git_script(
        r#"op=commit; for k in a b; do git "$op" -- file; op=add; done; git commit -m after"#,
    );
    let [first, after] = intent.commits.as_slice() else {
        return Err("expected the original command and the following commit".into());
    };
    assert!(intent.has_unresolved_git);
    assert!(first.has_unresolved_args);
    assert_eq!(first.index_scope, CommitIndexScope::PrecededByStaging);
    assert_eq!(after.messages, ["after"]);
    assert_eq!(after.index_scope, CommitIndexScope::PrecededByStaging);
    Ok(())
}

#[test]
fn git_replays_merge_by_site_across_separately_parsed_shells() -> TestResult {
    let intent = inspect_git_script(
        r#"repo=one; msg=first; for k in a b; do
            bash -c 'git commit -m same'
            git -C "$repo" commit -m "$msg" -m fixed
            bash -c 'git commit -m same'
            repo=two; msg=later
        done"#,
    );
    let [left, middle, right] = intent.commits.as_slice() else {
        return Err("each of the three sites must appear exactly once".into());
    };
    assert_eq!(left.messages, ["same"]);
    assert_eq!(right, left);
    assert_eq!(middle.messages, ["first", "fixed"]);
    assert!(middle.repo_dir.is_none());
    assert!(middle.has_unresolved_args);
    assert!(intent.has_unresolved_git);

    let paths = inspect_git_script(r#"p=one; for k in a b; do git commit -- "$p"; p=two; done"#);
    let call = only_commit(&paths)?;
    assert!(call.has_unresolved_args);
    assert_eq!(call.index_scope, CommitIndexScope::AllTracked);
    Ok(())
}

#[test]
fn git_pass_limit_widens_writes_inside_and_after_the_loop() -> TestResult {
    let intent = inspect_git_script(
        r#"stable=kept; a=ok; b=ok; c=ok; d=ok; e=ok; f=ok; g=ok; h=ok; i=ok
        for k in 1 2 3 4 5 6 7 8 9; do
            [[ stable = stable ]]
            git commit -m "$a"
            a=$b; b=$c; c=$d; d=$e; e=$f; f=$g; g=$h; h=$i; i=other
        done
        git commit -m "$a" -m "$stable""#,
    );
    let [inside, after] = intent.commits.as_slice() else {
        return Err("expected one commit inside and one after the loop".into());
    };
    assert!(intent.has_unresolved_git);
    assert!(inside.has_unresolved_args && after.has_unresolved_args);
    assert_eq!(inside.messages, ["ok"]);
    assert_eq!(after.messages, ["kept"]);
    Ok(())
}

#[test]
fn git_nested_loops_share_the_replay_budget_and_widen_the_outer_body() -> TestResult {
    // Reset x so each inner loop needs a replay. The outer loop alone needs only two.
    let inner = "x=ok; for j in a b; do x=other; done; ";
    for (count, exhausted) in [(1, false), (256, true)] {
        let script = format!(
            r#"MSG=ok; for k in a b; do {}git commit -m "$MSG"; MSG=ok; done
            git commit -m "$MSG""#,
            inner.repeat(count)
        );
        let intent = inspect_git_script(&script);
        let [inside, after] = intent.commits.as_slice() else {
            return Err("nested replays must preserve both commit sites".into());
        };
        assert_eq!(intent.has_unresolved_git, exhausted);
        assert_eq!(inside.has_unresolved_args, exhausted);
        assert_eq!(inside.messages, ["ok"]);
        assert_eq!(after.has_unresolved_args, exhausted);
        assert_eq!(after.messages.is_empty(), exhausted);
    }
    Ok(())
}

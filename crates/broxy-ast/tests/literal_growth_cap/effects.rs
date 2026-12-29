use super::*;

#[test]
fn prefix_environment_tracks_argument_writes_without_leaking_local_bindings() -> TestResult {
    let bindings = [
        ("i".to_owned(), "0".to_owned()),
        ("LABEL".to_owned(), "outer".to_owned()),
    ];
    let intent = inspect_git_script_with_env(
        r#"LABEL=local sh -c 'git commit -m "$i" -m "$LABEL"' "$((i++))"
git commit -m "$i" -m "$LABEL""#,
        &bindings,
    );
    let [child, parent] = intent.commits.as_slice() else {
        return Err("expected one nested and one subsequent commit".into());
    };
    assert!(intent.has_unresolved_git);
    assert!(child.has_unresolved_args);
    assert!(parent.has_unresolved_args);
    assert_eq!(child.messages, ["local"]);
    assert_eq!(parent.messages, ["outer"]);
    Ok(())
}

#[test]
fn git_arithmetic_writes_forget_only_the_target() -> TestResult {
    for update in [
        "for ((; i<2; i++)); do :; done",
        "for ((i=1; i<2; ++i)); do :; done",
        "for ((; i<2; i+=1)); do :; done",
        "for i in a b; do :; done",
        "((i++))",
        "(( --i ))",
        "(( i = j ))",
        "n=$((i--))",
        r#"echo "$((++i))""#,
    ] {
        let script = format!(r#"i=0; j=kept; {update}; git commit -m "$i" -m "$j""#);
        let intent = inspect_git_script(&script);
        let call = only_commit(&intent)?;
        assert!(
            intent.has_unresolved_git && call.has_unresolved_args,
            "{update}"
        );
        assert_eq!(call.messages, ["kept"], "{update}");
    }
    for op in [
        "=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "^=", "|=",
    ] {
        check_unresolved_message(&format!("MSG=0; n=$((MSG {op} 1))"))?;
    }
    let read =
        inspect_git_script(r#"i=0; (( i == 0 )); [[ i = i ]]; echo $((i+1)); git commit -m "$i""#);
    assert!(!read.has_unresolved_git);
    assert_eq!(only_commit(&read)?.messages, ["0"]);
    Ok(())
}

#[test]
fn git_arithmetic_chains_forget_every_target_but_keep_the_source() -> TestResult {
    let intent = inspect_git_script(r#"i=0; j=0; n=$((i=j=1)); git commit -m "$j""#);
    let call = only_commit(&intent)?;
    assert!(intent.has_unresolved_git && call.has_unresolved_args);
    assert!(call.messages.is_empty());

    let chain = inspect_git_script(
        r#"a=0; b=0; c=0; rhs=1; n=$((a=b=c=rhs)); git commit -m "$a" -m "$b" -m "$c" -m "$rhs""#,
    );
    let call = only_commit(&chain)?;
    assert!(chain.has_unresolved_git && call.has_unresolved_args);
    assert_eq!(call.messages, ["1"]);
    Ok(())
}

#[test]
fn git_case_forced_fallthrough_cannot_exit_before_the_wildcard() -> TestResult {
    for arms in [
        "a) MSG=tmp ;& *) MSG=ok ;;",
        "a) MSG=tmp ;& b) MSG=next ;& *) MSG=ok ;;",
        "a) MSG=tmp ;;& *) MSG=ok ;;",
        "a) MSG=tmp ;;& b) MSG=next ;;& *) MSG=ok ;;",
        "*) MSG=ok ;;& b) : ;;",
        "*) MSG=ok ;;&",
    ] {
        let intent = inspect_git_script(&format!(
            r#"case "$key" in {arms} esac; git commit -m "$MSG""#
        ));
        assert!(!intent.has_unresolved_git, "{arms}");
        assert_eq!(only_commit(&intent)?.messages, ["ok"]);
    }
    check_unresolved_message(r#"case "$key" in a) MSG=tmp ;; *) MSG=ok ;; esac"#)?;
    check_unresolved_message(r#"MSG=ok; case "$key" in a) MSG=tmp ;;& b) MSG=ok ;; esac"#)?;
    Ok(())
}

#[test]
fn git_terminal_case_operators_keep_both_commit_sites_and_literal_text() -> TestResult {
    for end in [";&", ";;&"] {
        let intent = inspect_git_script(&format!(
            r#"case "$key" in *) git commit -m 'é ;;& esac'; MSG=done {end} # last arm
            esac; git commit -m "$MSG""#
        ));
        assert!(!intent.has_unresolved_git, "{end}");
        let [inside, after] = intent.commits.as_slice() else {
            return Err("expected both commits around the case terminator".into());
        };
        assert_eq!(inside.messages, ["é ;;& esac"]);
        assert_eq!(after.messages, ["done"]);
        check_unresolved_message(&format!("case x in a) MSG=maybe {end} esac"))?;
    }
    Ok(())
}

#[test]
fn git_malformed_case_keeps_recovered_commands_and_marks_uncertainty() -> TestResult {
    let intent = inspect_git_script("case x in git commit -m inside ;; esac; git commit -m after");
    assert!(intent.has_unresolved_git);
    let [inside, after] = intent.commits.as_slice() else {
        return Err("expected the damaged arm and following command".into());
    };
    assert_eq!(inside.messages, ["inside"]);
    assert_eq!(after.messages, ["after"]);
    Ok(())
}

#[test]
fn git_distinguishes_arithmetic_commands_from_dynamic_executables() -> TestResult {
    for (expression, unresolved) in [("(( i == 0 ))", false), ("$(( i == 0 ))", true)] {
        let intent = inspect_git_script(&format!(r#"i=0; {expression}; git commit -m "$i""#));
        assert_eq!(intent.has_unresolved_git, unresolved, "{expression}");
        assert_eq!(only_commit(&intent)?.messages, ["0"]);
    }
    Ok(())
}

#[test]
fn git_malformed_case_joins_possible_writes_before_the_next_arm() -> TestResult {
    let intent = inspect_git_script(
        r#"MSG=base; case x in a) : 3<>scratch; MSG=other ;; x) git commit -m "$MSG" ;; esac"#,
    );
    assert!(intent.has_unresolved_git);
    let call = only_commit(&intent)?;
    assert!(call.has_unresolved_args);
    assert!(call.messages.is_empty());
    Ok(())
}

#[test]
fn git_redirected_arithmetic_keeps_nested_commits_and_read_only_bindings() -> TestResult {
    for redirect in ["<<<", ">"] {
        let intent = inspect_git_script(&format!(
            r#"i=0; (( i == 0 )) {redirect} "$(git commit -m inside)"; git commit -m "$i""#
        ));
        assert!(!intent.has_unresolved_git, "{redirect}");
        assert!(!intent.only_git);
        let [inside, after] = intent.commits.as_slice() else {
            return Err("expected the redirect substitution and the following commit".into());
        };
        assert_eq!(inside.messages, ["inside"]);
        assert_eq!(after.messages, ["0"]);
    }
    for command in [
        "(( i == 0 )) arg",
        "X=x (( i == 0 ))",
        "$(( i == 0 )) <<< in",
    ] {
        assert!(inspect_git_script(command).has_unresolved_git, "{command}");
    }
    Ok(())
}

#[test]
fn git_command_redirects_visit_substitutions_without_adding_arguments() -> TestResult {
    let nested = inspect_git_script(r#"git status <<< "$(git commit -m inside)""#);
    assert!(nested.only_git);
    assert!(!nested.has_unresolved_git);
    assert_eq!(only_commit(&nested)?.messages, ["inside"]);

    let plain = inspect_git_script("git commit -m ok");
    for redirect in [r#"<<< "literal""#, ">out", "<<EOF\nliteral\nEOF\n"] {
        let intent = inspect_git_script(&format!("git commit -m ok {redirect}"));
        assert_eq!(intent, plain, "{redirect}");
    }
    Ok(())
}

#[test]
fn git_here_string_expands_in_the_callers_environment() -> TestResult {
    let intent =
        inspect_git_script(r#"MSG=base; MSG=other git status <<< "$(git commit -m "$MSG")""#);
    assert_eq!(only_commit(&intent)?.messages, ["base"]);
    assert!(!intent.has_unresolved_git);
    Ok(())
}

#[test]
fn git_terminal_case_accepts_line_continuations_and_closing_backticks() -> TestResult {
    for gap in ["\\\n", "\\\r\n", "\\\n # last arm\n \\\r\n"] {
        let intent = inspect_git_script(&format!(
            r#"case x in *) MSG=ok ;;& {gap}esac; git commit -m "$MSG""#
        ));
        assert!(!intent.has_unresolved_git, "{gap:?}");
        assert_eq!(only_commit(&intent)?.messages, ["ok"]);
    }
    let nested = inspect_git_script("v=`case x in *) echo hi ;;& esac`; git commit -m ok");
    assert!(!nested.has_unresolved_git);
    assert_eq!(only_commit(&nested)?.messages, ["ok"]);
    Ok(())
}

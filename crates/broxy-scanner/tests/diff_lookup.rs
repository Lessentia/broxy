use broxy_scanner::{
    FindingKind, PrivacyMode, ScannerEngine, ScannerError, check_parsed_diff, parse_unified_diff,
};

fn synthetic_handle(id: usize) -> String {
    format!("{{{{ref:org_{id:08x}}}}}")
}

#[test]
fn ordered_and_reordered_hunks_keep_every_added_coordinate() -> Result<(), ScannerError> {
    let engine = ScannerEngine::new()?;
    for n in [1, 4, 5, 32, 33, 65] {
        let rows = format!("+{}\n", synthetic_handle(n)).repeat(n);
        let input = format!("--- a/f\n+++ b/f\n@@ -0,0 +7,{n} @@\n{rows}");
        let mut diff = parse_unified_diff(input.as_bytes());
        let expected = check_parsed_diff(&engine, &diff, PrivacyMode::Off);
        let lines: Vec<_> = expected.findings.iter().map(|f| f.line).collect();
        assert_eq!(lines, (7..7 + n).collect::<Vec<_>>());
        assert!(
            expected
                .findings
                .iter()
                .all(|f| f.kind == FindingKind::BroxyHandle)
        );

        for hunk in &mut diff.hunks {
            hunk.added_lines.reverse();
        }
        assert_eq!(
            check_parsed_diff(&engine, &diff, PrivacyMode::Off),
            expected
        );
    }
    Ok(())
}

#[test]
fn nested_ranges_select_the_first_stored_line() -> Result<(), ScannerError> {
    let engine = ScannerEngine::new()?;
    let rows = format!("+{}\n", synthetic_handle(64)).repeat(64);
    let input = format!("--- a/f\n+++ b/f\n@@ -0,0 +42,64 @@\n{rows}");
    let mut diff = parse_unified_diff(input.as_bytes());
    for hunk in &mut diff.hunks {
        if let Some(first) = hunk.added_lines.first_mut() {
            first.range.end = hunk.post_text.len();
        }
    }
    let report = check_parsed_diff(&engine, &diff, PrivacyMode::Off);
    let lines: Vec<_> = report.findings.iter().map(|f| f.line).collect();
    assert_eq!(lines, [42]);
    Ok(())
}

#[test]
fn sorted_ends_alone_cannot_rule_out_a_later_overlap() -> Result<(), ScannerError> {
    let engine = ScannerEngine::new()?;
    let handle = synthetic_handle(5);
    let hits = format!("+{handle}\n").repeat(5);
    let tail = "+x\n".repeat(60);
    let input = format!("--- a/f\n+++ b/f\n@@ -1,1 +1,66 @@\n{hits} {handle}\n{tail}");
    let mut diff = parse_unified_diff(input.as_bytes());
    let before = check_parsed_diff(&engine, &diff, PrivacyMode::Off);
    assert_eq!(before.findings.len(), 5);

    // Only the last entry now covers the context line. The ends are still sorted.
    for hunk in &mut diff.hunks {
        if let Some(last) = hunk.added_lines.last_mut() {
            last.range.start = 0;
        }
    }
    let after = check_parsed_diff(&engine, &diff, PrivacyMode::Off);
    let lines: Vec<_> = after.findings.iter().map(|f| f.line).collect();
    assert_eq!(lines, [1, 2, 3, 4, 5, 66]);
    Ok(())
}

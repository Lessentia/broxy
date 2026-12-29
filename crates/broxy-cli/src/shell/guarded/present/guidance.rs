//! Agent-only navigation for stored command reports. Never search the command body for handles.
use broxy_logzoom::ExitOutcome;
use broxy_proxy::IpcTermination;
use broxy_vault::RefHandle;

const LEGACY: &str = "drill: broxy log slice <ref> <a..b> | grep <ref> <pat> | facts <ref> <key>";
const LOOKUP: &str = "broxy log facts --field F <ref> KEY | grep -C 4 <ref> REGEX | triage <ref>";

pub(super) fn prefer_lookup(text: &mut String, handle: &RefHandle, termination: IpcTermination) {
    // Only older daemons need translation. Preserve compact reports and their storage disclosures.
    let Some((header, _)) = text.split_once('\n') else {
        return;
    };
    let Some(head) = header.strip_suffix(LEGACY) else {
        return;
    };
    let Some((prefix, fields)) = head.split_once(handle.as_str()) else {
        return;
    };
    let valid_prefix = match ExitOutcome::from(termination).failure() {
        None => prefix.is_empty(),
        Some(status) => prefix.strip_prefix(&status) == Some(" | "),
    };
    if valid_prefix && fields.starts_with(" | lines=") {
        text.replace_range(head.len()..header.len(), LOOKUP);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use broxy_vault::RefKind;

    #[test]
    fn legacy_and_current_daemons_produce_the_same_hint() -> Result<(), Box<dyn std::error::Error>>
    {
        let handle = RefHandle::build(RefKind::Log, "abcdef1234567890", b"")?;
        let report = |hint: &str| {
            format!(
                "{} | lines=42 | unique_errors=0 | saved=85% | {hint}\n[TAIL]\n",
                handle.as_str()
            )
        };
        let current = report(LOOKUP);
        for mut text in [report(LEGACY), report(LOOKUP)] {
            let bytes = text.len();
            prefer_lookup(&mut text, &handle, IpcTermination::Success);
            assert_eq!(text, current);
            assert!(text.len() <= bytes);
            prefer_lookup(&mut text, &handle, IpcTermination::Success);
            assert_eq!(text, current);
        }
        Ok(())
    }

    #[test]
    fn only_the_matching_report_header_changes() -> Result<(), Box<dyn std::error::Error>> {
        let handle = RefHandle::build(RefKind::Log, "abcdef1234567890", b"")?;
        let foreign = RefHandle::build(RefKind::Log, "1234567890abcdef", b"")?;
        let failed = IpcTermination::ExitCode(9);
        let header = format!(
            "FAILED (exit code 9) | {} | lines=60 | unique_errors=1 | saved=50% | {LEGACY}\n",
            handle.as_str()
        );
        let original = header.repeat(2);
        let mut report = original.clone();
        prefer_lookup(&mut report, &foreign, failed);
        assert_eq!(report, original);
        prefer_lookup(&mut report, &handle, IpcTermination::Success);
        assert_eq!(report, original);
        prefer_lookup(&mut report, &handle, failed);
        assert!(report.len() <= original.len());
        assert!(report.ends_with(&header));
        assert!(report.contains(LOOKUP));

        let compact = format!(
            "FAILED (exit code 9) {} lines=60 folded=42 exact (full log stored)\n",
            handle.as_str()
        );
        let mut folded = compact.clone();
        prefer_lookup(&mut folded, &handle, failed);
        assert_eq!(folded, compact);

        let literal = format!("command output\n{header}");
        let mut body = literal.clone();
        prefer_lookup(&mut body, &handle, failed);
        assert_eq!(body, literal);
        Ok(())
    }
}

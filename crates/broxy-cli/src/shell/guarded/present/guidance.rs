//! Agent-only navigation for stored command reports. Never search the command body for handles.
use broxy_logzoom::ExitOutcome;
use broxy_proxy::IpcTermination;
use broxy_vault::RefHandle;

pub(super) fn prefer_lookup(text: &mut String, handle: &RefHandle, termination: IpcTermination) {
    const LEGACY: &str =
        "drill: broxy log slice <ref> <a..b> | grep <ref> <pat> | facts <ref> <key>";
    const LOOKUP: &str = "broxy log facts <ref> <key> | grep <ref> <pat> -C 2 | triage <ref>";
    let Some((header, _)) = text.split_once('\n') else {
        return;
    };
    let Some((prefix, fields)) = header.split_once(handle.as_str()) else {
        return;
    };
    let valid_prefix = match ExitOutcome::from(termination).failure() {
        None => prefix.is_empty(),
        Some(status) => matches!(prefix.strip_prefix(&status), Some(" | " | " ")),
    };
    if !valid_prefix {
        return;
    }
    // Match only known daemon suffixes. Leave unknown formats and all evidence intact.
    if fields.starts_with(" | lines=")
        && let Some(head) = header.strip_suffix(LEGACY)
    {
        text.replace_range(head.len()..header.len(), LOOKUP);
    } else if fields.starts_with(" lines=")
        && fields.contains(" folded=")
        && let Some(head) = header.strip_suffix("(full log stored)")
    {
        text.replace_range(head.len()..header.len(), "log triage <ref>");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use broxy_vault::RefKind;

    #[test]
    fn only_the_matching_report_header_changes() -> Result<(), Box<dyn std::error::Error>> {
        let handle = RefHandle::build(RefKind::Log, "abcdef1234567890", b"")?;
        let foreign = RefHandle::build(RefKind::Log, "1234567890abcdef", b"")?;
        let failed = IpcTermination::ExitCode(9);
        let header = format!(
            "FAILED (exit code 9) {} lines=60 folded=42 exact (full log stored)\n",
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
        assert!(report.contains("exact log triage <ref>\n"));

        let literal = format!("command output\n{header}");
        let mut body = literal.clone();
        prefer_lookup(&mut body, &handle, failed);
        assert_eq!(body, literal);
        Ok(())
    }
}

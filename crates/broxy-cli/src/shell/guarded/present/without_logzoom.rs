use super::super::salvage::emit_offline_plain;
use super::{
    Diagnostic, Endpoint, IpcRequest, IpcResponse, LocalRendered, OutputMode, PresentErr,
    PresentedExpect, ReportMode, Stage, Terminal, WithoutLogzoom, bounded_source_lines,
    emit_local_rendered, emit_presented, record_presentation, stage, strip_ansi,
};

pub(super) fn present_without_logzoom(
    terminal: &mut dyn Terminal,
    live: Option<&Endpoint>,
    input: WithoutLogzoom,
    local: impl Fn(&mut dyn Terminal, String) -> Result<(String, usize), PresentErr>,
    local_report: impl Fn(
        &mut dyn Terminal,
        String,
        Vec<(usize, usize)>,
    ) -> Result<LocalRendered, PresentErr>,
) -> Result<(), PresentErr> {
    let WithoutLogzoom {
        mode,
        view,
        end,
        spin,
        text,
        jumps,
        termination,
        truncated,
    } = input;
    if matches!(mode, OutputMode::Default | OutputMode::Triage)
        && let Some(ep) = live
        && ep.supports_capture_window()
    {
        stage(terminal, Stage::Ipc);
        let max_lines = Some(bounded_source_lines(&text, &jumps));
        let req = IpcRequest::Diagnose(Diagnostic {
            text,
            termination,
            jumps,
            truncated,
            spin,
            mode: view,
            store_log: false,
        });
        return match ep.request(&req) {
            Ok(reply) => emit_presented(
                terminal,
                reply,
                PresentedExpect {
                    end,
                    mode: view,
                    termination,
                    truncated,
                    max_lines,
                    store_log: false,
                },
            ),
            Err(err) => Err((Stage::Ipc, err.reason)),
        };
    }
    if let (Some(ep), Some((command, exit_code))) = (live, spin)
        && let Ok(IpcResponse::SpinOutcome {
            action,
            count,
            signature,
            hint,
        }) = ep.request(&IpcRequest::SpinObserve {
            command,
            exit_code,
            stderr_sample: text.chars().take(512).collect(),
        })
        && action != "continue"
    {
        terminal.err_line(format_args!(
            "broxy anti-spin [{action} x{count} sig={signature}]: {hint}"
        ));
    }
    if mode == OutputMode::Triage {
        let rendered = local_report(terminal, text, jumps)?;
        emit_local_rendered(terminal, rendered, "\n", ReportMode::Triage, termination);
        return Ok(());
    }
    if mode == OutputMode::Default {
        let (body, omitted) = match live {
            Some(ep) => {
                stage(terminal, Stage::Ipc);
                let redacted = ep
                    .text(&IpcRequest::Redact {
                        text: strip_ansi(&text),
                    })
                    .map_err(|err| (Stage::Ipc, err.reason))?;
                (redacted, 0)
            }
            None => local(terminal, text)?,
        };
        record_presentation(terminal, omitted, None);
        if let Some(status) = broxy_logzoom::ExitOutcome::from(termination).failure() {
            terminal.out_line(format_args!("{status}"));
        }
        if truncated {
            terminal.err_line(format_args!("broxy: capture truncated"));
        }
        if omitted > 0 {
            let unit = if omitted == 1 { "line" } else { "lines" };
            terminal.out_line(format_args!(
                "partial output: omitted {omitted} malformed private JSON {unit}"
            ));
            terminal.err_line(format_args!(
                "broxy: partial output: omitted {omitted} malformed private JSON {unit}"
            ));
        }
        if live.is_none() {
            emit_offline_plain(terminal, body, jumps, omitted, truncated, termination);
        } else {
            terminal.out(format_args!("{body}"));
        }
    }
    Ok(())
}

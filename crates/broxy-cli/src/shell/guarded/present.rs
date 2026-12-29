//! Final presentation of captured command output across daemon and local routes.

mod guidance;
mod without_logzoom;
use without_logzoom::present_without_logzoom;

use super::super::{
    capture,
    efficiency::{partial_omissions, stage},
    endpoint::Endpoint,
    io::Terminal,
    runner::local_redact_mixed,
};
use super::salvage::{
    LocalRendered, bounded_source_lines, emit_local_rendered, salvage_delivery_triage_text,
};
use crate::domain::{
    args::OutputMode,
    config::BroxyConfig,
    efficiency::{FailureReason, Stage},
};
use broxy_logzoom::{
    RedactedTranscript, ReportMode, TranscriptCapture, domain::window::LineMap, strip_ansi,
};
use broxy_proxy::{
    CaptureFinish, IpcRequest, IpcResponse, IpcTermination, domain::ipc::Diagnostic,
};
use broxy_vault::RefHandle;

pub(super) type PresentErr = (Stage, FailureReason);

fn record_presentation(terminal: &mut dyn Terminal, omitted: usize, log_ref: Option<RefHandle>) {
    terminal.recovery().record_presentation(omitted, log_ref);
    partial_omissions(terminal, omitted);
}

struct PresentedExpect {
    end: &'static str,
    mode: ReportMode,
    termination: IpcTermination,
    truncated: bool,
    max_lines: Option<usize>,
    store_log: bool,
}

fn emit_presented(
    terminal: &mut dyn Terminal,
    reply: IpcResponse,
    expect: PresentedExpect,
) -> Result<(), PresentErr> {
    let IpcResponse::Presented {
        mut text,
        notice,
        omitted_lines,
        log_ref,
    } = reply
    else {
        return Err((Stage::Ipc, FailureReason::IpcError));
    };
    if !expect.store_log && log_ref.is_some() {
        return Err((Stage::Ipc, FailureReason::IpcError));
    }
    if expect.mode == ReportMode::Triage
        && !capture::matches_observation(
            &text,
            expect.termination,
            omitted_lines,
            expect.store_log,
            log_ref.as_ref(),
            expect.truncated,
            expect.max_lines,
        )
    {
        return Err((Stage::Ipc, FailureReason::IpcError));
    }
    if let (ReportMode::Agent, Some(handle)) = (expect.mode, &log_ref) {
        guidance::prefer_lookup(&mut text, handle, expect.termination);
    }
    let has_ref = log_ref.is_some();
    record_presentation(terminal, omitted_lines, log_ref);
    if let Some(note) = notice {
        terminal.err_line(format_args!("broxy {note}"));
    }
    if !terminal.out(format_args!("{text}{}", expect.end))
        && !has_ref
        && expect.mode == ReportMode::Triage
        && let Some(max_lines) = expect.max_lines
        && let Some(summary) = salvage_delivery_triage_text(
            &text,
            expect.termination,
            expect.truncated,
            max_lines,
            omitted_lines,
            true,
        )
    {
        terminal.recovery().record_delivery_summary(summary);
    }
    Ok(())
}

pub(super) fn present(
    terminal: &mut dyn Terminal,
    cfg: &BroxyConfig,
    live: Option<&Endpoint>,
    spin: Option<(String, i32)>,
    mode: OutputMode,
    output: capture::Output,
) -> Result<(), PresentErr> {
    let capture::Output {
        text,
        termination,
        jumps,
        truncated,
        omitted_lines,
        capture_lease,
        ..
    } = output;
    let outcome = termination.into();
    let view = match mode {
        OutputMode::Triage => ReportMode::Triage,
        OutputMode::Default if crate::shell::io::agent_mode() => ReportMode::Agent,
        OutputMode::Default | OutputMode::Raw | OutputMode::RawWithStdin => ReportMode::Plain,
    };
    let end = if view == ReportMode::Triage { "\n" } else { "" };
    if let (Some(ep), Some(lease)) = (live, capture_lease) {
        return finish_daemon_capture(
            terminal,
            ep,
            lease,
            CaptureMeta {
                termination,
                spin,
                mode: view,
                store_log: cfg.modules.logzoom.is_on(),
                end,
            },
        );
    }
    let local =
        |terminal: &mut dyn Terminal, text: String| -> Result<(String, usize), PresentErr> {
            if truncated {
                Ok((text, omitted_lines))
            } else {
                stage(terminal, Stage::Redaction);
                local_redact_mixed(&strip_ansi(&text), &cfg.modules.to_scan_policy())
                    .map(|res| (res.text, res.omitted_lines))
                    .map_err(|err| (Stage::Redaction, err.reason))
            }
        };
    let local_report = |terminal: &mut dyn Terminal,
                        text: String,
                        jumps: Vec<(usize, usize)>|
     -> Result<LocalRendered, PresentErr> {
        stage(terminal, Stage::Presentation);
        let has_gaps = !jumps.is_empty();
        let max_lines = bounded_source_lines(&text, &jumps);
        let map = LineMap::new(jumps, text.lines().count())
            .map_err(|_| (Stage::Presentation, FailureReason::Unknown))?;
        let (safe, omitted) = local(terminal, text)?;
        record_presentation(terminal, omitted, None);
        let transcript = RedactedTranscript {
            capture: TranscriptCapture::Combined(safe),
            outcome,
            truncated,
        };
        stage(terminal, Stage::Presentation);
        let body = transcript.report_partial(map.clone(), omitted, None, view);
        Ok(LocalRendered {
            body,
            transcript,
            map,
            has_gaps,
            max_lines,
            omitted,
        })
    };
    if matches!(mode, OutputMode::Raw | OutputMode::RawWithStdin) || !cfg.modules.logzoom.is_on() {
        return present_without_logzoom(
            terminal,
            live,
            WithoutLogzoom {
                mode,
                view,
                end,
                spin,
                text,
                jumps,
                termination,
                truncated,
            },
            local,
            local_report,
        );
    }
    present_with_logzoom(
        terminal,
        live,
        view,
        end,
        LogzoomPayload {
            text,
            termination,
            jumps,
            truncated,
            spin,
        },
        local_report,
    )
}

struct LogzoomPayload {
    text: String,
    termination: IpcTermination,
    jumps: Vec<(usize, usize)>,
    truncated: bool,
    spin: Option<(String, i32)>,
}

fn present_with_logzoom(
    terminal: &mut dyn Terminal,
    live: Option<&Endpoint>,
    view: ReportMode,
    end: &'static str,
    payload: LogzoomPayload,
    local_report: impl Fn(
        &mut dyn Terminal,
        String,
        Vec<(usize, usize)>,
    ) -> Result<LocalRendered, PresentErr>,
) -> Result<(), PresentErr> {
    let LogzoomPayload {
        text,
        termination,
        jumps,
        truncated,
        spin,
    } = payload;
    let max_lines = Some(bounded_source_lines(&text, &jumps));
    let request = match view {
        ReportMode::Plain => IpcRequest::Present {
            text,
            termination,
            jumps,
            truncated,
            spin,
        },
        ReportMode::Agent | ReportMode::Triage => IpcRequest::Diagnose(Diagnostic {
            text,
            termination,
            jumps,
            truncated,
            spin,
            mode: view,
            store_log: true,
        }),
    };
    if let Some(ep) = live {
        stage(terminal, Stage::Ipc);
        return match ep.request(&request) {
            Ok(reply) => emit_presented(
                terminal,
                reply,
                PresentedExpect {
                    end,
                    mode: view,
                    termination,
                    truncated,
                    max_lines,
                    store_log: true,
                },
            ),
            Err(err) => Err((Stage::Ipc, err.reason)),
        };
    }
    let (IpcRequest::Present { text, jumps, .. }
    | IpcRequest::Diagnose(Diagnostic { text, jumps, .. })) = request
    else {
        return Err((Stage::Presentation, FailureReason::Unknown));
    };
    let rendered = local_report(terminal, text, jumps)?;
    emit_local_rendered(terminal, rendered, end, view, termination);
    Ok(())
}

struct CaptureMeta {
    termination: IpcTermination,
    spin: Option<(String, i32)>,
    mode: ReportMode,
    store_log: bool,
    end: &'static str,
}

fn finish_daemon_capture(
    terminal: &mut dyn Terminal,
    ep: &Endpoint,
    mut lease: capture::CaptureLease,
    meta: CaptureMeta,
) -> Result<(), PresentErr> {
    let CaptureMeta {
        termination,
        spin,
        mode,
        store_log,
        end,
    } = meta;
    stage(terminal, Stage::Ipc);
    lease.stop_keepalive();
    let Some(capture_id) = lease.id().cloned() else {
        return Err((Stage::Ipc, FailureReason::IpcError));
    };
    let finish = CaptureFinish {
        capture_id,
        termination,
        spin,
        mode,
        store_log,
    };
    match ep.request(&IpcRequest::CaptureFinish(finish)) {
        Ok(reply @ IpcResponse::Presented { .. }) => {
            lease.disarm();
            emit_presented(
                terminal,
                reply,
                PresentedExpect {
                    end,
                    mode,
                    termination,
                    truncated: true,
                    max_lines: None,
                    store_log,
                },
            )
        }
        Ok(_) => Err((Stage::Ipc, FailureReason::IpcError)),
        Err(err) => Err((Stage::Ipc, err.reason)),
    }
}

struct WithoutLogzoom {
    mode: OutputMode,
    view: ReportMode,
    end: &'static str,
    spin: Option<(String, i32)>,
    text: String,
    jumps: Vec<(usize, usize)>,
    termination: IpcTermination,
    truncated: bool,
}

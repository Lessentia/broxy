//! Presentation formatting for transcripts that are not stored in `LogStore`.

use broxy_logzoom::{
    ExitOutcome, RedactedTranscript, ReportMode, TranscriptCapture, domain::window::LineMap,
};

use super::super::IpcResponse;
use crate::domain::ipc::IpcTermination;

pub(super) fn render_unstored(
    text: String,
    map: LineMap,
    truncated: bool,
    omitted_lines: usize,
    termination: IpcTermination,
    mode: ReportMode,
    mut notice: Option<String>,
) -> IpcResponse {
    if mode == ReportMode::Triage {
        let transcript = RedactedTranscript {
            capture: TranscriptCapture::Combined(text),
            outcome: termination.into(),
            truncated,
        };
        let rendered = transcript.report_partial(map, omitted_lines, None, ReportMode::Triage);
        return IpcResponse::Presented {
            text: rendered,
            notice,
            omitted_lines,
            log_ref: None,
        };
    }
    let mut out = String::new();
    if let Some(status) = ExitOutcome::from(termination).failure() {
        out.push_str(&status);
        out.push('\n');
    }
    if omitted_lines > 0 {
        let unit = if omitted_lines == 1 { "line" } else { "lines" };
        out.push_str(&format!(
            "partial output: omitted {omitted_lines} malformed private JSON {unit}\n"
        ));
    }
    out.push_str(&text);
    let mut extra = Vec::new();
    if let Some(prev) = notice.take() {
        extra.push(prev);
    }
    if truncated {
        extra.push("capture truncated".into());
    }
    if omitted_lines > 0 {
        let unit = if omitted_lines == 1 { "line" } else { "lines" };
        extra.push(format!(
            "partial output: omitted {omitted_lines} malformed private JSON {unit}"
        ));
    }
    IpcResponse::Presented {
        text: out,
        notice: (!extra.is_empty()).then(|| extra.join(" | ")),
        omitted_lines,
        log_ref: None,
    }
}

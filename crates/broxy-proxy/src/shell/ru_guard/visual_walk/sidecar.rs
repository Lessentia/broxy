use super::super::visual_io::query_visual_v1;
use super::{Evidence, reject_media};
use crate::domain::error::ProxyError;
use crate::domain::visual_proto::budget::{VisualBudget, VisualLimit};
use crate::domain::visual_proto::{
    VisualDecision, VisualMediaKind, decode_base64_bounded, try_encode_base64,
};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub(super) struct VisualBatch {
    socket: PathBuf,
    started: Instant,
    deadline: Instant,
    budget: VisualBudget,
}

impl VisualBatch {
    pub(super) fn new(socket: &Path, timeout_ms: u64) -> Result<Self, ProxyError> {
        let started = Instant::now();
        let timeout = Duration::from_millis(timeout_ms);
        let deadline = started
            .checked_add(timeout)
            .ok_or_else(|| reject_media("visual timeout overflow"))?;
        Ok(Self {
            socket: socket.to_owned(),
            started,
            deadline,
            budget: VisualBudget::new(timeout),
        })
    }

    pub(super) fn check_time(&self) -> Result<(), ProxyError> {
        self.budget
            .check_time(self.started.elapsed())
            .map_err(limit_error)
    }
}

fn limit_error(limit: VisualLimit) -> ProxyError {
    reject_media(match limit {
        VisualLimit::Attachments => "too many visual attachments",
        VisualLimit::InputBytes => "visual request input limit exceeded",
        VisualLimit::OutputBytes => "visual request output limit exceeded",
        VisualLimit::Deadline => "visual request deadline expired",
    })
}

pub(super) fn run_visual_sidecar(
    batch: &mut VisualBatch,
    media: VisualMediaKind,
    b64: &str,
    aliases: &mut Evidence,
) -> Result<(VisualMediaKind, String), ProxyError> {
    batch.check_time()?;
    let input_limit = batch.budget.input_limit().map_err(limit_error)?;
    let raw = decode_base64_bounded(b64, input_limit)
        .ok_or_else(|| reject_media("invalid or oversized base64 visual attachment"))?;
    if !media.validate_magic(&raw) {
        return Err(reject_media(
            "visual attachment magic bytes do not match MIME type",
        ));
    }
    batch
        .budget
        .admit_input(raw.len(), batch.started.elapsed())
        .map_err(limit_error)?;
    let decision = query_visual_v1(
        &batch.socket,
        media,
        &raw,
        batch.deadline,
        batch.budget.output_limit(),
    )
    .map_err(|_| reject_media("visual sidecar unavailable or timed out (BLOCK_BINARY)"))?;
    match decision {
        VisualDecision::Sanitized {
            media: out_media,
            bytes,
            aliases: incoming,
        } => {
            batch
                .budget
                .admit_output(bytes.len(), batch.started.elapsed())
                .map_err(limit_error)?;
            aliases.extend_checked(incoming).map_err(reject_media)?;
            let encoded = try_encode_base64(&bytes)
                .ok_or_else(|| reject_media("visual output allocation failed"))?;
            Ok((out_media, encoded))
        }
        VisualDecision::FailClosed(reason) => Err(reject_media(reason)),
    }
}

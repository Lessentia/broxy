//! One request across all attachment shapes. The caller supplies monotonic elapsed time.
use super::{MAX_VISUAL_INPUT_BYTES, MAX_VISUAL_OUTPUT_BYTES};
use std::time::Duration;

const MAX_ATTACHMENTS: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub enum VisualLimit {
    InputBytes,
    OutputBytes,
    Attachments,
    Deadline,
}

pub struct VisualBudget {
    inputs_left: usize,
    outputs_left: usize,
    attachments_left: usize,
    timeout: Duration,
}

impl VisualBudget {
    #[must_use]
    pub fn new(timeout: Duration) -> Self {
        Self {
            inputs_left: MAX_VISUAL_INPUT_BYTES,
            outputs_left: MAX_VISUAL_OUTPUT_BYTES,
            attachments_left: MAX_ATTACHMENTS,
            timeout,
        }
    }

    pub fn check_time(&self, elapsed: Duration) -> Result<(), VisualLimit> {
        if elapsed >= self.timeout {
            return Err(VisualLimit::Deadline);
        }
        Ok(())
    }

    /// Bound allocation before the decoder sees even an invalid attachment.
    pub(crate) fn input_limit(&self) -> Result<usize, VisualLimit> {
        if self.attachments_left == 0 {
            return Err(VisualLimit::Attachments);
        }
        Ok(self.inputs_left)
    }

    pub(crate) fn output_limit(&self) -> usize {
        self.outputs_left
    }

    pub fn admit_input(&mut self, bytes: usize, elapsed: Duration) -> Result<(), VisualLimit> {
        self.check_time(elapsed)?;
        let left = self
            .attachments_left
            .checked_sub(1)
            .ok_or(VisualLimit::Attachments)?;
        self.inputs_left = self
            .inputs_left
            .checked_sub(bytes)
            .ok_or(VisualLimit::InputBytes)?;
        self.attachments_left = left;
        Ok(())
    }

    pub fn admit_output(&mut self, bytes: usize, elapsed: Duration) -> Result<(), VisualLimit> {
        self.check_time(elapsed)?;
        self.outputs_left = self
            .outputs_left
            .checked_sub(bytes)
            .ok_or(VisualLimit::OutputBytes)?;
        Ok(())
    }
}

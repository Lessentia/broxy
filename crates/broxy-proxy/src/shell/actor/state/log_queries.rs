use super::*;

pub(super) fn presented(result: Result<broxy_logzoom::RawSlice, LogZoomError>) -> IpcResponse {
    match result {
        Ok(slice) => IpcResponse::Presented {
            text: slice.text,
            notice: slice.truncation_notice,
            omitted_lines: 0,
            log_ref: None,
        },
        Err(error) => ipc_error_coded(log_error_code(&error), log_error(error)),
    }
}

pub(super) fn log_error_code(error: &LogZoomError) -> IpcErrorCode {
    match error {
        LogZoomError::NotFound(_) => IpcErrorCode::NotFound,
        LogZoomError::InvalidRange { .. }
        | LogZoomError::InvalidPattern(_)
        | LogZoomError::InvalidSliceFormat => IpcErrorCode::InvalidRequest,
    }
}

impl ActorState {
    pub(super) fn grep_log(
        &mut self,
        handle: &str,
        pattern: &str,
        max_matches: usize,
        now: u64,
        disclosed: bool,
    ) -> IpcResponse {
        match self
            .logs
            .grep_with_notice_at(handle, pattern, max_matches, now)
        {
            Ok((_, Some(_))) if !disclosed => ipc_error_coded(
                IpcErrorCode::InvalidRequest,
                "partial log requires log_grep_notice.v1 or log grep with --from/-C/--max-bytes",
            ),
            Ok((hits, notice)) => IpcResponse::GrepHits {
                hits: hits
                    .into_iter()
                    .map(|h| IpcGrepHit {
                        line_number: h.line_number,
                        text: h.text,
                    })
                    .collect(),
                notice,
            },
            Err(error) => ipc_error_coded(log_error_code(&error), log_error(error)),
        }
    }

    pub(super) fn ingest_log(
        &mut self,
        raw: &str,
        now: u64,
    ) -> Result<IpcResponse, (IpcErrorCode, String)> {
        let (handle, redacted) = self.prepare_log(raw, now)?;
        let wire_handle = handle.as_str().to_owned();
        let digest = self
            .logs
            .ingest_at(handle, &redacted, &self.digest_cfg, now);
        Ok(IpcResponse::LogDigest {
            handle: wire_handle,
            digest: digest.digest,
            total_lines: digest.total_lines,
            unique_errors: digest.unique_errors,
            reduction_percent: digest.reduction_percent,
        })
    }
}

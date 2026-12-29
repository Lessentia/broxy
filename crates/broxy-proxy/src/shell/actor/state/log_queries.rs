use super::*;

pub(super) fn presented(result: Result<broxy_logzoom::RawSlice, LogZoomError>) -> IpcResponse {
    match result {
        Ok(slice) => IpcResponse::Presented {
            text: slice.text,
            notice: slice.truncation_notice,
            omitted_lines: 0,
            log_ref: None,
        },
        Err(error) => ipc_error_coded(log_error_code(&error), log_error(&error)),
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

fn grep_response(
    rows: Vec<broxy_logzoom::GrepMatch>,
    notice: Option<String>,
    disclosed: bool,
    cap: usize,
) -> Result<IpcResponse, serde_json::Error> {
    let mut reply = IpcResponse::GrepHits {
        hits: Vec::new(),
        notice,
    };
    // Include the actual JSON envelope and newline. Reserve space for a continuation
    // only when the complete answer would really overflow the transport.
    let mut used = serde_json::to_vec(&reply)?.len() + 1;
    let IpcResponse::GrepHits { hits, notice } = &mut reply else {
        return Ok(reply);
    };
    let mut encoded = Zeroizing::new(Vec::new());
    let mut keep = 0;
    for row in rows {
        let hit = IpcGrepHit {
            line_number: row.line_number,
            text: row.text,
        };
        encoded.clear();
        serde_json::to_writer(&mut *encoded, &hit)?;
        used += encoded.len() + usize::from(!hits.is_empty());
        if used > cap {
            if !disclosed || keep == 0 {
                return Ok(ipc_error_coded(
                    IpcErrorCode::SizeLimit,
                    "grep response too large, request full matches with --from 1 and a byte budget",
                ));
            }
            let next = hits.get(keep).map_or(hit.line_number, |h| h.line_number);
            hits.truncate(keep);
            let page = format!(
                "response limit, read full matches with the same pattern and --from {next} --raw"
            );
            *notice = Some(match notice.take() {
                Some(msg) => format!("{msg} | {page}"),
                None => page,
            });
            break;
        }
        hits.push(hit);
        // The ASCII notice, JSON field, separator and 20 decimal digits fit in 160 bytes.
        if used.saturating_add(160) <= cap {
            keep = hits.len();
        }
    }
    Ok(reply)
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
        let Ok(cap) = usize::try_from(crate::shell::ipc_server::MAX_IPC_LINE_BYTES) else {
            return ipc_error_coded(IpcErrorCode::SizeLimit, "invalid transport limit");
        };
        // Even an empty hit takes more than 26 bytes in JSON. One extra hit
        // witnesses overflow without collecting millions of one-byte rows.
        let limit = max_matches.min(cap / 26 + 1);
        match self.logs.grep_with_notice_at(handle, pattern, limit, now) {
            Ok((_, Some(_))) if !disclosed => ipc_error_coded(
                IpcErrorCode::InvalidRequest,
                "partial log requires log_grep_notice.v1 or log grep with --from/-C/--max-bytes",
            ),
            Ok((hits, notice)) => grep_response(hits, notice, disclosed, cap)
                .unwrap_or_else(|_| ipc_error_coded(IpcErrorCode::IpcError, "cannot encode hits")),
            Err(error) => ipc_error_coded(log_error_code(&error), log_error(&error)),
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

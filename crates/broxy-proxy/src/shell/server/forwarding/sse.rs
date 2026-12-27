use super::*;
use crate::domain::visual_proto::{VisualReplyContext, VisualSseRestorer};

const MAX_RU_DECODE_BATCH_BYTES: usize = 64 * 1024;
type SseEnv<'a> = (&'a SharedProxyCtx, &'a VisualReplyContext);

pub(super) fn stream_sse_response(
    resp_head: HttpResponseHead,
    plan: BodyPlan,
    initial_body: Vec<u8>,
    upstream: &mut impl Read,
    client: &mut impl Write,
    ctx: &SharedProxyCtx,
    vctx: &VisualReplyContext,
) -> Result<(), ProxyError> {
    client
        .write_all(&resp_head.serialize_head(None))
        .map_err(|err| ProxyError::Io(err.to_string()))?;

    let env = (ctx, vctx);
    let mut pipeline = SsePipeline::new(ctx);
    let mut pending = Vec::<u8>::new();

    framing::consume(plan, initial_body, upstream, usize::MAX, |bytes| {
        if let Some(guard) = ctx.ru_guard.as_ref() {
            return pipeline.push_ru_chunk(guard, &mut pending, bytes, env, client);
        }
        let wrote = pipeline.push_bytes(bytes, env, client)?;
        flush_if_written(client, wrote)
    })?;

    if !pending.is_empty()
        && let Some(guard) = ctx.ru_guard.as_ref()
    {
        pipeline.push_ru_block(guard, &pending, env, client)?;
    }
    pipeline.finish(env, client)
}

struct SsePipeline {
    sse: SseStreamProcessor,
    visual_sse: VisualSseRestorer,
}

impl SsePipeline {
    fn new(ctx: &SharedProxyCtx) -> Self {
        let mut sse = SseStreamProcessor::with_tool_guard(
            SseMode::Rehydrate(ctx.response_rehydrate),
            ctx.options.tool_guard.clone(),
        );
        sse.limit_event_bytes(ctx.max_body_bytes);
        Self {
            sse,
            visual_sse: VisualSseRestorer::new(ctx.max_body_bytes),
        }
    }

    fn push_bytes(
        &mut self,
        bytes: &[u8],
        (ctx, vctx): SseEnv<'_>,
        client: &mut impl Write,
    ) -> Result<bool, ProxyError> {
        let mut store = |kind, raw: &[u8]| ctx.session.vault_put(kind, raw);
        let mut resolve = |h: &broxy_vault::RefHandle| ctx.session.vault_resolve_clean(h);
        let out = self.sse.push_bytes(
            bytes,
            &ctx.engine,
            &ctx.scan_policy,
            &mut store,
            &mut resolve,
        )?;
        let final_out = self.visual_sse.push_bytes(&out, vctx)?;
        if final_out.is_empty() {
            return Ok(false);
        }
        client
            .write_all(&encode_http_chunk(&final_out))
            .map_err(|err| ProxyError::Io(err.to_string()))?;
        Ok(true)
    }

    fn push_ru_chunk(
        &mut self,
        guard: &RuGuardClient,
        pending: &mut Vec<u8>,
        bytes: &[u8],
        env: SseEnv<'_>,
        client: &mut impl Write,
    ) -> Result<(), ProxyError> {
        let limit = env.0.max_body_bytes;
        if pending.len().saturating_add(bytes.len()) > limit {
            return Err(ProxyError::BodyTooLarge { limit });
        }
        if pending.is_empty() && bytes.ends_with(b"\n") {
            return self.push_ru_block(guard, bytes, env, client);
        }
        pending.extend_from_slice(bytes);
        let Some(last_nl) = pending.iter().rposition(|&b| b == b'\n') else {
            return Ok(());
        };
        let end = last_nl + 1;
        if let Some(block) = pending.get(..end) {
            self.push_ru_block(guard, block, env, client)?;
        }
        compact_pending_line(pending, end);
        Ok(())
    }

    fn push_ru_block(
        &mut self,
        guard: &RuGuardClient,
        block: &[u8],
        env: SseEnv<'_>,
        client: &mut impl Write,
    ) -> Result<(), ProxyError> {
        let mut wrote = false;
        let result = Self::decode_ru_block(guard, block, |decoded| {
            // Only the SSE parser decides which lines complete an event. A later
            // parse error must not discard output from an earlier event.
            for line in decoded.split_inclusive(|&b| b == b'\n') {
                wrote |= self.push_bytes(line, env, client)?;
            }
            Ok(())
        });
        // Flush the successful prefix even on error, without finishing the stream.
        result.and(flush_if_written(client, wrote))
    }

    fn decode_ru_block(
        guard: &RuGuardClient,
        block: &[u8],
        mut emit: impl FnMut(&[u8]) -> Result<(), ProxyError>,
    ) -> Result<(), ProxyError> {
        if !block.contains(&b'@') {
            check_ru_guard_ready(guard)?;
            return emit(block);
        }
        let valid_utf8 = std::str::from_utf8(block).is_ok();
        let mut decode = |batch: &[u8]| {
            if !batch.contains(&b'@') || (!valid_utf8 && std::str::from_utf8(batch).is_err()) {
                check_ru_guard_ready(guard)?;
                return emit(batch);
            }
            let decoded = guard.decode_inbound_text(batch.to_vec())?;
            emit(&decoded)
        };
        if !valid_utf8 {
            // Isolate malformed lines so aliases on adjacent lines still decode.
            for line in block.split_inclusive(|&b| b == b'\n') {
                decode(line)?;
            }
            return Ok(());
        }
        let mut pos = 0usize;
        while pos < block.len() {
            let end = next_newline_batch(block, pos);
            if let Some(batch) = block.get(pos..end) {
                decode(batch)?;
            }
            pos = end;
        }
        Ok(())
    }

    fn finish(
        &mut self,
        (ctx, vctx): SseEnv<'_>,
        client: &mut impl Write,
    ) -> Result<(), ProxyError> {
        let mut store = |kind, raw: &[u8]| ctx.session.vault_put(kind, raw);
        let mut resolve = |h: &broxy_vault::RefHandle| ctx.session.vault_resolve_clean(h);
        let tail = self
            .sse
            .flush(&ctx.engine, &ctx.scan_policy, &mut store, &mut resolve)?;
        let mut final_tail = self.visual_sse.push_bytes(&tail, vctx)?;
        final_tail.extend_from_slice(&self.visual_sse.flush(vctx)?);
        if !final_tail.is_empty() {
            client
                .write_all(&encode_http_chunk(&final_tail))
                .map_err(|err| ProxyError::Io(err.to_string()))?;
        }
        client
            .write_all(b"0\r\n\r\n")
            .and_then(|()| client.flush())
            .map_err(|err| ProxyError::Io(err.to_string()))
    }
}

fn next_newline_batch(block: &[u8], start: usize) -> usize {
    if block.len().saturating_sub(start) <= MAX_RU_DECODE_BATCH_BYTES {
        return block.len();
    }
    let cap = start.saturating_add(MAX_RU_DECODE_BATCH_BYTES);
    if let Some(rel_nl) = block
        .get(start..cap)
        .and_then(|w| w.iter().rposition(|&b| b == b'\n'))
    {
        return start + rel_nl + 1;
    }
    block
        .get(cap..)
        .and_then(|tail| tail.iter().position(|&b| b == b'\n'))
        .map_or(block.len(), |rel_nl| cap + rel_nl + 1)
}

fn compact_pending_line(pending: &mut Vec<u8>, consumed: usize) {
    let tail_len = pending.len().saturating_sub(consumed);
    if tail_len == 0 {
        pending.clear();
    } else {
        pending.copy_within(consumed.., 0);
        pending.truncate(tail_len);
    }
}

fn check_ru_guard_ready(guard: &RuGuardClient) -> Result<(), ProxyError> {
    let _ignored = guard.decode_inbound_text(Vec::new())?;
    Ok(())
}

fn flush_if_written(client: &mut impl Write, wrote: bool) -> Result<(), ProxyError> {
    if wrote {
        client
            .flush()
            .map_err(|err| ProxyError::Io(err.to_string()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;

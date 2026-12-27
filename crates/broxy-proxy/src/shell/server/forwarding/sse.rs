use std::borrow::Cow;

use super::*;
use crate::domain::visual_proto::{VisualReplyContext, VisualSseRestorer};

const MAX_RU_DECODE_BATCH_BYTES: usize = 64 * 1024;

pub(super) fn stream_sse_response(
    resp_head: HttpResponseHead,
    plan: BodyPlan,
    initial_body: Vec<u8>,
    upstream: &mut impl Read,
    client: &mut impl Write,
    ctx: &SharedProxyCtx,
    visual_ctx: &VisualReplyContext,
) -> Result<(), ProxyError> {
    client
        .write_all(&resp_head.serialize_head(None))
        .map_err(|err| ProxyError::Io(err.to_string()))?;

    let mut pipeline = SsePipeline::new(ctx);
    let mut pending_line = Vec::<u8>::new();

    framing::consume(plan, initial_body, upstream, usize::MAX, |bytes| {
        if let Some(ru_guard) = ctx.ru_guard.as_ref() {
            return pipeline.push_ru_chunk(ru_guard, &mut pending_line, bytes, ctx, visual_ctx, client);
        }
        let wrote = pipeline.push_bytes(bytes, ctx, visual_ctx, client)?;
        flush_if_written(client, wrote)
    })?;

    if !pending_line.is_empty()
        && let Some(ru_guard) = ctx.ru_guard.as_ref()
    {
        let tail_line = std::mem::take(&mut pending_line);
        let decoded = decode_ru_single_unit(ru_guard, &tail_line)?;
        let wrote = pipeline.push_bytes(&decoded, ctx, visual_ctx, client)?;
        flush_if_written(client, wrote)?;
    }
    pipeline.finish(ctx, visual_ctx, client)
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
        ctx: &SharedProxyCtx,
        visual_ctx: &VisualReplyContext,
        client: &mut impl Write,
    ) -> Result<bool, ProxyError> {
        let mut store = |kind, raw: &[u8]| ctx.session.vault_put(kind, raw);
        let mut resolve = |handle: &broxy_vault::RefHandle| ctx.session.vault_resolve_clean(handle);
        let out = self
            .sse
            .push_bytes(bytes, &ctx.engine, &ctx.scan_policy, &mut store, &mut resolve)?;
        let final_out = self.visual_sse.push_bytes(&out, visual_ctx)?;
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
        ru_guard: &RuGuardClient,
        pending_line: &mut Vec<u8>,
        bytes: &[u8],
        ctx: &SharedProxyCtx,
        visual_ctx: &VisualReplyContext,
        client: &mut impl Write,
    ) -> Result<(), ProxyError> {
        if pending_line.len().saturating_add(bytes.len()) > ctx.max_body_bytes {
            return Err(ProxyError::BodyTooLarge { limit: ctx.max_body_bytes });
        }
        if pending_line.is_empty() && bytes.ends_with(b"\n") {
            let wrote = self.push_ru_complete_block(ru_guard, bytes, ctx, visual_ctx, client)?;
            return flush_if_written(client, wrote);
        }
        pending_line.extend_from_slice(bytes);
        let Some(last_nl) = pending_line.iter().rposition(|&b| b == b'\n') else {
            return Ok(());
        };
        let complete_end = last_nl + 1;
        let wrote = match pending_line.get(..complete_end) {
            Some(block) => self.push_ru_complete_block(ru_guard, block, ctx, visual_ctx, client)?,
            None => false,
        };
        compact_pending_line(pending_line, complete_end);
        flush_if_written(client, wrote)
    }

    fn push_ru_complete_block(
        &mut self,
        ru_guard: &RuGuardClient,
        block: &[u8],
        ctx: &SharedProxyCtx,
        visual_ctx: &VisualReplyContext,
        client: &mut impl Write,
    ) -> Result<bool, ProxyError> {
        if !block.contains(&b'@') {
            ensure_ru_guard_live(ru_guard)?;
            return self.push_bytes(block, ctx, visual_ctx, client);
        }
        if std::str::from_utf8(block).is_ok() {
            return self.push_ru_utf8_batches(ru_guard, block, ctx, visual_ctx, client);
        }
        let mut wrote = false;
        for line in block.split_inclusive(|&b| b == b'\n') {
            let decoded = decode_ru_single_unit(ru_guard, line)?;
            wrote |= self.push_bytes(&decoded, ctx, visual_ctx, client)?;
        }
        Ok(wrote)
    }

    fn push_ru_utf8_batches(
        &mut self,
        ru_guard: &RuGuardClient,
        block: &[u8],
        ctx: &SharedProxyCtx,
        visual_ctx: &VisualReplyContext,
        client: &mut impl Write,
    ) -> Result<bool, ProxyError> {
        let mut wrote = false;
        let mut pos = 0usize;
        while pos < block.len() {
            let end = next_newline_batch(block, pos);
            if let Some(batch) = block.get(pos..end) {
                let decoded = decode_ru_known_utf8(ru_guard, batch)?;
                wrote |= self.push_bytes(&decoded, ctx, visual_ctx, client)?;
            }
            pos = end;
        }
        Ok(wrote)
    }

    fn finish(
        &mut self,
        ctx: &SharedProxyCtx,
        visual_ctx: &VisualReplyContext,
        client: &mut impl Write,
    ) -> Result<(), ProxyError> {
        let mut store = |kind, raw: &[u8]| ctx.session.vault_put(kind, raw);
        let mut resolve = |handle: &broxy_vault::RefHandle| ctx.session.vault_resolve_clean(handle);
        let tail = self
            .sse
            .flush(&ctx.engine, &ctx.scan_policy, &mut store, &mut resolve)?;
        let mut final_tail = self.visual_sse.push_bytes(&tail, visual_ctx)?;
        final_tail.extend_from_slice(&self.visual_sse.flush(visual_ctx)?);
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
    if let Some(window) = block.get(start..cap)
        && let Some(rel_nl) = window.iter().rposition(|&b| b == b'\n')
    {
        return start + rel_nl + 1;
    }
    match block.get(cap..).and_then(|tail| tail.iter().position(|&b| b == b'\n')) {
        Some(rel_nl) => cap + rel_nl + 1,
        None => block.len(),
    }
}

fn compact_pending_line(pending_line: &mut Vec<u8>, consumed: usize) {
    let tail_len = pending_line.len().saturating_sub(consumed);
    if tail_len == 0 {
        pending_line.clear();
    } else {
        pending_line.copy_within(consumed.., 0);
        pending_line.truncate(tail_len);
    }
}

fn ensure_ru_guard_live(ru_guard: &RuGuardClient) -> Result<(), ProxyError> {
    if !ru_guard.is_live() {
        let _ignored = ru_guard.decode_inbound_text(Vec::new())?;
    }
    Ok(())
}

fn decode_ru_known_utf8<'a>(ru_guard: &RuGuardClient, batch: &'a [u8]) -> Result<Cow<'a, [u8]>, ProxyError> {
    if !batch.contains(&b'@') {
        ensure_ru_guard_live(ru_guard)?;
        return Ok(Cow::Borrowed(batch));
    }
    Ok(Cow::Owned(ru_guard.decode_inbound_text(batch.to_vec())?))
}

fn decode_ru_single_unit<'a>(ru_guard: &RuGuardClient, unit: &'a [u8]) -> Result<Cow<'a, [u8]>, ProxyError> {
    if std::str::from_utf8(unit).is_err() {
        ensure_ru_guard_live(ru_guard)?;
        return Ok(Cow::Borrowed(unit));
    }
    decode_ru_known_utf8(ru_guard, unit)
}

fn flush_if_written(client: &mut impl Write, wrote: bool) -> Result<(), ProxyError> {
    if !wrote {
        return Ok(());
    }
    client.flush().map_err(|err| ProxyError::Io(err.to_string()))
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor};

    use super::*;
    use crate::{FreeTextGuardMode, SessionDaemon};
    use broxy_ops::AntiSpinConfig;
    use broxy_vault::VaultConfig;

    #[derive(Default)]
    struct CountingWriter {
        bytes: Vec<u8>,
        flushes: usize,
    }

    impl Write for CountingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    fn run_sse(ctx: &SharedProxyCtx, body: Vec<u8>) -> Result<CountingWriter, ProxyError> {
        let head = HttpResponseHead::parse_head(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")?;
        let mut writer = CountingWriter::default();
        stream_sse_response(
            head,
            BodyPlan::UntilEof,
            body,
            &mut Cursor::new(Vec::<u8>::new()),
            &mut writer,
            ctx,
            &VisualReplyContext::default(),
        )?;
        Ok(writer)
    }

    fn test_ctx(session: SessionClient, guard: RuGuardClient) -> Result<SharedProxyCtx, ProxyError> {
        Ok(SharedProxyCtx {
            options: ProxyRuntimeOptions {
                ru_egress: RuEgressPolicy::RuDeidentifiedCloud,
                wire_micro_tokens: WireMicroTokens::On,
                ru_guard: RuGuardConfig {
                    enabled: ContourToggle::On,
                    wire_micro_tokens: ContourToggle::On,
                    ..RuGuardConfig::default()
                },
                ..ProxyRuntimeOptions::default()
            },
            local_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            upstream: Arc::new(ParsedUpstream::parse("http://localhost")?),
            engine: Arc::new(ScannerEngine::for_short_input()?),
            tls_cfg: build_tls_client_config(),
            session,
            ru_guard: Some(guard),
            max_body_bytes: 1024 * 1024,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: ScanPolicy::default(),
        })
    }

    #[test]
    fn ru_sse_batches_flushes_and_fails_closed_when_actor_stops_or_saturates() -> Result<(), ProxyError> {
        let daemon = SessionDaemon::spawn(VaultConfig::default(), ScanPolicy::default(), AntiSpinConfig::default())?;
        let mut guard = RuGuardActor::spawn(
            RuGuardConfig {
                enabled: ContourToggle::On,
                free_text: FreeTextGuardMode::AllowAfterGate1Ack,
                wire_micro_tokens: ContourToggle::On,
                ..RuGuardConfig::default()
            },
            VaultConfig::default(),
        )?;
        let _seed = guard
            .client()
            .redact_outbound_text("ИНН 7707083893".as_bytes().to_vec())?;
        let ctx = test_ctx(daemon.client(), guard.client())?;

        let mut body = Vec::new();
        for idx in 0..2000u32 {
            body.extend_from_slice(
                format!(":ping\ndata: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"#{idx} @O1\"}}}}]}}\n\n").as_bytes(),
            );
        }
        let writer = run_sse(&ctx, body)?;
        assert_eq!(writer.flushes, 2, "expected 1 chunk flush + 1 terminal flush");
        assert!(String::from_utf8_lossy(&writer.bytes).contains("{{ref:org_"));

        let mut oversized = vec![b'x'; MAX_RU_DECODE_BATCH_BYTES + 128];
        oversized.extend_from_slice(b"\ntail\n");
        assert_eq!(next_newline_batch(&oversized, 0), MAX_RU_DECODE_BATCH_BYTES + 129);

        guard.shutdown();
        let clean = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"plain\"}}]}\n\n".to_vec();
        assert!(matches!(run_sse(&ctx, clean.clone()), Err(ProxyError::ActorClosed)));

        let (saturated, _hold) = RuGuardClient::saturated_for_test();
        let sat_ctx = test_ctx(daemon.client(), saturated)?;
        assert!(matches!(run_sse(&sat_ctx, clean), Err(ProxyError::ServiceUnavailable(_))));
        Ok(())
    }
}

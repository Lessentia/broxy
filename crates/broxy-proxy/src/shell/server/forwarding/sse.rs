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
        let tail = std::mem::take(&mut pending);
        let wrote = pipeline.push_ru_block(guard, &tail, env, client)?;
        flush_if_written(client, wrote)?;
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
            let wrote = self.push_ru_block(guard, bytes, env, client)?;
            return flush_if_written(client, wrote);
        }
        pending.extend_from_slice(bytes);
        let Some(last_nl) = pending.iter().rposition(|&b| b == b'\n') else {
            return Ok(());
        };
        let end = last_nl + 1;
        let wrote = match pending.get(..end) {
            Some(block) => self.push_ru_block(guard, block, env, client)?,
            None => false,
        };
        compact_pending_line(pending, end);
        flush_if_written(client, wrote)
    }

    fn push_ru_block(
        &mut self,
        guard: &RuGuardClient,
        block: &[u8],
        env: SseEnv<'_>,
        client: &mut impl Write,
    ) -> Result<bool, ProxyError> {
        if !block.contains(&b'@') {
            check_ru_guard_ready(guard)?;
            return self.push_bytes(block, env, client);
        }
        let mut wrote = false;
        if std::str::from_utf8(block).is_ok() {
            let mut pos = 0usize;
            while pos < block.len() {
                let end = next_newline_batch(block, pos);
                if let Some(batch) = block.get(pos..end) {
                    wrote |= self.push_ru_decoded(guard, batch, env, client)?;
                }
                pos = end;
            }
            return Ok(wrote);
        }
        for line in block.split_inclusive(|&b| b == b'\n') {
            if std::str::from_utf8(line).is_ok() {
                wrote |= self.push_ru_decoded(guard, line, env, client)?;
            } else {
                check_ru_guard_ready(guard)?;
                wrote |= self.push_bytes(line, env, client)?;
            }
        }
        Ok(wrote)
    }

    fn push_ru_decoded(
        &mut self,
        guard: &RuGuardClient,
        bytes: &[u8],
        env: SseEnv<'_>,
        client: &mut impl Write,
    ) -> Result<bool, ProxyError> {
        if !bytes.contains(&b'@') {
            check_ru_guard_ready(guard)?;
            return self.push_bytes(bytes, env, client);
        }
        let decoded = guard.decode_inbound_text(bytes.to_vec())?;
        self.push_bytes(&decoded, env, client)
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
mod tests {
    use std::io;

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

    fn ru_cfg() -> RuGuardConfig {
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::AllowAfterGate1Ack,
            wire_micro_tokens: ContourToggle::On,
            ..RuGuardConfig::default()
        }
    }

    fn run_sse(ctx: &SharedProxyCtx, body: Vec<u8>) -> Result<CountingWriter, ProxyError> {
        let head = HttpResponseHead::parse_head(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n",
        )?;
        let (mut w, vctx) = (CountingWriter::default(), VisualReplyContext::default());
        stream_sse_response(
            head,
            BodyPlan::UntilEof,
            body,
            &mut io::empty(),
            &mut w,
            ctx,
            &vctx,
        )?;
        Ok(w)
    }

    fn ctx_with(
        session: SessionClient,
        guard: RuGuardClient,
    ) -> Result<SharedProxyCtx, ProxyError> {
        Ok(SharedProxyCtx {
            options: ProxyRuntimeOptions {
                ru_egress: RuEgressPolicy::RuDeidentifiedCloud,
                wire_micro_tokens: WireMicroTokens::On,
                ru_guard: ru_cfg(),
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
    fn ru_sse_batches_flushes_and_fails_closed_when_actor_stops_or_saturates()
    -> Result<(), ProxyError> {
        let vcfg = VaultConfig::default();
        let daemon = SessionDaemon::spawn(vcfg, ScanPolicy::default(), AntiSpinConfig::default())?;
        let mut guard = RuGuardActor::spawn(ru_cfg(), vcfg)?;
        let g = guard.client();
        let _seed = g.redact_outbound_text("ИНН 7707083893".into())?;
        let ctx = ctx_with(daemon.client(), g)?;

        let ev = ":ping\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"@O1\"}}]}\n\n";
        let writer = run_sse(&ctx, ev.repeat(2000).into_bytes())?;
        assert_eq!(writer.flushes, 2);
        assert!(String::from_utf8_lossy(&writer.bytes).contains("{{ref:org_"));

        let mut oversized = vec![b'x'; MAX_RU_DECODE_BATCH_BYTES + 128];
        oversized.extend_from_slice(b"\ntail\n");
        let exp = MAX_RU_DECODE_BATCH_BYTES + 129;
        assert_eq!(next_newline_batch(&oversized, 0), exp);

        let mut buf = b"complete\npartial".to_vec();
        compact_pending_line(&mut buf, 9);
        assert_eq!(buf, b"partial");
        compact_pending_line(&mut buf, 7);
        assert!(buf.is_empty());

        guard.shutdown();
        let clean = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"}}]}\n\n";
        let closed = run_sse(&ctx, clean.to_vec());
        assert!(matches!(closed, Err(ProxyError::ActorClosed)));

        let (saturated, _hold) = RuGuardClient::saturated_for_test();
        let sat_ctx = ctx_with(daemon.client(), saturated)?;
        let cases: [&[u8]; 5] = [
            clean,
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"tail\"}}]}",
            b":bad \xff\xfe\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"}}]}\n\n",
            b":bad \xff\xfe\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"@O1\"}}]}\n\n",
            b"data: \xff\xfe@O1",
        ];
        for sample in cases {
            let res = run_sse(&sat_ctx, sample.to_vec());
            assert!(matches!(res, Err(ProxyError::ServiceUnavailable(_))));
        }
        Ok(())
    }
}

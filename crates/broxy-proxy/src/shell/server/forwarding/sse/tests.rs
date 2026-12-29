use std::io;

use super::*;
use crate::{FreeTextGuardMode, SessionDaemon};
use broxy_ops::AntiSpinConfig;
use broxy_vault::VaultConfig;

#[derive(Default)]
struct CountingWriter {
    bytes: Vec<u8>,
    flushes: usize,
    reset_after_first_event: Option<RuGuardClient>,
    stop_after_first_event: Option<RuGuardActor>,
}
impl Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(buf);
        if buf.windows(6).any(|bytes| bytes == b"first ") {
            if let Some(client) = self.reset_after_first_event.take() {
                client.burn_and_reseed().map_err(io::Error::other)?;
            }
            if let Some(mut guard) = self.stop_after_first_event.take() {
                guard.shutdown();
            }
        }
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

fn sse_head() -> Result<HttpResponseHead, ProxyError> {
    HttpResponseHead::parse_head(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
}

#[test]
fn ru_sse_rechecks_guard_after_emitting_each_complete_event() -> Result<(), ProxyError> {
    let vcfg = VaultConfig::default();
    let daemon = SessionDaemon::spawn(vcfg, ScanPolicy::default(), AntiSpinConfig::default())?;
    let guard = RuGuardActor::spawn(ru_cfg(), vcfg)?;
    let ctx = ctx_with(&daemon, &guard)?;
    let first = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"first event\"}}]}\n\n";
    let second = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"next event\"}}]}\n\n";
    let body = [first.as_slice(), second.as_slice()].concat();
    let mut writer = CountingWriter {
        stop_after_first_event: Some(guard),
        ..CountingWriter::default()
    };
    let result = stream_sse_response(
        sse_head()?,
        BodyPlan::UntilEof,
        body,
        &mut io::empty(),
        &mut writer,
        &ctx,
        &VisualReplyContext::default(),
    );
    assert!(writer.stop_after_first_event.is_none());
    assert_eq!(result, Err(ProxyError::ActorClosed));
    let text = String::from_utf8_lossy(&writer.bytes);
    assert!(text.contains("first event"));
    assert!(!text.contains("next event"));
    assert!(!writer.bytes.ends_with(b"0\r\n\r\n"));
    assert_eq!(writer.flushes, 1);
    Ok(())
}

#[test]
fn ru_sse_respects_session_reset_between_events_in_one_read() -> Result<(), ProxyError> {
    let vcfg = VaultConfig::default();
    let daemon = SessionDaemon::spawn(vcfg, ScanPolicy::default(), AntiSpinConfig::default())?;
    let guard = RuGuardActor::spawn(ru_cfg(), vcfg)?;
    let ctx = ctx_with(&daemon, &guard)?;
    let first = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"first @O1\"}}]}\n\n";
    let next = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"next @O1\"}}]}\n\n";

    for prefix in [first.to_owned(), first.replace("@O1", "plain")] {
        let _seed = guard
            .client()
            .redact_outbound_text("ИНН 7707083893".into())?;
        let body = || format!("{prefix}{next}").into_bytes();
        let stable = run_sse(&ctx, body())?;
        let output = String::from_utf8_lossy(&stable.bytes);
        assert!(
            output
                .split_once("next ")
                .is_some_and(|(_, tail)| tail.contains("{{ref:org_"))
        );

        let mut writer = CountingWriter {
            reset_after_first_event: Some(guard.client()),
            ..CountingWriter::default()
        };
        stream_sse_response(
            sse_head()?,
            BodyPlan::UntilEof,
            body(),
            &mut io::empty(),
            &mut writer,
            &ctx,
            &VisualReplyContext::default(),
        )?;
        assert!(writer.reset_after_first_event.is_none());
        let text = String::from_utf8_lossy(&writer.bytes);
        assert!(text.contains("next @O1"));
        assert!(
            text.split_once("next ")
                .is_some_and(|(_, tail)| !tail.contains("{{ref:org_"))
        );
        assert!(writer.bytes.ends_with(b"0\r\n\r\n"));
    }
    Ok(())
}

fn run_sse(ctx: &SharedProxyCtx, body: Vec<u8>) -> Result<CountingWriter, ProxyError> {
    let (mut w, vctx) = (CountingWriter::default(), VisualReplyContext::default());
    stream_sse_response(
        sse_head()?,
        BodyPlan::UntilEof,
        body,
        &mut io::empty(),
        &mut w,
        ctx,
        &vctx,
    )?;
    Ok(w)
}

fn ctx_with(daemon: &SessionDaemon, guard: &RuGuardActor) -> Result<SharedProxyCtx, ProxyError> {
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
        session: daemon.client(),
        ru_guard: Some(guard.client()),
        max_body_bytes: 1024 * 1024,
        response_rehydrate: RehydratePolicy::CleanOnly,
        scan_policy: ScanPolicy::default(),
    })
}

fn response_before_parse_error(
    ctx: &SharedProxyCtx,
    mut upstream: impl Read,
) -> Result<Vec<u8>, ProxyError> {
    let mut writer = CountingWriter::default();
    let result = stream_sse_response(
        sse_head()?,
        BodyPlan::UntilEof,
        Vec::new(),
        &mut upstream,
        &mut writer,
        ctx,
        &VisualReplyContext::default(),
    );
    assert_eq!(result, Err(crate::domain::tool_guard::malformed()));
    assert_eq!(writer.flushes, 1);
    assert!(!writer.bytes.ends_with(b"0\r\n\r\n"));
    Ok(writer.bytes)
}

#[test]
fn ru_sse_delivers_ready_event_before_parse_error_across_read_boundaries() -> Result<(), ProxyError>
{
    let vcfg = VaultConfig::default();
    let daemon = SessionDaemon::spawn(vcfg, ScanPolicy::default(), AntiSpinConfig::default())?;
    let guard = RuGuardActor::spawn(ru_cfg(), vcfg)?;
    let ctx = ctx_with(&daemon, &guard)?;

    let first = b"data: {\"usage\":{}}\n\n".as_slice();
    let second = b"data: {\n\n".as_slice();
    let whole = b"data: {\"usage\":{}}\n\ndata: {\n\n".as_slice();
    let mut expected = sse_head()?.serialize_head(None);
    expected.extend(encode_http_chunk(first));
    let split = response_before_parse_error(&ctx, first.chain(second))?;
    assert_eq!(split, expected);
    assert_eq!(response_before_parse_error(&ctx, whole)?, split);

    // Exercise the actor-decoded batch too, with CRLF delimiters.
    let with_alias = b"data: {\"usage\":{}}\r\n\r\n: @O1\r\ndata: {\r\n\r\n";
    assert_eq!(
        response_before_parse_error(&ctx, with_alias.as_slice())?,
        split
    );
    Ok(())
}

#[test]
fn ru_sse_batches_flushes_and_fails_closed_when_actor_stops_or_saturates() -> Result<(), ProxyError>
{
    let vcfg = VaultConfig::default();
    let daemon = SessionDaemon::spawn(vcfg, ScanPolicy::default(), AntiSpinConfig::default())?;
    let mut guard = RuGuardActor::spawn(ru_cfg(), vcfg)?;
    let mut ctx = ctx_with(&daemon, &guard)?;
    let _seed = guard
        .client()
        .redact_outbound_text("ИНН 7707083893".into())?;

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

    let client = ctx.ru_guard.as_mut().ok_or(ProxyError::ActorClosed)?;
    let _hold = client.replace_with_saturated_queue();
    let cases: [&[u8]; 7] = [
        clean,
        b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"tail\"}}]}",
        b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"@O1\"}}]}\n\n",
        b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"@O1\"}}]}",
        b":bad \xff\xfe\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"}}]}\n\n",
        b":bad \xff\xfe\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"@O1\"}}]}\n\n",
        b"data: \xff\xfe@O1",
    ];
    for sample in cases {
        let res = run_sse(&ctx, sample.to_vec());
        assert!(matches!(res, Err(ProxyError::ServiceUnavailable(_))));
    }
    Ok(())
}

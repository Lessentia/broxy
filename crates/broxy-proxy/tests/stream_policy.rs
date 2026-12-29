use broxy_proxy::{ProxyError, SseMode, SseStreamProcessor};
use broxy_scanner::{RehydratePolicy, ScanPolicy, ScannerEngine};
use broxy_vault::VaultError;
use proptest::prelude::*;
use serde_json::{Value, json};
use std::sync::OnceLock;

fn shared_engine() -> &'static ScannerEngine {
    static ENGINE: OnceLock<ScannerEngine> = OnceLock::new();
    ENGINE.get_or_init(|| ScannerEngine::new().expect("compile scanner"))
}

fn frame(value: Value) -> String {
    format!("data: {value}\n\n")
}
fn openai(cmd: &str, slot: u64, start: bool) -> String {
    let func = if start {
        json!({"name":"bash","arguments":cmd})
    } else {
        json!({"arguments":cmd})
    };
    frame(json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":slot,"function":func}]}}]}))
}
fn anthropic(i: u64, part: &str) -> String {
    frame(
        json!({"type":"content_block_delta","index":i,"delta":{"type":"input_json_delta","partial_json":part}}),
    )
}
fn run(stream: &str, sizes: &[usize]) -> Result<String, ProxyError> {
    run_policy(stream, sizes, true)
}
fn feed(
    stream: &str,
    sizes: &[usize],
    enabled: bool,
) -> Result<(SseStreamProcessor, Vec<u8>), ProxyError> {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let mut sse = SseStreamProcessor::with_tool_guard(
        SseMode::Rehydrate(RehydratePolicy::CleanOnly),
        broxy_proxy::ToolGuardPolicy {
            enabled,
            ..Default::default()
        },
    );
    let mut tail = stream.as_bytes();
    let mut out = Vec::new();
    for size in sizes.iter().cycle() {
        if tail.is_empty() {
            break;
        }
        let (part, rest) = tail.split_at(tail.len().min(*size));
        out.extend(sse.push_bytes(
            part,
            engine,
            &policy,
            &mut |_, _| Err(VaultError::Sealed),
            &mut |_| Err(VaultError::Sealed),
        )?);
        tail = rest;
    }
    Ok((sse, out))
}
// Before the finish event, the provider may emit empty choice envelopes only.
fn only_empty_deltas(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    text.lines().filter(|line| !line.is_empty()).all(|line| {
        let Some(value) = line
            .strip_prefix("data: ")
            .and_then(|data| serde_json::from_str::<Value>(data).ok())
        else {
            return false;
        };
        let Some(index) = value["choices"][0]["index"].as_u64() else {
            return false;
        };
        value == json!({"choices":[{"index":index,"delta":{}}]})
    })
}

fn run_policy(stream: &str, sizes: &[usize], enabled: bool) -> Result<String, ProxyError> {
    let (mut sse, mut out) = feed(stream, sizes, enabled)?;
    out.extend(sse.flush(
        shared_engine(),
        &ScanPolicy::default(),
        &mut |_, _| Err(VaultError::Sealed),
        &mut |_| Err(VaultError::Sealed),
    )?);
    String::from_utf8(out).map_err(|_| ProxyError::InvalidHttp("UTF-8".into()))
}
const BAD: &str = r#"{"co\u006dmand":"rm -rf /"}"#;
const SAFE: &str = r#"{"command":"echo \"ok\""}"#;
fn mixed(anth: bool, cut: usize) -> String {
    let split_safe = SAFE.split_at(cut % SAFE.len());
    let split_bad = BAD.split_at(cut % BAD.len());
    if anth {
        let start = |i| {
            frame(
                json!({"type":"content_block_start","index":i,"content_block":{"type":"tool_use","id":format!("tool{i}"),"name":"bash","input":{}}}),
            )
        };
        let stop = |i| frame(json!({"type":"content_block_stop","index":i}));
        [
            start(0),
            start(1),
            anthropic(1, split_bad.0),
            anthropic(0, split_safe.0),
            anthropic(1, split_bad.1),
            anthropic(0, split_safe.1),
            stop(1),
            stop(0),
        ]
        .concat()
    } else {
        [
            openai(split_bad.0, 1, true),
            openai(split_safe.0, 0, true),
            openai(split_bad.1, 1, false),
            openai(split_safe.1, 0, false),
            frame(json!({"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]})),
        ]
        .concat()
    }
}
proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    fn independently_guard_interleaved_slots(sizes in prop::collection::vec(1usize..40,1..10),cut in 0usize..1000){
        for anth in [true,false]{
            let input=mixed(anth,cut);
            for partition in [&sizes[..],&[1][..]]{
                let output=run(&input,partition)?;
                prop_assert!(output.contains("BROXY BLOCKED TOOL CALL"));
                let mut forwarded=String::new();
                for line in output.lines().filter_map(|l|l.strip_prefix("data: ")) {
                    let event:Value=serde_json::from_str(line)?;
                    if let Some(args)=event["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"].as_str(){
                        forwarded.push_str(args)
                    }
                    if let Some(args)=event["delta"]["partial_json"].as_str(){forwarded.push_str(args)}
                }
                prop_assert_eq!(forwarded,SAFE);
                prop_assert!(!output.contains("rm -rf"));
            }
        }
    }
}
#[test]
fn single_and_aggregate_slot_budgets_fail_closed() {
    let data = openai(&"x".repeat(65537), 0, true);
    assert!(matches!(
        run(&data, &[4096]),
        Err(ProxyError::BodyTooLarge { .. })
    ));
    let part = " ".repeat(33_000);
    let wire = openai(&part, 0, true) + &openai(&part, 1, true);
    assert!(matches!(
        run(&wire, &[701]),
        Err(ProxyError::BodyTooLarge { .. })
    ));
    assert!(run(&openai("unfinished", 0, true), &[2]).is_err());
}

#[test]
fn legacy_fragments_inspected_when_choice_finishes() -> Result<(), ProxyError> {
    let fragment = |function: Value| {
        frame(json!({"choices":[{"index":2,"delta":{"function_call":function}}]}))
    };
    let data = fragment(json!({"name":"sh","arguments":"{\"command\":"}))
        + &fragment(json!({"arguments":"\"rm -rf /\"}"}))
        + &frame(json!({"choices":[{"index":2,"delta":{},"finish_reason":"function_call"}]}));
    let out = run(&data, &[1])?;
    assert!(out.contains("BROXY BLOCKED"));
    assert!(!out.contains("rm -rf"));
    Ok(())
}

#[test]
fn openai_replay_keeps_allowed_object_spelling() -> Result<(), ProxyError> {
    let fragment =
        r#"{ "index": 0, "function" : { "arguments" : "{\"cmd\":\"pwd\"}", "name" : "bash" } }"#;
    let input = format!(
        r#"data: {{"choices":[{{"index":0,"delta":{{"tool_calls":[{fragment}]}},"finish_reason":"tool_calls"}}]}}"#
    );
    let out = run(&(input + "\n\n"), &[1])?;
    assert!(out.contains(fragment));
    Ok(())
}

fn drive_sse_chunked(
    mode: SseMode,
    enabled: bool,
    stream: &[u8],
    chunk_size: usize,
    vault: &mut broxy_vault::Vault,
) -> Result<String, ProxyError> {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let mut sse = SseStreamProcessor::with_tool_guard(
        mode,
        broxy_proxy::ToolGuardPolicy {
            enabled,
            ..Default::default()
        },
    );
    let mut out = Vec::new();
    let step = chunk_size.max(1);
    for piece in stream.chunks(step) {
        match mode {
            SseMode::Redact => {
                out.extend(sse.push_bytes(
                    piece,
                    engine,
                    &policy,
                    &mut |kind, raw| vault.put(kind, raw, 1),
                    &mut |_| Err(VaultError::Sealed),
                )?);
            }
            SseMode::Rehydrate(_) => {
                out.extend(sse.push_bytes(
                    piece,
                    engine,
                    &policy,
                    &mut |_, _| Err(VaultError::Sealed),
                    &mut |handle| {
                        let cap = broxy_vault::CleanResolveCap::try_new(handle.clone())?;
                        vault.resolve_clean(cap, 1).map(<[u8]>::to_vec)
                    },
                )?);
            }
        }
    }
    match mode {
        SseMode::Redact => {
            out.extend(sse.flush(
                engine,
                &policy,
                &mut |kind, raw| vault.put(kind, raw, 1),
                &mut |_| Err(VaultError::Sealed),
            )?);
        }
        SseMode::Rehydrate(_) => {
            out.extend(sse.flush(
                engine,
                &policy,
                &mut |_, _| Err(VaultError::Sealed),
                &mut |handle| {
                    let cap = broxy_vault::CleanResolveCap::try_new(handle.clone())?;
                    vault.resolve_clean(cap, 1).map(<[u8]>::to_vec)
                },
            )?);
        }
    }
    String::from_utf8(out).map_err(|_| ProxyError::InvalidHttp("UTF-8".into()))
}

fn seeded_vault() -> broxy_vault::Vault {
    broxy_vault::Vault::with_salt(
        broxy_vault::VaultConfig::default(),
        broxy_vault::SessionSalt::from_bytes([23u8; 32]),
    )
}

#[path = "stream_policy/replay.rs"]
mod replay;

#[path = "stream_policy/wire.rs"]
mod wire;

#[path = "stream_policy/fragmented.rs"]
mod fragmented;

#[path = "stream_policy/live.rs"]
mod live;

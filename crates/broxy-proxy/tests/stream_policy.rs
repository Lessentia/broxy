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
fn text_is_ready_before_tool_finishes() -> Result<(), ProxyError> {
    let data =
        openai("{", 0, true) + &frame(json!({"choices":[{"index":0,"delta":{"content":"hello"}}]}));
    let (_, ready) = feed(&data, &[data.len()], true)?;
    assert!(String::from_utf8_lossy(&ready).contains("hello"));
    assert!(!String::from_utf8_lossy(&ready).contains("tool_calls"));

    for encoding in [Encoding::Modern, Encoding::Legacy, Encoding::Anthropic] {
        let t = encode(&[true, false], 1, encoding);
        let (_, early) = feed(&t.starts, &[t.starts.len()], true)?;
        assert!(only_empty_deltas(&early));
    }
    Ok(())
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

#[derive(Clone, Copy)]
enum Encoding {
    Modern,
    Legacy,
    Anthropic,
}

// A disposition is generated before there is any provider JSON. A shell call
// with an empty input cannot run, while a read-only pwd command can.
struct Transcript {
    starts: String,
    finishes: String,
    batch: String,
    expected_fragments: Vec<(bool, String)>,
    expected_calls: Vec<(bool, String)>,
}
fn encode(dispositions: &[bool], cut: usize, encoding: Encoding) -> Transcript {
    let mut starts = String::new();
    let mut rest = String::new();
    let mut finishes = String::new();
    let mut fragments = Vec::new();
    let mut calls = Vec::new();
    for (i, &allow) in dispositions.iter().enumerate() {
        let args = if allow {
            format!(r#"{{"cmd":"pwd","tag":{i}}}"#)
        } else {
            format!(r#"{{"tag":{i}}}"#)
        };
        let (left, right) = args.split_at(cut % (args.len() + 1));
        let function = format!(r#"{{ "name": "bash", "arguments":{} }}"#, json!(args));
        let id = format!("call{i}");
        let call = match encoding {
            Encoding::Modern => format!(r#"{{ "id":"{id}","function":{function} }}"#),
            Encoding::Legacy => function,
            Encoding::Anthropic => {
                format!(r#"{{ "type":"tool_use", "id":"{id}", "name":"bash","input":{args} }}"#)
            }
        };
        calls.push((allow, call));
        for (part, args) in [left, right].into_iter().enumerate() {
            let (payload, fragment) = match encoding {
                Encoding::Anthropic => {
                    if part == 0 {
                        let start = json!({"type":"content_block_start","index":i,"content_block":{"type":"tool_use","name":"bash","id":id,"input":{}}});
                        starts.push_str(&frame(start));
                    }
                    let raw = format!(
                        r#"{{ "index":{i}, "type":"content_block_delta","delta":{{"partial_json":{},"type":"input_json_delta"}} }}"#,
                        json!(args)
                    );
                    (raw.clone(), raw)
                }
                Encoding::Modern | Encoding::Legacy => {
                    let name = if part == 0 { r#""name":"bash","# } else { "" };
                    let fun = format!(
                        r#"{{ {name}"arguments":{}, "tag":"{i}-{part}" }}"#,
                        json!(args)
                    );
                    let (choice, field, fragment) = match encoding {
                        Encoding::Modern => {
                            let raw = format!(r#"{{ "index":{i},"function":{fun} }}"#);
                            (0, format!(r#""tool_calls":[{raw}]"#), raw)
                        }
                        Encoding::Legacy => (i, format!(r#""function_call":{fun}"#), fun),
                        Encoding::Anthropic => unreachable!(),
                    };
                    (
                        format!(r#"{{"choices":[{{"index":{choice},"delta":{{{field}}}}}]}}"#),
                        fragment,
                    )
                }
            };
            fragments.push((allow, fragment));
            let dest = if part == 0 { &mut starts } else { &mut rest };
            dest.push_str(&format!("data: {payload}\n\n"));
        }
        let finish = match encoding {
            Encoding::Modern if i > 0 => continue,
            Encoding::Modern => {
                json!({"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]})
            }
            Encoding::Legacy => {
                json!({"choices":[{"index":i,"delta":{},"finish_reason":"function_call"}]})
            }
            Encoding::Anthropic => json!({"type":"content_block_stop","index":i}),
        };
        finishes.push_str(&frame(finish));
    }
    starts += &rest;
    let batch_items: Vec<_> = calls
        .iter()
        .map(|(_, raw)| match encoding {
            Encoding::Legacy => format!(r#"{{"message":{{"function_call":{raw}}}}}"#),
            Encoding::Modern | Encoding::Anthropic => raw.clone(),
        })
        .collect();
    let items = batch_items.join(",");
    let batch = match encoding {
        Encoding::Modern => format!(r#"{{"choices":[{{"message":{{"tool_calls":[{items}]}}}}]}}"#),
        Encoding::Legacy => format!(r#"{{"choices":[{items}]}}"#),
        Encoding::Anthropic => format!(r#"{{"content":[{items}]}}"#),
    };
    Transcript {
        starts,
        finishes,
        batch,
        expected_fragments: fragments,
        expected_calls: calls,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]
    #[test]
    fn provider_transcripts_follow_semantic_dispositions(
        dispositions in prop::collection::vec(any::<bool>(),1..7),
        cut in any::<usize>(), sizes in prop::collection::vec(1usize..99,1..6)
    ) {
        for encoding in [Encoding::Modern, Encoding::Legacy, Encoding::Anthropic] {
            let t = encode(&dispositions,cut,encoding);
            for enabled in [true,false] {
                let policy = broxy_proxy::ToolGuardPolicy {enabled, ..Default::default()};
                let batch = String::from_utf8(policy.filter_json(t.batch.as_bytes().to_vec())?)?;
                for (allow,call) in &t.expected_calls {
                    prop_assert_eq!(batch.matches(call).count(), usize::from(*allow || !enabled));
                }
                let stream = t.starts.clone() + &t.finishes;
                for split in [&[1][..],sizes.as_slice()] {
                    let out = run_policy(&stream,split,enabled)?;
                    let blocked = if enabled { dispositions.iter().filter(|&&allow| !allow).count() } else { 0 };
                    prop_assert_eq!(out.matches("BROXY BLOCKED TOOL CALL").count(), blocked);
                    for (allow,fragment) in &t.expected_fragments {
                        prop_assert_eq!(out.matches(fragment).count(), usize::from(*allow || !enabled));
                    }
                }
            }
            // An error at EOF must not hide an earlier disclosure.
            let (mut pending, early) = feed(&t.starts, &sizes, true)?;
            prop_assert!(only_empty_deltas(&early), "tool output before provider finish");
            let eof = pending.flush(
                shared_engine(),
                &ScanPolicy::default(),
                &mut |_, _| Err(VaultError::Sealed),
                &mut |_| Err(VaultError::Sealed),
            );
            prop_assert!(matches!(eof, Err(ProxyError::InvalidHttp(_))));
        }
    }
}

#[test]
fn flushed_anthropic_text_preserves_optional_metadata() -> Result<(), ProxyError> {
    let typed = json!({"type":"content_block_delta","index":7,"delta":{"type":"text_delta","text":"{{ref:"}});
    let untyped = json!({"index":7,"delta":{"text":"{{ref:"}});
    for expected in [typed, untyped] {
        let input = frame(expected.clone());
        let output = run(&input, &[1])?;
        assert_eq!(output, frame(expected));
    }
    Ok(())
}

#[test]
fn unchanged_sse_chunks_preserve_exact_wire_format_in_both_tool_guard_modes()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let unchanged_rehydrate = concat!(
        r#"data: {  "model" : "gpt-5" , "id" : "cmpl-1" , "created" : 1700 , "choices" : [ { "index" : 0 , "delta" : { "role" : "assistant" } , "finish_reason" : null } ]  }"#,
        "\n\n",
        r#"data: {  "model" : "gpt-5" , "id" : "cmpl-1" , "created" : 1700 , "choices" : [ { "index" : 0 , "delta" : { "content" : "Hello \u0434\u043e\u043c" } , "finish_reason" : null } ]  }"#,
        "\n\n",
        r#"data: {  "model" : "gpt-5" , "id" : "cmpl-1" , "created" : 1700 , "choices" : [ { "index" : 0 , "delta" : {} , "finish_reason" : "stop" } ] , "score" : 1.2300  }"#,
        "\n\n",
        "event: content_block_delta\n",
        r#"data: {  "delta" : { "text" : "Plain \u0434\u043e\u043c" , "type" : "text_delta" } , "index" : 0 , "type" : "content_block_delta"  }"#,
        "\n\n",
    );
    let unchanged_redact_meta = concat!(
        r#"data: {  "model" : "gpt-5" , "id" : "cmpl-1" , "created" : 1700 , "choices" : [ { "index" : 0 , "delta" : { "role" : "assistant" } , "finish_reason" : null } ]  }"#,
        "\n\n",
        r#"data: {  "model" : "gpt-5" , "id" : "cmpl-1" , "created" : 1700 , "choices" : [ { "index" : 0 , "delta" : {} , "finish_reason" : "stop" } ] , "score" : 1.2300  }"#,
        "\n\n",
    );

    for enabled in [false, true] {
        for (mode, wire_in) in [
            (SseMode::Rehydrate(RehydratePolicy::CleanOnly), unchanged_rehydrate),
            (SseMode::Redact, unchanged_redact_meta),
        ] {
            let mut sse = SseStreamProcessor::with_tool_guard(
                mode,
                broxy_proxy::ToolGuardPolicy {
                    enabled,
                    ..Default::default()
                },
            );
            let mut out = sse.push_bytes(
                wire_in.as_bytes(),
                engine,
                &policy,
                &mut |_, _| Err(VaultError::Sealed),
                &mut |_| Err(VaultError::Sealed),
            )?;
            out.extend(sse.flush(
                engine,
                &policy,
                &mut |_, _| Err(VaultError::Sealed),
                &mut |_| Err(VaultError::Sealed),
            )?);
            assert_eq!(
                String::from_utf8(out)?,
                wire_in,
                "exact wire format drifted for enabled={enabled}, mode={mode:?}"
            );
        }
    }

    // Changed chunks still transform accurately: Redact secret, Rehydrate clean handle, block bad tool call.
    let secret = format!("{}-proj-{}", "sk", "1234567890abcdefghijklmnopqrstuvwxyz123456");
    let secret_chunk = format!(
        "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"key={secret}\"}}}}]}}\n\n"
    );
    let mut vault = broxy_vault::Vault::with_salt(
        broxy_vault::VaultConfig::default(),
        broxy_vault::SessionSalt::from_bytes([17u8; 32]),
    );
    for enabled in [false, true] {
        let mut sse = SseStreamProcessor::with_tool_guard(
            SseMode::Redact,
            broxy_proxy::ToolGuardPolicy {
                enabled,
                ..Default::default()
            },
        );
        let mut out = sse.push_bytes(
            secret_chunk.as_bytes(),
            engine,
            &policy,
            &mut |kind, raw| vault.put(kind, raw, 1),
            &mut |_| Err(VaultError::Sealed),
        )?;
        out.extend(sse.flush(
            engine,
            &policy,
            &mut |kind, raw| vault.put(kind, raw, 1),
            &mut |_| Err(VaultError::Sealed),
        )?);
        let wire = String::from_utf8(out)?;
        assert!(!wire.contains(&secret), "secret leaked for enabled={enabled}");
        assert!(wire.contains("{{ref:sec_"), "handle missing for enabled={enabled}");
    }

    let clean_raw = "ab".repeat(32);
    let clean_handle = vault.put(broxy_vault::RefKind::Sha256, clean_raw.as_bytes(), 1)?;
    let rehydrate_chunk = format!(
        "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"sha={}\"}}}}]}}\n\n",
        clean_handle.as_str()
    );
    for enabled in [false, true] {
        let mut sse = SseStreamProcessor::with_tool_guard(
            SseMode::Rehydrate(RehydratePolicy::CleanOnly),
            broxy_proxy::ToolGuardPolicy {
                enabled,
                ..Default::default()
            },
        );
        let mut out = sse.push_bytes(
            rehydrate_chunk.as_bytes(),
            engine,
            &policy,
            &mut |_, _| Err(VaultError::Sealed),
            &mut |handle| {
                let cap = broxy_vault::CleanResolveCap::try_new(handle.clone())?;
                vault.resolve_clean(cap, 1).map(<[u8]>::to_vec)
            },
        )?;
        out.extend(sse.flush(
            engine,
            &policy,
            &mut |_, _| Err(VaultError::Sealed),
            &mut |handle| {
                let cap = broxy_vault::CleanResolveCap::try_new(handle.clone())?;
                vault.resolve_clean(cap, 1).map(<[u8]>::to_vec)
            },
        )?);
        let wire = String::from_utf8(out)?;
        assert!(wire.contains(&clean_raw), "clean handle not restored for enabled={enabled}");
    }

    let blocked = run(
        &(openai(BAD, 0, true)
            + &frame(json!({"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}))),
        &[64],
    )?;
    assert!(blocked.contains("BROXY BLOCKED TOOL CALL"));
    assert!(blocked.contains(r#""finish_reason":"stop""#));
    assert!(!blocked.contains("rm -rf"));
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

#[test]
fn slow_client_chunked_sse_with_boundary_secrets_and_refs_matches_full_delivery()
-> Result<(), Box<dyn std::error::Error>> {
    let secret_head = format!("{}-pro", "sk");
    let secret_mid = "j-1234567890abcdefg";
    let secret_tail = "hijklmnopqrstuvwxyz123456";
    let full_secret = format!("{secret_head}{secret_mid}{secret_tail}");

    // (a1) Real secret split across consecutive OpenAI + Anthropic SSE deltas and TCP chunk cuts.
    let redact_stream = concat!(
        r#"data: {  "model" : "gpt-5" , "id" : "cmpl-slow" , "created" : 1701 , "choices" : [ { "index" : 0 , "delta" : { "role" : "assistant" } , "finish_reason" : null } ]  }"#,
        "\n\n",
    )
    .to_owned()
        + &format!(
            "data: {{\"id\":\"cmpl-slow\",\"model\":\"gpt-5\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"prefix {secret_head}\"}},\"finish_reason\":null}}]}}\n\n"
        )
        + &format!(
            "data: {{\"id\":\"cmpl-slow\",\"model\":\"gpt-5\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{secret_mid}\"}},\"finish_reason\":null}}]}}\n\n"
        )
        + &format!(
            "data: {{\"id\":\"cmpl-slow\",\"model\":\"gpt-5\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{secret_tail} suffix\"}},\"finish_reason\":null}}]}}\n\n"
        )
        + "data: {  \"choices\" : [ { \"index\" : 0 , \"delta\" : {} , \"finish_reason\" : \"stop\" } ] , \"score\" : 1.2300  }\n\n"
        + "data: [DONE]\n\n";

    for enabled in [false, true] {
        let mut baseline_vault = seeded_vault();
        let baseline = drive_sse_chunked(
            SseMode::Redact,
            enabled,
            redact_stream.as_bytes(),
            redact_stream.len(),
            &mut baseline_vault,
        )?;
        assert!(!baseline.contains(&full_secret), "full secret leaked for enabled={enabled}");
        assert!(!baseline.contains(secret_mid), "partial secret leaked for enabled={enabled}");
        assert!(baseline.contains("{{ref:sec_"), "redacted handle missing for enabled={enabled}");
        assert!(baseline.contains("prefix ") && baseline.contains(" suffix"));
        assert!(baseline.contains(r#""score" : 1.2300"#));

        for chunk_size in [1usize, 7, 31] {
            let mut v = seeded_vault();
            let actual = drive_sse_chunked(
                SseMode::Redact,
                enabled,
                redact_stream.as_bytes(),
                chunk_size,
                &mut v,
            )?;
            assert_eq!(
                actual, baseline,
                "redact chunk drift for enabled={enabled}, chunk_size={chunk_size}"
            );
        }
    }

    // (a2) Clean and tainted {{ref:...}} handles split across delta and TCP chunk boundaries.
    let mut setup_vault = seeded_vault();
    let clean_raw = "cd".repeat(32);
    let clean_handle = setup_vault.put(broxy_vault::RefKind::Sha256, clean_raw.as_bytes(), 1)?;
    let tainted_raw = format!("{}-proj-{}", "sk", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz");
    let tainted_handle =
        setup_vault.put(broxy_vault::RefKind::Secret, tainted_raw.as_bytes(), 1)?;

    let clean_str = clean_handle.as_str();
    let (c1, c_rest) = clean_str.split_at(5);
    let (c2, c3) = c_rest.split_at(10);
    let tainted_str = tainted_handle.as_str();
    let (t1, t2) = tainted_str.split_at(7);

    let untouched_head = r#"data: {  "z_keep" : 1.2300 , "model" : "gpt-5" , "id" : "cmpl-ref" , "choices" : [ { "index" : 0 , "delta" : { "content" : "Hello \u0434\u043e\u043c" } , "finish_reason" : null } ]  }"#;
    let rehydrate_stream = format!("{untouched_head}\n\n")
        + &format!(
            "data: {{\"id\":\"cmpl-ref\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"sha={c1}\"}},\"finish_reason\":null}}]}}\n\n"
        )
        + &format!(
            "data: {{\"id\":\"cmpl-ref\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{c2}\"}},\"finish_reason\":null}}]}}\n\n"
        )
        + &format!(
            "data: {{\"id\":\"cmpl-ref\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{c3} sec={t1}\"}},\"finish_reason\":null}}]}}\n\n"
        )
        + &format!(
            "data: {{\"id\":\"cmpl-ref\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{t2} end\"}},\"finish_reason\":null}}]}}\n\n"
        )
        + "event: content_block_delta\n"
        + &format!(
            "data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"a={c1}{c2}\"}}}}\n\n"
        )
        + "event: content_block_delta\n"
        + &format!(
            "data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"{c3}\"}}}}\n\n"
        )
        + "data: [DONE]\n\n";

    for enabled in [false, true] {
        let mut baseline_vault = seeded_vault();
        let _ = baseline_vault.put(broxy_vault::RefKind::Sha256, clean_raw.as_bytes(), 1)?;
        let _ = baseline_vault.put(broxy_vault::RefKind::Secret, tainted_raw.as_bytes(), 1)?;
        let baseline = drive_sse_chunked(
            SseMode::Rehydrate(RehydratePolicy::CleanOnly),
            enabled,
            rehydrate_stream.as_bytes(),
            rehydrate_stream.len(),
            &mut baseline_vault,
        )?;
        assert!(baseline.starts_with(&format!("{untouched_head}\n\n")));
        assert_eq!(baseline.matches(&clean_raw).count(), 2);
        assert!(baseline.contains(tainted_str));
        assert!(!baseline.contains(&tainted_raw), "tainted secret leaked for enabled={enabled}");

        for chunk_size in [1usize, 7, 31] {
            let mut v = seeded_vault();
            let _ = v.put(broxy_vault::RefKind::Sha256, clean_raw.as_bytes(), 1)?;
            let _ = v.put(broxy_vault::RefKind::Secret, tainted_raw.as_bytes(), 1)?;
            let actual = drive_sse_chunked(
                SseMode::Rehydrate(RehydratePolicy::CleanOnly),
                enabled,
                rehydrate_stream.as_bytes(),
                chunk_size,
                &mut v,
            )?;
            assert_eq!(
                actual, baseline,
                "rehydrate chunk drift for enabled={enabled}, chunk_size={chunk_size}"
            );
        }
    }
    Ok(())
}

#[test]
fn abrupt_sse_eof_without_delimiter_or_mid_data_line_never_leaks_and_matches_across_cuts()
-> Result<(), Box<dyn std::error::Error>> {
    let secret = format!("{}-proj-{}", "sk", "9876543210abcdefghijklmnopqrstuvwxyz654321");

    // (b1) EOF without trailing \n\n on a complete unchanged JSON frame & on a secret frame.
    let no_delim_unchanged = r#"data: {  "z_keep" : 1.2300 , "choices" : [ { "index" : 0 , "delta" : { "content" : "Hello \u0434\u043e\u043c" } , "finish_reason" : null } ]  }"#;
    let no_delim_secret = format!(
        "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"leak={secret}\"}}}}]}}"
    );
    // (b2) Sudden EOF mid-data line (truncated JSON carrying a secret / partial ref).
    let truncated_secret_json = format!(
        "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"mid={secret}"
    );
    let truncated_prefix = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi";
    let truncated_handle_tail = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"{{ref:sha_abcd\"}}]}\n\n",
        "data: ",
    );

    for enabled in [false, true] {
        // Unterminated unchanged JSON frame on EOF preserves exact wire formatting in Rehydrate.
        let mut base_v = seeded_vault();
        let base_unchanged = drive_sse_chunked(
            SseMode::Rehydrate(RehydratePolicy::CleanOnly),
            enabled,
            no_delim_unchanged.as_bytes(),
            no_delim_unchanged.len(),
            &mut base_v,
        )?;
        assert_eq!(base_unchanged, format!("{no_delim_unchanged}\n\n"));
        for chunk_size in [1usize, 7, 31] {
            let mut v = seeded_vault();
            assert_eq!(
                drive_sse_chunked(
                    SseMode::Rehydrate(RehydratePolicy::CleanOnly),
                    enabled,
                    no_delim_unchanged.as_bytes(),
                    chunk_size,
                    &mut v,
                )?,
                base_unchanged
            );
        }

        // Unterminated secret JSON frame AND truncated mid-data JSON line both redact on EOF with 0 leaks.
        for wire in [no_delim_secret.as_str(), truncated_secret_json.as_str()] {
            let mut bv = seeded_vault();
            let baseline = drive_sse_chunked(
                SseMode::Redact,
                enabled,
                wire.as_bytes(),
                wire.len(),
                &mut bv,
            )?;
            assert!(!baseline.contains(&secret), "secret leaked on EOF for enabled={enabled}");
            assert!(baseline.contains("{{ref:sec_"), "handle missing on EOF for enabled={enabled}");
            for chunk_size in [1usize, 7, 31] {
                let mut v = seeded_vault();
                let actual = drive_sse_chunked(
                    SseMode::Redact,
                    enabled,
                    wire.as_bytes(),
                    chunk_size,
                    &mut v,
                )?;
                assert_eq!(actual, baseline, "EOF redact drift for chunk_size={chunk_size}");
            }
        }

        // Truncated JSON mid-data line in Rehydrate mode fails closed across every chunk size.
        for chunk_size in [1usize, 7, 31, truncated_prefix.len()] {
            let mut v = seeded_vault();
            let err = drive_sse_chunked(
                SseMode::Rehydrate(RehydratePolicy::CleanOnly),
                enabled,
                truncated_prefix.as_bytes(),
                chunk_size,
                &mut v,
            );
            assert!(
                matches!(err, Err(ProxyError::InvalidHttp(_))),
                "truncated Rehydrate JSON must fail closed for enabled={enabled}, chunk_size={chunk_size}"
            );
        }

        // Partial {{ref: token followed by abrupt trailing `data: ` at EOF flushes safely without panic.
        let mut hv = seeded_vault();
        let base_tail = drive_sse_chunked(
            SseMode::Rehydrate(RehydratePolicy::CleanOnly),
            enabled,
            truncated_handle_tail.as_bytes(),
            truncated_handle_tail.len(),
            &mut hv,
        )?;
        assert!(base_tail.contains("{{ref:sha_abcd"));
        for chunk_size in [1usize, 7, 31] {
            let mut v = seeded_vault();
            assert_eq!(
                drive_sse_chunked(
                    SseMode::Rehydrate(RehydratePolicy::CleanOnly),
                    enabled,
                    truncated_handle_tail.as_bytes(),
                    chunk_size,
                    &mut v,
                )?,
                base_tail
            );
        }
    }
    Ok(())
}

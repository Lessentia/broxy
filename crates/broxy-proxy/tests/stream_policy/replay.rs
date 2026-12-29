use super::*;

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

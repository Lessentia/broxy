use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TransformOutcome {
    Emit { changed: bool },
    Hold { changed: bool },
}

/// Copy only bounded scalar metadata used to reconstruct delayed text and calls.
pub(super) fn update_choice_meta(meta: &mut JsonObject, event: &JsonNode) {
    for key in ["id", "object", "model", "system_fingerprint"] {
        if let Some(text) = bounded_scalar_str(event.get(key))
            && meta.get(key).and_then(JsonNode::as_str) != Some(text)
        {
            meta.insert(key.into(), text.into());
        }
    }
    if let Some(created) = event.get("created").and_then(JsonNode::as_u64)
        && meta.get("created").and_then(JsonNode::as_u64) != Some(created)
    {
        meta.insert("created".into(), created.into());
    }
}

pub(super) fn validate_content_block_event_header(
    meta_lines: &[String],
    event: &JsonNode,
) -> Result<(), ProxyError> {
    for line in meta_lines {
        if let Some(label) = line.strip_prefix("event:") {
            let label = label.trim();
            if label.starts_with("content_block_")
                && event.get("type").and_then(JsonNode::as_str) != Some(label)
            {
                return Err(super::super::tool_guard::malformed());
            }
        }
    }
    Ok(())
}

fn bounded_scalar_str(val: Option<&JsonNode>) -> Option<&str> {
    let s = val?.as_str()?;
    s.get(..s.floor_char_boundary(MAX_ENVELOPE_SCALAR_BYTES))
}

fn choice_has_metadata(choice: &JsonNode) -> bool {
    choice.get("finish_reason").is_some_and(|v| !v.is_null())
        || choice
            .get("delta")
            .and_then(JsonNode::as_object)
            .is_some_and(|delta| delta.keys().any(|k| k != "content"))
}

impl SseStreamProcessor {
    /// Return whether the frame has text or metadata ready for downstream and whether it changed.
    pub(super) fn transform_json_event<S, R>(
        &mut self,
        event: &mut JsonNode,
        scan_ctx: (&ScannerEngine, &ScanPolicy),
        callbacks: (&mut S, &mut R),
    ) -> Result<TransformOutcome, ProxyError>
    where
        S: FnMut(RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        R: FnMut(&RefHandle) -> Result<Vec<u8>, VaultError>,
    {
        let (store, resolve) = callbacks;
        let mut delayed = false;
        let mut ready = event.get("usage").is_some();
        let mut changed = false;
        if let Some(choices) = event.get_mut("choices").and_then(JsonNode::as_array_mut) {
            for (pos, choice) in choices.iter_mut().enumerate() {
                ready |= choice_has_metadata(choice);
                let index = choice
                    .get("index")
                    .and_then(JsonNode::as_u64)
                    .unwrap_or(u64::try_from(pos).unwrap_or(0));
                if let Some(JsonNode::String(text)) = choice.pointer_mut("/delta/content") {
                    if text.is_empty() {
                        ready = true;
                        continue;
                    }
                    let next = self.push_slot_text(
                        SlotKind::OpenAiChoice(index),
                        text,
                        scan_ctx,
                        (store, resolve),
                    )?;
                    if next != *text {
                        *text = next;
                        changed = true;
                    }
                    delayed |= text.is_empty();
                    ready |= !text.is_empty();
                }
            }
        } else if event
            .pointer("/delta/text")
            .is_some_and(JsonNode::is_string)
        {
            if let Some(t) = bounded_scalar_str(event.get("type"))
                && self.anthropic_type.as_deref() != Some(t)
            {
                self.anthropic_type = Some(t.to_owned());
            }
            if let Some(t) = bounded_scalar_str(event.pointer("/delta/type"))
                && self.anthropic_delta_type.as_deref() != Some(t)
            {
                self.anthropic_delta_type = Some(t.to_owned());
            }
            let index = event.get("index").and_then(JsonNode::as_u64).unwrap_or(0);
            if let Some(JsonNode::String(text)) = event.pointer_mut("/delta/text")
                && !text.is_empty()
            {
                let next = self.push_slot_text(
                    SlotKind::AnthropicBlock(index),
                    text,
                    scan_ctx,
                    (store, resolve),
                )?;
                if next != *text {
                    *text = next;
                    changed = true;
                }
                delayed = text.is_empty();
            }
        }
        if ready || !delayed {
            Ok(TransformOutcome::Emit { changed })
        } else {
            Ok(TransformOutcome::Hold { changed })
        }
    }

    pub(super) fn push_slot_text<S, R>(
        &mut self,
        key: SlotKind,
        text: &str,
        (engine, policy): (&ScannerEngine, &ScanPolicy),
        (store, resolve): (&mut S, &mut R),
    ) -> Result<String, ProxyError>
    where
        S: FnMut(RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        R: FnMut(&RefHandle) -> Result<Vec<u8>, VaultError>,
    {
        let mode = self.mode;
        if !self.slots.contains_key(&key) && self.slots.len() >= MAX_SSE_SLOTS {
            return Err(ProxyError::BodyTooLarge {
                limit: MAX_SSE_SLOTS,
            });
        }
        let slot = self
            .slots
            .entry(key)
            .or_insert_with(|| SlotState::new(mode));
        match slot {
            SlotState::Redact(scanner) => {
                Ok(scanner.push_bytes(text.as_bytes(), engine, policy, store)?)
            }
            SlotState::Rehydrate(rehydrator) => {
                Ok(rehydrator.push_bytes(text.as_bytes(), resolve)?)
            }
        }
    }

    pub(super) fn flush_all_slots<S, R>(
        &mut self,
        engine: &ScannerEngine,
        policy: &ScanPolicy,
        store: &mut S,
        resolve: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<(), ProxyError>
    where
        S: FnMut(RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        R: FnMut(&RefHandle) -> Result<Vec<u8>, VaultError>,
    {
        for (kind, slot) in &mut self.slots {
            let tail = match slot {
                SlotState::Redact(scanner) => scanner.flush(engine, policy, store)?,
                SlotState::Rehydrate(rehydrator) => rehydrator.flush(resolve)?,
            };
            if tail.is_empty() {
                continue;
            }
            let frame = match kind {
                SlotKind::OpenAiChoice(index) => choice_frame(&self.openai_meta, *index, &tail),
                SlotKind::AnthropicBlock(index) => {
                    let mut delta = JsonObject::new();
                    if let Some(kind) = &self.anthropic_delta_type {
                        delta.insert("type".into(), kind.as_str().into());
                    }
                    delta.insert("text".into(), tail.into());
                    let mut frame = JsonObject::new();
                    if let Some(kind) = &self.anthropic_type {
                        frame.insert("type".into(), kind.as_str().into());
                    }
                    frame.insert("index".into(), (*index).into());
                    frame.insert("delta".into(), delta.into());
                    JsonNode::Object(frame)
                }
                SlotKind::PlainData => {
                    write_event_frame(&[], Some(&tail), out);
                    continue;
                }
            };
            let encoded =
                serde_json::to_string(&frame).map_err(|_| super::super::tool_guard::malformed())?;
            write_event_frame(&[], Some(&encoded), out);
        }
        Ok(())
    }
}

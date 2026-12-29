use super::{JsonNode, NOTICE, ProxyError, malformed};
use crate::domain::sse::write_provider_event;

pub(super) fn write_block(i: u64, out: &mut Vec<u8>) -> Result<(), ProxyError> {
    let start = JsonNode::obj([
        ("type", JsonNode::from("content_block_start")),
        ("index", JsonNode::from(i)),
        (
            "content_block",
            JsonNode::obj([
                ("type", JsonNode::from("text")),
                ("text", JsonNode::from("")),
            ]),
        ),
    ]);
    let delta = JsonNode::obj([
        ("type", JsonNode::from("content_block_delta")),
        ("index", JsonNode::from(i)),
        (
            "delta",
            JsonNode::obj([
                ("type", JsonNode::from("text_delta")),
                ("text", JsonNode::from(NOTICE)),
            ]),
        ),
    ]);
    write_provider_event(
        Some("content_block_start"),
        &serde_json::to_string(&start).map_err(|_| malformed())?,
        out,
    );
    write_provider_event(
        Some("content_block_delta"),
        &serde_json::to_string(&delta).map_err(|_| malformed())?,
        out,
    );
    Ok(())
}

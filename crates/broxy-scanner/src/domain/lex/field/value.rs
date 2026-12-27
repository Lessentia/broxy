use super::{
    Ends, FieldKind, Lead, Lexeme, RefKind, Space, ValueIntro, chain_auth, field_end, inspect_bare,
    pick_token, waiting,
};

pub(super) enum ValueStep {
    Continue(usize),
    Done(Option<Lexeme>),
}

pub(super) fn read_value(
    intro: ValueIntro,
    text: &str,
    context: usize,
    at: usize,
    handles: &[(usize, usize)],
    ends: &mut Ends,
) -> ValueStep {
    let (layout, kind) = match intro {
        ValueIntro::Field(s, k) => (s, k),
        ValueIntro::Authorization => (Space::Horizontal, FieldKind::Normal),
        ValueIntro::AuthValue => (Space::Horizontal, FieldKind::Short),
    };
    let at = layout.skip(text, at);
    if at == text.len() {
        return ValueStep::Continue(at);
    }
    if matches!(intro, ValueIntro::Field(..)) && text.get(at..) == Some("\\") {
        return ValueStep::Done(Some(waiting(context, at, Lead::Value(intro))));
    }
    let Some(token) = pick_token(intro, text, at) else {
        return ValueStep::Done(None);
    };
    let start = at + token.open_len();
    let Some(end) = field_end(ends, token, text, start, handles) else {
        return ValueStep::Done(None);
    };
    let min = match intro {
        ValueIntro::Authorization => 16,
        ValueIntro::AuthValue => 1,
        ValueIntro::Field(_, k) => k.min_len(),
    };
    let (active, start, end, min) = match chain_auth(
        kind,
        (token, start, end, min),
        (text, context, at),
        (intro, handles, ends),
    ) {
        Ok(tuple) => tuple,
        Err(early) => return ValueStep::Done(early),
    };
    let end = match inspect_bare(active, layout, text, context, start, end, handles) {
        Ok(next_end) => next_end,
        Err(early) => return ValueStep::Done(early),
    };
    let missing = active.remaining(text, start..end, min, handles);
    let accepted = missing == 0;
    if !accepted && end < text.len() {
        return ValueStep::Done(None);
    }
    let mut hit = Lexeme::value(context, start..end, RefKind::Secret, active, accepted);
    hit.missing = missing;
    hit.checkpoint = Some((at, Lead::Value(intro)));
    ValueStep::Done(Some(hit))
}

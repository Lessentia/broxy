use super::{ScalarStyle, scalar};

// Called only after serde_json accepted the document. Tree turns large u64s
// into strings and rounds decimals to f64, so check the original tokens.
pub(super) fn fit(text: &str) -> bool {
    let mut chars = text.char_indices().peekable();
    let mut quoted = false;
    while let Some((start, ch)) = chars.next() {
        match ch {
            '\\' if quoted => {
                chars.next();
            }
            '"' => quoted = !quoted,
            '-' | '0'..='9' if !quoted => {
                while chars
                    .next_if(|(_, c)| matches!(c, '0'..='9' | '.' | 'e' | 'E' | '+' | '-'))
                    .is_some()
                {}
                let end = chars.peek().map_or(text.len(), |(i, _)| *i);
                if !text.get(start..end).is_some_and(fits_tree) {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

fn fits_tree(number: &str) -> bool {
    if !number.contains(['.', 'e', 'E']) {
        return number.parse::<i64>().is_ok();
    }
    let Ok(n) = serde_json::from_str::<f64>(number) else {
        return false;
    };
    let decimal = |s: &str| scalar::resolve(s, ScalarStyle::Plain, None);
    matches!((decimal(number), decimal(&format!("{n:e}"))), (Ok(a), Ok(b)) if a == b)
}

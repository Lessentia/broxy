//! Symbolic Bash words and the environment carried between statements.

mod bounded;
mod environment;

pub(super) use bounded::WordKind;
use broxy_vault::is_tainted_text;
pub use environment::TaintEnv;
use tree_sitter::Node;

type Inspect<'a> = &'a mut dyn FnMut(Node<'_>) -> bool;

/// Maximum byte length retained for an evaluated literal or symbolic path suffix.
pub const MAX_LITERAL_BYTES: usize = 64 * 1024;

/// Public view of a variable binding.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BindingState {
    pub value: Option<String>,
    pub tainted: bool,
    pub exported: bool,
}

/// A branch can lose a word's identity without losing evidence of a secret.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct WordValue {
    pub kind: WordKind,
    taint: TaintState,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum TaintState {
    #[default]
    Clean,
    Tainted,
}

impl TaintState {
    fn including(self, tainted: bool) -> Self {
        if tainted { Self::Tainted } else { self }
    }
}

/// Public evaluation result, including shell-specific source information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalWord {
    pub resolved: Option<String>,
    pub tainted: bool,
    pub has_command_sub: bool,
    pub has_process_sub: bool,
    pub raw: String,
}

#[derive(Default)]
pub(super) struct Word {
    pub value: WordValue,
    pub raw: String,
    has_command_sub: bool,
    pub has_process_sub: bool,
}

impl Word {
    pub fn literal_argument(text: &str) -> Self {
        Self {
            value: WordValue::literal(text),
            raw: text.to_owned(),
            ..Self::default()
        }
    }

    pub fn literal(&self) -> Option<&str> {
        self.value.kind.literal()
    }

    /// A word whose shape cannot change through expansion, splitting or globbing.
    /// Needed where an option is proof that a command will not execute or write.
    pub(super) fn fixed_literal(&self) -> Option<&str> {
        let text = self.literal()?;
        let quoted = ['\'', '"']
            .into_iter()
            .any(|q| self.raw.strip_prefix(q).and_then(|s| s.strip_suffix(q)) == Some(text));
        let plain = self.raw == text && !text.contains(['*', '?', '[', '{', '~', '$', '`']);
        (plain || quoted).then_some(text)
    }

    pub fn may_be_literal(&self, target: &str) -> bool {
        self.value.kind.may_be_literal(target)
    }

    pub fn spelling(&self) -> &str {
        self.literal().unwrap_or(&self.raw)
    }

    pub fn tainted(&self) -> bool {
        self.value.taint == TaintState::Tainted
    }

    fn append(&mut self, part: Self) {
        self.has_command_sub |= part.has_command_sub;
        self.has_process_sub |= part.has_process_sub;
        self.value.append(part.value);
    }
}

#[must_use]
pub fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    src.get(node.byte_range()).unwrap_or("")
}

/// Evaluates a Bash word. Each nested substitution is visited once.
pub fn eval_word<F>(node: Node<'_>, src: &str, env: &TaintEnv, inspect_nested: &mut F) -> EvalWord
where
    F: FnMut(Node<'_>) -> bool,
{
    let word = evaluate(node, src, env, inspect_nested);
    EvalWord {
        tainted: word.tainted(),
        has_command_sub: word.has_command_sub,
        has_process_sub: word.has_process_sub,
        raw: word.raw,
        resolved: word.value.kind.into_literal(),
    }
}

pub(super) fn evaluate(node: Node<'_>, src: &str, env: &TaintEnv, inspect: Inspect<'_>) -> Word {
    let raw = node_text(node, src);
    let mut word = match node.kind() {
        "simple_expansion" | "expansion" => expansion(node, src, env, inspect),
        "string" | "concatenation" | "heredoc_body" => parts(node, src, env, inspect),
        "array" => array(node, src, env, inspect),
        "command_substitution"
        | "process_substitution"
        | "arithmetic_expansion"
        | "brace_expression"
        | "translated_string" => Word {
            has_command_sub: node.kind() == "command_substitution",
            has_process_sub: node.kind() == "process_substitution",
            value: WordValue {
                kind: WordKind::Unknown,
                taint: TaintState::Clean.including(inspect(node)),
            },
            ..Word::default()
        },
        kind => Word {
            value: literal_value(kind, raw),
            ..Word::default()
        },
    };
    if !word.tainted() {
        word.value.taint = word.value.taint.including(is_tainted_text(raw));
    }
    word.raw = raw.to_owned();
    word
}

fn literal_value(kind: &str, raw: &str) -> WordValue {
    match kind {
        "raw_string" => WordValue::literal(unquote(raw, "'")),
        "ansi_c_string" => decode_ansi_c_escapes(unquote(raw, "$'"))
            .map_or_else(WordValue::default, WordValue::literal),
        // Check the size before allocating a decoded copy when no escape is present.
        _ if !raw.contains('\\') => WordValue::literal(raw),
        "string_content" => WordValue::literal(unescape(raw, Quoting::Double)),
        _ => WordValue::literal(unescape(raw, Quoting::Bare)),
    }
}

fn expansion(node: Node<'_>, src: &str, env: &TaintEnv, inspect: Inspect<'_>) -> Word {
    let raw = node_text(node, src);
    let name = extract_var_name(node, src, raw);
    let value = env.lookup(&name);
    if node.kind() == "simple_expansion" || raw == format!("${{{name}}}") {
        return Word {
            value,
            ..Word::default()
        };
    }
    let mut word = parts(node, src, env, inspect);
    let indirect = raw.starts_with("${!") && env.has_any_tainted();
    word.value = WordValue {
        kind: WordKind::Unknown,
        taint: value.taint.including(word.tainted() || indirect),
    };
    word
}

// Each element can carry taint, but adjacent elements do not form one literal.
fn array(node: Node<'_>, src: &str, env: &TaintEnv, inspect: Inspect<'_>) -> Word {
    let mut word = Word::default();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        let element = evaluate(child, src, env, inspect);
        word.value.taint = word.value.taint.including(element.tainted());
        word.has_command_sub |= element.has_command_sub;
        word.has_process_sub |= element.has_process_sub;
    }
    word
}

fn unquote<'a>(s: &'a str, open: &str) -> &'a str {
    s.strip_prefix(open)
        .map_or(s, |t| t.strip_suffix('\'').unwrap_or(s))
}

fn parts(n: Node<'_>, src: &str, env: &TaintEnv, inspect: Inspect<'_>) -> Word {
    let mut word = Word::literal_argument("");
    let mut cursor = n.walk();
    for part in n.named_children(&mut cursor) {
        word.append(evaluate(part, src, env, inspect));
    }
    word
}

fn extract_var_name(node: Node<'_>, src: &str, raw: &str) -> String {
    let mut c = node.walk();
    for n in node.named_children(&mut c) {
        if n.kind() == "variable_name" {
            return node_text(n, src).to_owned();
        }
    }
    raw.trim_start_matches(['$', '{'])
        .chars()
        .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
        .collect()
}

enum Quoting {
    Bare,
    Double,
}

fn unescape(raw: &str, quoting: Quoting) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
        } else if let Some(next) = chars.next()
            && next != '\n'
        {
            if matches!(quoting, Quoting::Double) && !matches!(next, '"' | '\\' | '$' | '`') {
                out.push('\\');
            }
            out.push(next);
        }
    }
    out
}

fn decode_ansi_c_escapes(raw: &str) -> Option<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut bytes = raw.bytes().peekable();
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        let byte = match bytes.next()? {
            b'n' => b'\n',
            b't' => b'\t',
            b'r' => b'\r',
            b'x' => (0..2)
                .map_while(|_| bytes.next_if(u8::is_ascii_hexdigit))
                .fold(None, |a, d| {
                    Some(a.unwrap_or(0) * 16 + (d & 15) + 9 * u8::from(d > b'9'))
                })
                .unwrap_or(b'x'),
            escaped @ (b'\\' | b'\'' | b'"') => escaped,
            // Octal, Unicode and control escapes are unresolved until modeled.
            _ => return None,
        };
        if byte == 0 {
            break;
        } // Bash strings end at a NUL.
        out.push(byte);
    }
    String::from_utf8(out).ok()
}

//! Symbolic Bash words and the environment carried between statements.

use ProtectedSymbol::{Cwd, Home};
use WordKind::{Literal, Symbolic, Unknown};
use broxy_vault::{MAX_HANDLE_BYTES, is_tainted_text};
mod environment;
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
    pub taint: TaintState,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum WordKind {
    Literal(String),
    Symbolic(ProtectedSymbol),
    #[default]
    Unknown,
}

/// Literal suffix under a root whose absolute location is unavailable to the guard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ProtectedSymbol {
    Home(String),
    Cwd(String),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum TaintState {
    #[default]
    Clean,
    Tainted,
}

impl TaintState {
    fn including(self, tainted: bool) -> Self {
        if tainted { Self::Tainted } else { self }
    }
}

impl WordKind {
    pub fn from_literal(text: Option<&str>) -> Self {
        text.map_or(Self::Unknown, |s| Self::Literal(s.to_owned()))
    }

    pub fn literal(&self) -> Option<&str> {
        match self {
            Self::Literal(text) => Some(text),
            Self::Symbolic(_) | Self::Unknown => None,
        }
    }

    pub fn path_suffix(&self) -> Option<&str> {
        match self {
            Self::Literal(s) | Self::Symbolic(Home(s) | Cwd(s)) => Some(s),
            Self::Unknown => None,
        }
    }
}

impl WordValue {
    const fn new(kind: WordKind, taint: TaintState) -> Self {
        Self { kind, taint }
    }

    fn literal(text: String) -> Self {
        let taint = TaintState::Clean.including(is_tainted_text(&text));
        Self::new(Literal(text), taint)
    }

    fn implicit(name: &str) -> Self {
        let kind = match name {
            "HOME" => Symbolic(Home(String::new())),
            "PWD" => Symbolic(Cwd(String::new())),
            _ => Unknown,
        };
        Self::new(kind, TaintState::Clean)
    }

    fn join(&self, other: &Self) -> Self {
        let kind = (self.kind == other.kind).then(|| self.kind.clone());
        let taint = self.taint.including(other.taint == TaintState::Tainted);
        Self::new(kind.unwrap_or(Unknown), taint)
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
    seam: (String, String),
}

impl Word {
    pub fn literal_argument(text: &str) -> Self {
        Self {
            value: WordValue::literal(text.to_owned()),
            raw: text.to_owned(),
            ..Self::default()
        }
    }

    pub fn literal(&self) -> Option<&str> {
        self.value.kind.literal()
    }

    pub fn spelling(&self) -> &str {
        self.literal().unwrap_or(&self.raw)
    }

    pub fn tainted(&self) -> bool {
        self.value.taint == TaintState::Tainted
    }

    fn append(&mut self, part: Self) {
        self.value.taint = self.value.taint.including(part.tainted());
        self.has_command_sub |= part.has_command_sub;
        self.has_process_sub |= part.has_process_sub;
        if !self.tainted() {
            let lhs = self.value.kind.path_suffix().unwrap_or(&self.seam.1);
            let rhs = part.literal().unwrap_or(&part.seam.0);
            self.value.taint = self.value.taint.including(seam_tainted(lhs, rhs));
        }
        let fits = |a: &str, b: &str| a.len().saturating_add(b.len()) <= MAX_LITERAL_BYTES;
        match (&mut self.value.kind, part.value.kind) {
            (_, Literal(s)) if s.is_empty() => {}
            (Literal(p), x) if p.is_empty() => (self.value.kind, self.seam) = (x, part.seam),
            (Literal(b), Literal(s)) if fits(b, &s) => b.push_str(&s),
            (Symbolic(Home(b) | Cwd(b)), Literal(s))
                if (!b.is_empty() || s.starts_with('/')) && fits(b, &s) =>
            {
                b.push_str(&s)
            }
            (_, suffix) => self.degrade(suffix, part.seam),
        }
    }

    fn degrade(&mut self, suffix: WordKind, (r_head, r_tail): (String, String)) {
        let w = MAX_HANDLE_BYTES;
        let lhs = self.value.kind.path_suffix().unwrap_or(&self.seam.1);
        let rhs = suffix.literal().unwrap_or(&r_head);
        let head = match &self.value.kind {
            Literal(p) => format!("{}{}", hwin(p, w), hwin(rhs, w.saturating_sub(p.len()))),
            Symbolic(_) => String::new(),
            Unknown => std::mem::take(&mut self.seam.0),
        };
        let tail = match suffix {
            Literal(s) => format!("{}{}", twin(lhs, w.saturating_sub(s.len())), twin(&s, w)),
            Symbolic(Home(t) | Cwd(t)) => twin(&t, w).to_owned(),
            Unknown => r_tail,
        };
        (self.value.kind, self.seam) = (Unknown, (head, tail));
    }
}

fn hwin(s: &str, n: usize) -> &str {
    s.get(..s.ceil_char_boundary(s.len().min(n))).unwrap_or(s)
}

fn twin(s: &str, n: usize) -> &str {
    s.get(s.floor_char_boundary(s.len().saturating_sub(n))..)
        .unwrap_or(s)
}

fn seam_tainted(l: &str, r: &str) -> bool {
    let (a, b) = (twin(l, MAX_HANDLE_BYTES), hwin(r, MAX_HANDLE_BYTES));
    !a.is_empty() && !b.is_empty() && is_tainted_text(&format!("{a}{b}"))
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
        resolved: match word.value.kind {
            Literal(text) => Some(text),
            Symbolic(_) | Unknown => None,
        },
    }
}

pub(super) fn evaluate(node: Node<'_>, src: &str, env: &TaintEnv, inspect: Inspect<'_>) -> Word {
    let raw = node_text(node, src);
    let mut word = Word::default();
    let composite = matches!(node.kind(), "string" | "concatenation" | "heredoc_body");
    let mut kind = match node.kind() {
        "raw_string" => Literal(unquote(raw, "'").to_owned()),
        "ansi_c_string" => decode_ansi_c_escapes(unquote(raw, "$'")).map_or(Unknown, Literal),
        "string_content" => Literal(unescape(raw, Quoting::Double)),
        "simple_expansion" | "expansion" => {
            let name = extract_var_name(node, src, raw);
            word.value = env.lookup(&name);
            if node.kind() == "simple_expansion" || raw == format!("${{{name}}}") {
                word.value.kind
            } else {
                let p = parts(node, src, env, inspect);
                let indirect = raw.starts_with("${!") && env.has_any_tainted();
                word.value.taint = word.value.taint.including(p.tainted() || indirect);
                word.has_command_sub = p.has_command_sub;
                word.has_process_sub = p.has_process_sub;
                Unknown
            }
        }
        "string" | "concatenation" | "heredoc_body" => {
            word = parts(node, src, env, inspect);
            word.value.kind
        }
        "command_substitution"
        | "process_substitution"
        | "arithmetic_expansion"
        | "brace_expression"
        | "translated_string" => {
            word.has_command_sub = node.kind() == "command_substitution";
            word.has_process_sub = node.kind() == "process_substitution";
            word.value.taint = word.value.taint.including(inspect(node));
            Unknown
        }
        _ => Literal(unescape(raw, Quoting::Bare)),
    };
    let tainted = word.value.taint != TaintState::Tainted
        && (is_tainted_text(raw) || (!composite && kind.literal().is_some_and(is_tainted_text)));
    if let Some(s) = kind.path_suffix().filter(|s| s.len() > MAX_LITERAL_BYTES) {
        let w = MAX_HANDLE_BYTES;
        let h = kind.literal().map_or("", |t| hwin(t, w)).to_owned();
        (kind, word.seam) = (Unknown, (h, twin(s, w).to_owned()));
    }
    word.value = WordValue::new(kind, word.value.taint.including(tainted));
    word.raw = raw.to_owned();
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

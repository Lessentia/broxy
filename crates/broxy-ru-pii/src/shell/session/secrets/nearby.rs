use super::Label;
use zeroize::Zeroize;

const LOWER_CAP: usize = 256;

const STOPWORDS: &[&str] = &[
    "год", "года", "году", "порта", "порт", "артикул", "товара", "версии", "кодировка", "uuid",
    "хэш", "хеш", "sha", "sha256", "md5", "checksum", "digest", "commit", "коммит",
    "контрольная", "контрольной", "url", "id", "const", "let", "var", "отпечаток",
];

pub(super) struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    pub(super) const fn new() -> Self {
        Self { buf: [0_u8; N], len: 0 }
    }

    pub(super) fn push_char(&mut self, ch: char) -> Option<()> {
        let need = ch.len_utf8();
        let dst = self.buf.get_mut(self.len..self.len + need)?;
        ch.encode_utf8(dst);
        self.len += need;
        Some(())
    }

    pub(super) fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(self.buf.get(..self.len)?).ok()
    }
}

impl<const N: usize> Drop for StackBuf<N> {
    fn drop(&mut self) {
        if let Some(used) = self.buf.get_mut(..self.len) {
            used.zeroize();
        }
    }
}

pub(super) fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() }
        })
}

pub(super) fn high_entropy(value: &str) -> bool {
    // A generic authorization label also occurs in documentation and code.
    if value.len() < 16 || value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let mut counts = [0_u32; 128];
    let mut total = 0_u32;
    for byte in value.bytes().take(256) {
        let Some(count) = counts.get_mut(usize::from(byte)) else {
            return false;
        };
        *count += 1;
        total += 1;
    }
    let mut bits = 0.0;
    for count in counts.into_iter().filter(|n| *n > 0) {
        let p = f64::from(count) / f64::from(total);
        bits -= p * p.log2();
    }
    bits >= 3.5 && value.bytes().any(|b| b.is_ascii_digit())
}

fn fill_lower<'a>(buf: &'a mut StackBuf<LOWER_CAP>, src: &str) -> Option<&'a str> {
    for ch in src.chars() {
        if ch.is_ascii() {
            buf.push_char(ch.to_ascii_lowercase())?;
        } else if matches!(ch, 'а'..='я') {
            buf.push_char(ch)?;
        } else {
            for low in ch.to_lowercase() {
                buf.push_char(low)?;
            }
        }
    }
    buf.as_str()
}

pub(super) fn label(prefix: &str, value: &str) -> Option<Label> {
    let numeric = (3..=4).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit());
    if !numeric
        && (value.len() < 16
            || value.starts_with("//")
            || uuid(value)
            || value.contains('/')
            || value.contains('.')
            || !value.bytes().any(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let entropy_ok = !numeric && high_entropy(value);
    if !numeric {
        if ["sk-", "ghp_", "github_pat_", "xoxb-", "xoxp-", "glpat-"]
            .iter()
            .any(|mark| value.starts_with(mark))
            && entropy_ok
        {
            return Some(Label::Credential);
        }
        let long_alpha = value.len() >= 24 && value.bytes().any(|b| b.is_ascii_alphabetic());
        if !entropy_ok && !long_alpha {
            return None;
        }
    }
    let start = prefix.ceil_char_boundary(prefix.len().saturating_sub(144));
    let window = prefix.get(start..)?;
    let tail = window.rsplit(['.', ';', '!', '?', '\n']).next()?;
    if tail.contains("://") || tail.contains(['{', '}', '<', '>']) || tail.trim_end().ends_with('(')
    {
        return None;
    }
    let mut tail_buf = StackBuf::<LOWER_CAP>::new();
    let low = fill_lower(&mut tail_buf, tail)?;
    let (word_arr, word_count) = last_ten_words(low);
    let words = word_arr.get(..word_count)?;
    if words.iter().any(|w| STOPWORDS.contains(w)) {
        return None;
    }
    if let Some(found) = classify(words, numeric, value) {
        return Some(found);
    }
    cross_sentence(window, tail, words, numeric, value, entropy_ok)
}

fn last_ten_words(low: &str) -> ([&str; 10], usize) {
    let mut out = [""; 10];
    let mut count = 0;
    for word in low
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .rev()
        .take(10)
    {
        if let Some(slot) = out.get_mut(count) {
            *slot = word;
            count += 1;
        }
    }
    (out, count)
}

fn classify(words: &[&str], numeric: bool, value: &str) -> Option<Label> {
    if numeric {
        if words.iter().any(|s| s.chars().any(char::is_numeric)) {
            return None;
        }
        if words.iter().any(|w| matches!(*w, "cvc" | "cvv" | "cvc2" | "cvv2"))
            || (words.iter().any(|w| {
                matches!(*w, "карты" | "картой" | "карте" | "карта" | "оплаты" | "платежа")
            }) && words.iter().any(|w| {
                matches!(
                    *w,
                    "проверки"
                        | "безопасности"
                        | "обороте"
                        | "обратной"
                        | "защитный"
                        | "кодом"
                        | "стороны"
                        | "проверочный"
                        | "верификации"
                )
            }))
        {
            return Some(Label::Verification);
        }
        return None;
    }
    if words.iter().any(|w| is_credential_word(w, value.len())) {
        return Some(Label::Credential);
    }
    None
}

fn is_credential_word(word: &str, len: usize) -> bool {
    matches!(
        word,
        "ключ" | "ключа" | "ключом" | "ключи" | "токену" | "доступа" | "авторизации" | "secret"
            | "token" | "токен" | "токена" | "токеном" | "bearer" | "api" | "секрет" | "токены"
    ) || (len >= 24
        && matches!(
            word,
            "код" | "кода" | "кодом" | "подтверждения" | "активации" | "интеграции"
                | "верификации" | "сессии"
        ))
}

fn cross_sentence(
    window: &str,
    tail: &str,
    words: &[&str],
    numeric: bool,
    value: &str,
    entropy_ok: bool,
) -> Option<Label> {
    let head = window.get(..window.len().checked_sub(tail.len())?)?;
    if head.is_empty() {
        return None;
    }
    if numeric {
        let reply_shape = words.len() <= 4
            && !words.iter().any(|s| s.chars().any(char::is_numeric))
            && head.trim_end().ends_with(['?', '\n']);
        if !reply_shape {
            return None;
        }
        let mut prev_buf = StackBuf::<LOWER_CAP>::new();
        let prev = fill_lower(&mut prev_buf, head)?;
        let (prev_arr, prev_count) = last_ten_words(prev);
        let prev_words = prev_arr.get(..prev_count)?;
        if prev_words.iter().any(|w| STOPWORDS.contains(w)) {
            return None;
        }
        return prev_words
            .iter()
            .any(|w| matches!(*w, "cvc" | "cvv" | "cvc2" | "cvv2"))
            .then_some(Label::Verification);
    }
    let mixed_high_entropy = value.len() >= 24
        && entropy_ok
        && value.bytes().any(|b| b.is_ascii_uppercase())
        && value.bytes().any(|b| b.is_ascii_lowercase());
    if !mixed_high_entropy {
        return None;
    }
    let mut prev_buf = StackBuf::<LOWER_CAP>::new();
    let prev = fill_lower(&mut prev_buf, head)?;
    let (prev_arr, prev_count) = last_ten_words(prev);
    let prev_words = prev_arr.get(..prev_count)?;
    prev_words
        .iter()
        .any(|w| is_credential_word(w, value.len()))
        .then_some(Label::Credential)
}

const BASE36: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";

pub(super) fn encode_base36_label(mut idx: usize, len: usize) -> String {
    let mut out = vec![b'a'; len];
    for slot in out.iter_mut().rev() {
        *slot = BASE36.get(idx % 36).copied().unwrap_or(b'a');
        idx /= 36;
    }
    String::from_utf8(out).unwrap_or_else(|_| "a".into())
}

pub(super) fn alpha_tld(mut n: usize) -> String {
    let mut out = Vec::new();
    for _ in 0..2 {
        out.push(b'a' + u8::try_from(n % 26).unwrap_or(0));
        n /= 26;
    }
    while n > 0 {
        out.push(b'a' + u8::try_from(n % 26).unwrap_or(0));
        n /= 26;
    }
    String::from_utf8(out).unwrap_or_else(|_| "aa".into())
}

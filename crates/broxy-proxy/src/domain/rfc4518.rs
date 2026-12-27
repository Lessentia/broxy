//! Scoped ASCII-target RFC 4518 §§2.2–2.6.1 string preparation (Unicode 15.1.0).
//! Exact for matching any UTF-8 DN against Broxy's pure-ASCII leaf CNs (`[a-z0-9 .-]+`):
//! covers all 1,390 Unicode 15.1.0 NFKC+casefold-to-ASCII scalars, RFC 4518 §2.2 mapped-to-nothing
//! (`Cc`/`Cf`/formatters including `U+180E`) and mapped-to-space (`Z*`/ASCII whitespace/`U+0085`),
//! plus all 962,189 §2.4 prohibited scalars (complete Unicode 15.1.0 `Cn` unassigned, `Co` private-use,
//! non-characters, `U+0340..=U+0341`, and `U+FFFD`).
//! Non-ASCII-to-non-ASCII canonical composition (e.g. `é` vs `e`+`U+0301`) is out of scope
//! because Broxy never issues non-ASCII leaf CNs and NFKC cannot synthesize ASCII scalars.

mod expansions;
use expansions::MULTI_ASCII;

/// Contiguous linear runs `(start_cp, end_cp, ascii_base)` where `cp -> ascii_base + (cp - start_cp)`.
const LINEAR_RUNS: &[(u32, u32, u8)] = &[
    (0x1d33, 0x1d3a, b'g'),
    (0x2074, 0x2079, b'4'),
    (0x2080, 0x2089, b'0'),
    (0x2096, 0x2099, b'k'),
    (0x2119, 0x211b, b'p'),
    (0x2460, 0x2468, b'1'),
    (0x24b6, 0x24cf, b'a'),
    (0x24d0, 0x24e9, b'a'),
    (0x1d400, 0x1d419, b'a'),
    (0x1d41a, 0x1d433, b'a'),
    (0x1d434, 0x1d44d, b'a'),
    (0x1d44e, 0x1d454, b'a'),
    (0x1d456, 0x1d467, b'i'),
    (0x1d468, 0x1d481, b'a'),
    (0x1d482, 0x1d49b, b'a'),
    (0x1d4a9, 0x1d4ac, b'n'),
    (0x1d4ae, 0x1d4b5, b's'),
    (0x1d4b6, 0x1d4b9, b'a'),
    (0x1d4bd, 0x1d4c3, b'h'),
    (0x1d4c5, 0x1d4cf, b'p'),
    (0x1d4d0, 0x1d4e9, b'a'),
    (0x1d4ea, 0x1d503, b'a'),
    (0x1d507, 0x1d50a, b'd'),
    (0x1d50d, 0x1d514, b'j'),
    (0x1d516, 0x1d51c, b's'),
    (0x1d51e, 0x1d537, b'a'),
    (0x1d53b, 0x1d53e, b'd'),
    (0x1d540, 0x1d544, b'i'),
    (0x1d54a, 0x1d550, b's'),
    (0x1d552, 0x1d56b, b'a'),
    (0x1d56c, 0x1d585, b'a'),
    (0x1d586, 0x1d59f, b'a'),
    (0x1d5a0, 0x1d5b9, b'a'),
    (0x1d5ba, 0x1d5d3, b'a'),
    (0x1d5d4, 0x1d5ed, b'a'),
    (0x1d5ee, 0x1d607, b'a'),
    (0x1d608, 0x1d621, b'a'),
    (0x1d622, 0x1d63b, b'a'),
    (0x1d63c, 0x1d655, b'a'),
    (0x1d656, 0x1d66f, b'a'),
    (0x1d670, 0x1d689, b'a'),
    (0x1d68a, 0x1d6a3, b'a'),
    (0x1d7ce, 0x1d7d7, b'0'),
    (0x1d7d8, 0x1d7e1, b'0'),
    (0x1d7e2, 0x1d7eb, b'0'),
    (0x1d7ec, 0x1d7f5, b'0'),
    (0x1d7f6, 0x1d7ff, b'0'),
    (0x1f130, 0x1f149, b'a'),
    (0x1fbf0, 0x1fbf9, b'0'),
];

/// Sorted single-byte Unicode 15.1 NFKC+casefold-to-ASCII mappings.
const SINGLE_ASCII: &[(u32, u8)] = &[
    (0x00aa, b'a'),
    (0x00b2, b'2'),
    (0x00b3, b'3'),
    (0x00b9, b'1'),
    (0x00ba, b'o'),
    (0x017f, b's'),
    (0x02b0, b'h'),
    (0x02b2, b'j'),
    (0x02b3, b'r'),
    (0x02b7, b'w'),
    (0x02b8, b'y'),
    (0x02e1, b'l'),
    (0x02e2, b's'),
    (0x02e3, b'x'),
    (0x037e, b';'),
    (0x1d2c, b'a'),
    (0x1d2e, b'b'),
    (0x1d30, b'd'),
    (0x1d31, b'e'),
    (0x1d3c, b'o'),
    (0x1d3e, b'p'),
    (0x1d3f, b'r'),
    (0x1d40, b't'),
    (0x1d41, b'u'),
    (0x1d42, b'w'),
    (0x1d43, b'a'),
    (0x1d47, b'b'),
    (0x1d48, b'd'),
    (0x1d49, b'e'),
    (0x1d4d, b'g'),
    (0x1d4f, b'k'),
    (0x1d50, b'm'),
    (0x1d52, b'o'),
    (0x1d56, b'p'),
    (0x1d57, b't'),
    (0x1d58, b'u'),
    (0x1d5b, b'v'),
    (0x1d62, b'i'),
    (0x1d63, b'r'),
    (0x1d64, b'u'),
    (0x1d65, b'v'),
    (0x1d9c, b'c'),
    (0x1da0, b'f'),
    (0x1dbb, b'z'),
    (0x1fef, b'`'),
    (0x2024, b'.'),
    (0x2070, b'0'),
    (0x2071, b'i'),
    (0x207a, b'+'),
    (0x207c, b'='),
    (0x207d, b'('),
    (0x207e, b')'),
    (0x207f, b'n'),
    (0x208a, b'+'),
    (0x208c, b'='),
    (0x208d, b'('),
    (0x208e, b')'),
    (0x2090, b'a'),
    (0x2091, b'e'),
    (0x2092, b'o'),
    (0x2093, b'x'),
    (0x2095, b'h'),
    (0x209a, b'p'),
    (0x209b, b's'),
    (0x209c, b't'),
    (0x2102, b'c'),
    (0x210a, b'g'),
    (0x210b, b'h'),
    (0x210c, b'h'),
    (0x210d, b'h'),
    (0x210e, b'h'),
    (0x2110, b'i'),
    (0x2111, b'i'),
    (0x2112, b'l'),
    (0x2113, b'l'),
    (0x2115, b'n'),
    (0x211c, b'r'),
    (0x211d, b'r'),
    (0x2124, b'z'),
    (0x2128, b'z'),
    (0x212a, b'k'),
    (0x212c, b'b'),
    (0x212d, b'c'),
    (0x212f, b'e'),
    (0x2130, b'e'),
    (0x2131, b'f'),
    (0x2133, b'm'),
    (0x2134, b'o'),
    (0x2139, b'i'),
    (0x2145, b'd'),
    (0x2146, b'd'),
    (0x2147, b'e'),
    (0x2148, b'i'),
    (0x2149, b'j'),
    (0x2160, b'i'),
    (0x2164, b'v'),
    (0x2169, b'x'),
    (0x216c, b'l'),
    (0x216d, b'c'),
    (0x216e, b'd'),
    (0x216f, b'm'),
    (0x2170, b'i'),
    (0x2174, b'v'),
    (0x2179, b'x'),
    (0x217c, b'l'),
    (0x217d, b'c'),
    (0x217e, b'd'),
    (0x217f, b'm'),
    (0x24ea, b'0'),
    (0x2c7c, b'j'),
    (0x2c7d, b'v'),
    (0xa7f2, b'c'),
    (0xa7f3, b'f'),
    (0xa7f4, b'q'),
    (0xfb29, b'+'),
    (0xfe10, b','),
    (0xfe13, b':'),
    (0xfe14, b';'),
    (0xfe15, b'!'),
    (0xfe16, b'?'),
    (0xfe33, b'_'),
    (0xfe34, b'_'),
    (0xfe35, b'('),
    (0xfe36, b')'),
    (0xfe37, b'{'),
    (0xfe38, b'}'),
    (0xfe47, b'['),
    (0xfe48, b']'),
    (0xfe4d, b'_'),
    (0xfe4e, b'_'),
    (0xfe4f, b'_'),
    (0xfe50, b','),
    (0xfe52, b'.'),
    (0xfe54, b';'),
    (0xfe55, b':'),
    (0xfe56, b'?'),
    (0xfe57, b'!'),
    (0xfe59, b'('),
    (0xfe5a, b')'),
    (0xfe5b, b'{'),
    (0xfe5c, b'}'),
    (0xfe5f, b'#'),
    (0xfe60, b'&'),
    (0xfe61, b'*'),
    (0xfe62, b'+'),
    (0xfe63, b'-'),
    (0xfe64, b'<'),
    (0xfe65, b'>'),
    (0xfe66, b'='),
    (0xfe68, b'\\'),
    (0xfe69, b'$'),
    (0xfe6a, b'%'),
    (0xfe6b, b'@'),
    (0x107a5, b'q'),
    (0x1d49c, b'a'),
    (0x1d49e, b'c'),
    (0x1d49f, b'd'),
    (0x1d4a2, b'g'),
    (0x1d4a5, b'j'),
    (0x1d4a6, b'k'),
    (0x1d4bb, b'f'),
    (0x1d504, b'a'),
    (0x1d505, b'b'),
    (0x1d538, b'a'),
    (0x1d539, b'b'),
    (0x1d546, b'o'),
    (0x1f12b, b'c'),
    (0x1f12c, b'r'),
];

fn is_mapped_to_nothing(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{0008}' | '\u{000e}'..='\u{001f}' | '\u{007f}'..='\u{0084}' | '\u{0086}'..='\u{009f}'
            | '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}' | '\u{070f}'
            | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{1806}' | '\u{180b}'..='\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{fff9}'..='\u{fffc}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0001}' | '\u{e0020}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}'
    )
}

fn is_mapped_to_space(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '\u{0009}'..='\u{000d}' | '\u{0085}' | '\u{00a0}')
}

fn lookup_ascii_byte(cp: u32) -> Option<u8> {
    if (0xff01..=0xff5e).contains(&cp) {
        return u8::try_from(cp - 0xfee0)
            .ok()
            .map(|b| b.to_ascii_lowercase());
    }
    if let Ok(idx) = SINGLE_ASCII.binary_search_by_key(&cp, |&(k, _)| k) {
        return SINGLE_ASCII.get(idx).map(|&(_, b)| b);
    }
    for &(start, end, base) in LINEAR_RUNS {
        if (start..=end).contains(&cp) {
            let offset = u8::try_from(cp - start).ok()?;
            return base.checked_add(offset);
        }
    }
    None
}

/// Scoped ASCII-target RFC 4518 §§2.2–2.6.1 preparation (Unicode 15.1); returns `None` on §2.4 prohibited output.
pub(crate) fn prepare_rfc4518(s: &str) -> Option<String> {
    let mut mapped = String::with_capacity(s.len());
    let mut saw_space = false;
    for ch in s.chars() {
        if is_mapped_to_nothing(ch) {
            continue;
        }
        if super::unicode_prohibited::is_prohibited_unicode_15_1(ch) {
            return None;
        }
        if is_mapped_to_space(ch) {
            saw_space = true;
            mapped.push(' ');
            continue;
        }
        if ch.is_ascii() {
            mapped.push(ch.to_ascii_lowercase());
            continue;
        }
        let cp = u32::from(ch);
        if let Some(byte) = lookup_ascii_byte(cp) {
            mapped.push(char::from(byte));
        } else if let Ok(idx) = MULTI_ASCII.binary_search_by_key(&cp, |&(k, _)| k)
            && let Some(&(_, text)) = MULTI_ASCII.get(idx)
        {
            saw_space |= text.contains(' ');
            mapped.push_str(text);
        } else {
            mapped.extend(ch.to_lowercase());
        }
    }
    let collapsed = mapped
        .split(' ')
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    Some(if collapsed.is_empty() && saw_space {
        " ".into()
    } else {
        collapsed
    })
}

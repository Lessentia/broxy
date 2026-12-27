//! Keep escape state across reads so color and hyperlink sequences cannot split a match.
use std::borrow::Cow;

#[derive(Default)]
pub enum Ansi {
    #[default]
    Text,
    Escape,
    Csi,
    Osc,
    OscEscape,
}

impl Ansi {
    #[must_use]
    pub fn push_cow<'a>(&mut self, input: &'a str) -> Cow<'a, str> {
        if matches!(self, Self::Text) && !input.as_bytes().contains(&0x1b) {
            return Cow::Borrowed(input);
        }
        let mut out = String::with_capacity(input.len());
        for c in input.chars() {
            *self = match (&*self, c) {
                (Self::Text, '\x1b') => Self::Escape,
                (Self::Text, _) => {
                    out.push(c);
                    Self::Text
                }
                (Self::Escape, '[') => Self::Csi,
                (Self::Escape, ']') => Self::Osc,
                (Self::Escape, _) | (Self::Csi, '@'..='~') => Self::Text,
                (Self::Csi, _) => Self::Csi,
                (Self::OscEscape, '\\') | (Self::Osc | Self::OscEscape, '\x07') => Self::Text,
                (Self::Osc | Self::OscEscape, '\x1b') => Self::OscEscape,
                (Self::Osc | Self::OscEscape, _) => Self::Osc,
            };
        }
        Cow::Owned(out)
    }

    pub fn push(&mut self, input: &str) -> String {
        self.push_cow(input).into_owned()
    }
}

#[must_use]
pub fn strip_ansi(input: &str) -> String {
    Ansi::default().push(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_cow_borrows_clean_text_without_allocation() {
        let mut ansi = Ansi::default();
        for clean in ["", "plain ascii log line\n", "кириллица без ESC 12345"] {
            let out = ansi.push_cow(clean);
            assert!(matches!(out, Cow::Borrowed(_)), "expected Borrowed for {clean:?}");
            assert_eq!(out.as_ptr(), clean.as_ptr());
            assert_eq!(out, clean);
        }
    }

    #[test]
    fn push_cow_allocates_mid_escape_and_borrows_again_after_recovery() {
        let mut ansi = Ansi::default();
        let first = ansi.push_cow("pre\x1b[38;5;");
        assert!(matches!(first, Cow::Owned(_)));
        assert_eq!(first, "pre");

        // Still inside CSI even though this chunk has no ESC byte.
        let second = ansi.push_cow("196mred");
        assert!(matches!(second, Cow::Owned(_)));
        assert_eq!(second, "red");

        // Returned to Self::Text: next clean chunk must borrow zero-copy again.
        let tail = " clean tail";
        let third = ansi.push_cow(tail);
        assert!(matches!(third, Cow::Borrowed(_)));
        assert_eq!(third.as_ptr(), tail.as_ptr());
        assert_eq!(third, tail);
    }

    #[test]
    fn push_cow_matches_push_across_all_ansi_sequences_and_chunk_boundaries() {
        let samples = [
            "plain text only",
            "\x1b[31mred\x1b[0m and \x1b[1;38;5;208morange\x1b[m",
            "pre\x1b]8;;https://example.test\x1b\\link\x1b]8;;\x07post",
            "osc\x1b]title\x1bnot-st\x1b\\after\x1b7save\x1b8rest",
            "кириллица \x1b[32mзелёный\x1b[0m конец",
        ];
        for sample in samples {
            let expected = strip_ansi(sample);
            let boundaries: Vec<usize> = sample
                .char_indices()
                .map(|(i, _)| i)
                .chain(std::iter::once(sample.len()))
                .collect();

            // Every 2-way split boundary.
            for &split in &boundaries {
                let (left, right) = sample.split_at(split);
                let mut a_push = Ansi::default();
                let mut a_cow = Ansi::default();
                let got_push = a_push.push(left) + &a_push.push(right);
                let got_cow = format!("{}{}", a_cow.push_cow(left), a_cow.push_cow(right));
                assert_eq!(got_cow, got_push);
                assert_eq!(got_cow, expected);
            }

            // 1-char streaming chunks (splits every CSI/OSC/ESC transition).
            let mut a_push = Ansi::default();
            let mut a_cow = Ansi::default();
            let mut got_push = String::new();
            let mut got_cow = String::new();
            for pair in boundaries.windows(2) {
                if let [start, end] = *pair
                    && let Some(piece) = sample.get(start..end)
                {
                    got_push.push_str(&a_push.push(piece));
                    got_cow.push_str(&a_cow.push_cow(piece));
                }
            }
            assert_eq!(got_cow, got_push);
            assert_eq!(got_cow, expected);
        }
    }
}

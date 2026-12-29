//! Forward-only XML scanner shared by SEMD detection and header removal.
//! Offsets are byte positions in the original, unexpanded document.

use super::MedicalError;
use super::attr::parse_xml_name_end;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TagKind {
    Open,
    Close,
    Empty,
    Incomplete,
}

pub(super) struct Tag {
    pub start: usize,
    pub end: usize,
    pub kind: TagKind,
    name_start: usize,
    name_end: usize,
}

impl Tag {
    pub fn qualified_name<'a>(&self, xml: &'a str) -> Result<&'a str, MedicalError> {
        xml.get(self.name_start..self.name_end)
            .ok_or_else(|| MedicalError::MalformedXml("invalid tag name span".into()))
    }
}

enum Section {
    Text,
    Comment,
    Cdata,
    Instruction,
    Declaration,
    Tag,
}

impl Section {
    fn at(rest: &str) -> Self {
        if !rest.starts_with('<') {
            Self::Text
        } else if rest.starts_with("<!--") {
            Self::Comment
        } else if rest.starts_with("<![CDATA[") {
            Self::Cdata
        } else if rest.starts_with("<?") {
            Self::Instruction
        } else if rest.starts_with("<!") {
            Self::Declaration
        } else {
            Self::Tag
        }
    }
}

#[derive(Clone, Copy)]
enum Quote {
    Single,
    Double,
}

impl Quote {
    fn from_byte(byte: u8) -> Option<Self> {
        if byte == b'\'' {
            Some(Self::Single)
        } else if byte == b'"' {
            Some(Self::Double)
        } else {
            None
        }
    }

    fn delimiter(self) -> u8 {
        match self {
            Self::Single => b'\'',
            Self::Double => b'"',
        }
    }
}

#[derive(Default)]
pub(super) struct Lexer {
    pos: usize,
}

impl Lexer {
    pub fn next(&mut self, xml: &str) -> Result<Option<Tag>, MedicalError> {
        while let Some(rest) = xml.get(self.pos..).filter(|s| !s.is_empty()) {
            match Section::at(rest) {
                Section::Text => {
                    self.pos = match rest.find('<') {
                        Some(offset) => self.pos + offset,
                        None => xml.len(),
                    };
                }
                Section::Comment => self.pos += terminated(rest, 4, "-->")?,
                Section::Cdata => self.pos += terminated(rest, 9, "]]>")?,
                Section::Instruction => self.pos += terminated(rest, 2, "?>")?,
                Section::Declaration => self.pos += declaration_len(rest)?,
                Section::Tag => {
                    if let Some(tag) = self.read_tag(xml)? {
                        return Ok(Some(tag));
                    }
                }
            }
        }
        Ok(None)
    }

    fn read_tag(&mut self, xml: &str) -> Result<Option<Tag>, MedicalError> {
        let start = self.pos;
        self.pos += 1;
        let bytes = xml.as_bytes();
        let kind = if bytes.get(self.pos) == Some(&b'/') {
            self.pos += 1;
            TagKind::Close
        } else {
            TagKind::Open
        };
        let name_start = self.pos;
        let Some(name_end) = parse_xml_name_end(xml, name_start) else {
            return Ok(None);
        };
        self.pos = name_end;
        if !matches!(
            bytes.get(name_end),
            None | Some(b'>' | b'/' | b'<' | b' ' | b'\t' | b'\n' | b'\r')
        ) {
            return Ok(None);
        }
        let Some(kind) = self.finish_tag(xml, name_end, kind)? else {
            return Ok(None);
        };
        Ok(Some(Tag {
            start,
            end: self.pos,
            kind,
            name_start,
            name_end,
        }))
    }

    fn finish_tag(
        &mut self,
        xml: &str,
        name_end: usize,
        kind: TagKind,
    ) -> Result<Option<TagKind>, MedicalError> {
        let bytes = xml.as_bytes();
        let mut quoted: Option<Quote> = None;
        while let Some(&byte) = bytes.get(self.pos) {
            if byte == b'<' {
                return Err(MedicalError::MalformedXml("raw '<' in tag".into()));
            }
            if let Some(quote) = quoted {
                if byte == quote.delimiter() {
                    quoted = None;
                }
            } else if byte == b'>' {
                let end = self.pos;
                self.pos += 1;
                if kind == TagKind::Close {
                    let gap = super::span(xml, name_end, end)?;
                    return Ok(gap.bytes().all(super::attr::is_xml_ws).then_some(kind));
                }
                return Ok(Some(if bytes.get(end - 1) == Some(&b'/') {
                    TagKind::Empty
                } else {
                    TagKind::Open
                }));
            } else {
                quoted = Quote::from_byte(byte);
            }
            self.pos += 1;
        }
        Ok((kind == TagKind::Open).then_some(TagKind::Incomplete))
    }
}

fn terminated(rest: &str, prefix: usize, delimiter: &str) -> Result<usize, MedicalError> {
    let offset = rest.get(prefix..).and_then(|s| s.find(delimiter));
    offset
        .map(|n| prefix + n + delimiter.len())
        .ok_or_else(|| MedicalError::MalformedXml("unterminated XML section".into()))
}

// A DOCTYPE internal subset may contain declarations, comments, PIs and quoted
// literals with '>' or ']'. None of their contents are document element tags.
fn declaration_len(rest: &str) -> Result<usize, MedicalError> {
    let mut depth = 0usize;
    let mut pos = 2;
    while let Some(&byte) = rest.as_bytes().get(pos) {
        if byte == b'<'
            && let Some(tail) = rest.get(pos..)
        {
            if tail.starts_with("<!--") {
                pos += terminated(tail, 4, "-->")?;
                continue;
            }
            if tail.starts_with("<?") {
                pos += terminated(tail, 2, "?>")?;
                continue;
            }
        }
        if let Some(quote) = Quote::from_byte(byte) {
            let delimiter = char::from(quote.delimiter());
            let end = rest.get(pos + 1..).and_then(|s| s.find(delimiter));
            pos += end.ok_or_else(|| MedicalError::MalformedXml("unclosed literal".into()))? + 2;
            continue;
        }
        if byte == b'[' {
            depth += 1;
        } else if byte == b']' {
            depth = depth.saturating_sub(1);
        } else if byte == b'>' && depth == 0 {
            return Ok(pos + 1);
        }
        pos += 1;
    }
    Err(MedicalError::MalformedXml("unclosed declaration".into()))
}

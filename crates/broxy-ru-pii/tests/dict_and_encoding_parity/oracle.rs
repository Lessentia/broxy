use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use broxy_ru_pii::domain::detectors::context::{
    fold_lower_ru, is_left_boundary, is_right_boundary,
};
use broxy_ru_pii::domain::dictionary::morphology::{expand_org_variants, expand_person_variants};
use broxy_ru_pii::{
    Date1cMapping, DecodedInput, DecodedText, DetectedRuSpan, DetectionBasis, DictionaryEntity,
    RuEntityKind, SessionDictionary, SessionDictionaryBuilder, SourceEncoding, decode_cp1251,
    detect_binary,
};

struct OraclePatternMeta {
    kind: RuEntityKind,
    canonical_key: String,
}

/// Exact `40d33fc` baseline dictionary matcher using unconditional `fold_with_byte_map`.
pub(super) struct OracleDictionary {
    automaton: Option<AhoCorasick>,
    metas: Vec<OraclePatternMeta>,
}

impl OracleDictionary {
    fn build(
        persons: &[(RuEntityKind, &str)],
        orgs: &[&str],
        entities: &[DictionaryEntity],
    ) -> Result<(SessionDictionary, Self), Box<dyn std::error::Error>> {
        let mut builder = SessionDictionaryBuilder::new();
        let mut patterns = Vec::new();
        let mut metas = Vec::new();

        for &(kind, full_name) in persons {
            builder.add_person(kind, full_name)?;
            let key = format!("{}:{}", kind.semantic_tag(), full_name.trim());
            for variant in expand_person_variants(full_name) {
                patterns.push(variant);
                metas.push(OraclePatternMeta {
                    kind,
                    canonical_key: key.clone(),
                });
            }
        }
        for &org in orgs {
            builder.add_organization(org)?;
            let (kind, variants) = expand_org_variants(org);
            let key = format!("{}:{}", kind.semantic_tag(), org.trim());
            for variant in variants {
                patterns.push(variant);
                metas.push(OraclePatternMeta {
                    kind,
                    canonical_key: key.clone(),
                });
            }
        }
        for entity in entities {
            builder.add_entity(entity)?;
            let variants = if matches!(
                entity.kind,
                RuEntityKind::OrgOoo
                    | RuEntityKind::OrgAo
                    | RuEntityKind::OrgIp
                    | RuEntityKind::OrgOther
            ) {
                expand_org_variants(&entity.canonical).1
            } else {
                expand_person_variants(&entity.canonical)
            };
            let key = format!("{}:{}", entity.kind.semantic_tag(), entity.canonical.trim());
            for variant in variants {
                patterns.push(variant);
                metas.push(OraclePatternMeta {
                    kind: entity.kind,
                    canonical_key: key.clone(),
                });
            }
            for alias in &entity.extra_aliases {
                let folded = fold_lower_ru(alias.trim());
                if !folded.is_empty() {
                    patterns.push(folded);
                    metas.push(OraclePatternMeta {
                        kind: entity.kind,
                        canonical_key: key.clone(),
                    });
                }
            }
        }

        let automaton = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&patterns)?,
            )
        };
        Ok((builder.build()?, Self { automaton, metas }))
    }

    pub(super) fn find_matches(&self, text: &str) -> Vec<DetectedRuSpan> {
        let Some(ac) = &self.automaton else {
            return Vec::new();
        };
        let (folded, byte_map) = oracle_fold_with_byte_map(text);
        let mut out = Vec::new();
        for mat in ac.find_iter(&folded) {
            let (Some(&orig_start), Some(&orig_end)) =
                (byte_map.get(mat.start()), byte_map.get(mat.end()))
            else {
                continue;
            };
            if !is_left_boundary(text, orig_start) || !is_right_boundary(text, orig_end) {
                continue;
            }
            if let Some(meta) = self.metas.get(mat.pattern().as_usize()) {
                out.push(DetectedRuSpan {
                    start: orig_start,
                    end: orig_end,
                    kind: meta.kind,
                    basis: DetectionBasis::SessionDictionary,
                    canonical_key: Some(meta.canonical_key.clone()),
                });
            }
        }
        out
    }
}

fn oracle_fold_with_byte_map(text: &str) -> (String, Vec<usize>) {
    let mut folded = String::with_capacity(text.len());
    let mut map = Vec::with_capacity(text.len() + 1);
    for (orig_idx, ch) in text.char_indices() {
        for lower in ch.to_lowercase() {
            let mapped_ch = if lower == 'ё' { 'е' } else { lower };
            let start_len = folded.len();
            folded.push(mapped_ch);
            for _ in start_len..folded.len() {
                map.push(orig_idx);
            }
        }
    }
    map.push(text.len());
    (folded, map)
}

/// Exact `40d33fc` baseline byte-by-byte 1C +2000-year date normalizer.
pub(super) fn oracle_normalize_1c_dates(input: &str) -> (String, Vec<Date1cMapping>) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut mappings = Vec::new();
    let mut cursor = 0usize;
    let mut i = 0usize;

    while i + 10 <= bytes.len() {
        if let Some(rewritten) = oracle_parse_plus2000_date(bytes, i) {
            if let Some(prefix) = input.get(cursor..i) {
                out.push_str(prefix);
            }
            let original = input.get(i..i + 10).unwrap_or_default().to_owned();
            mappings.push(Date1cMapping {
                original,
                normalized: rewritten.clone(),
                byte_start: i,
                byte_end: i + 10,
            });
            out.push_str(&rewritten);
            cursor = i + 10;
            i += 10;
        } else {
            i += 1;
        }
    }
    if let Some(tail) = input.get(cursor..) {
        out.push_str(tail);
    }
    (out, mappings)
}

fn oracle_parse_plus2000_date(bytes: &[u8], start: usize) -> Option<String> {
    if start > 0 && bytes.get(start - 1).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    if bytes.get(start + 10).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let slice = bytes.get(start..start + 10)?;
    if slice.get(4) != Some(&b'-') || slice.get(7) != Some(&b'-') {
        return None;
    }
    let year = oracle_parse_digits(slice.get(0..4)?)?;
    let month = oracle_parse_digits(slice.get(5..7)?)?;
    let day = oracle_parse_digits(slice.get(8..10)?)?;
    if !(3900..=4100).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let fixed_year = year - 2000;
    Some(format!("{fixed_year:04}-{month:02}-{day:02}"))
}

fn oracle_parse_digits(slice: &[u8]) -> Option<u32> {
    let mut val = 0u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + u32::from(b - b'0');
    }
    Some(val)
}

pub(super) fn oracle_decode_bytes(bytes: &[u8]) -> DecodedInput {
    if let Some(kind) = detect_binary(bytes) {
        return DecodedInput::BinaryBlocked(kind);
    }
    let (raw_text, source_encoding) = match std::str::from_utf8(bytes) {
        Ok(valid) => (valid.to_owned(), SourceEncoding::Utf8),
        Err(_) => (decode_cp1251(bytes), SourceEncoding::Windows1251),
    };
    let is_client_bank =
        raw_text.starts_with("1CClientBankExchange") || raw_text.contains("\n1CClientBankExchange");
    let (text, dates_1c) = oracle_normalize_1c_dates(&raw_text);
    DecodedInput::Text(DecodedText {
        text,
        source_encoding,
        is_client_bank,
        dates_1c,
    })
}

fn build_fixture() -> Result<(SessionDictionary, OracleDictionary), Box<dyn std::error::Error>> {
    let entities = [DictionaryEntity {
        kind: RuEntityKind::PersonName,
        canonical: "Ковалёв Артём".to_owned(),
        extra_aliases: vec![
            "kelvin".to_owned(),
            "straße".to_owned(),
            "ſmith".to_owned(),
            "i".to_owned(),
        ],
    }];
    OracleDictionary::build(
        &[
            (RuEntityKind::EmployeeName, "Фёдоров Пётр Семёнович"),
            (RuEntityKind::PatientName, "Иванова Анна Сергеевна"),
        ],
        &["ООО «Северный Вектор»", "ИП Смирнов Дмитрий"],
        &entities,
    )
}

pub(super) fn shared_fixture()
-> Result<&'static (SessionDictionary, OracleDictionary), Box<dyn std::error::Error>> {
    static FIXTURE: OnceLock<Result<(SessionDictionary, OracleDictionary), String>> =
        OnceLock::new();
    match FIXTURE.get_or_init(|| build_fixture().map_err(|e| e.to_string())) {
        Ok(pair) => Ok(pair),
        Err(msg) => Err(msg.clone().into()),
    }
}

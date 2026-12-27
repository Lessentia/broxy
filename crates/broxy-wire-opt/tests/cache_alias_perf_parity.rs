//! Byte-for-byte parity tests comparing optimized `AppendOnlyAliaser` against the `40d33fc` reference.

use std::collections::HashMap;

use broxy_vault::{HANDLE_PREFIX, HANDLE_SUFFIX, RefHandle, RefKind, compact_handles, iter_handles};
use broxy_wire_opt::{AliasKind, AppendOnlyAliaser, CanonicalRef, MicroToken, WireOptError};
use proptest::prelude::*;

/// Verbatim reference implementation of `AppendOnlyAliaser` from baseline commit `40d33fcb1d21`.
#[derive(Default)]
struct RefAliaser40d33fc {
    next_id: [u32; 6],
    by_canonical: HashMap<String, MicroToken>,
    by_token: HashMap<String, String>,
    ledger: Vec<(String, String, u32)>,
}

const fn ref_slot(kind: AliasKind) -> usize {
    match kind {
        AliasKind::Company => 0, AliasKind::Proprietor => 1, AliasKind::Person => 2,
        AliasKind::Patient => 3, AliasKind::BankAccount => 4, AliasKind::Hash => 5,
    }
}

fn ref_canonicalize_40d33fc(handle: &RefHandle) -> Result<RefHandle, WireOptError> {
    Ok(RefHandle::parse(&raw_handle(&handle.lookup_key()))?)
}

fn ref_push_escaped_at_40d33fc(out: &mut String, segment: &str) {
    for ch in segment.chars() {
        if ch == '@' { out.push_str("@@"); } else { out.push(ch); }
    }
}

impl RefAliaser40d33fc {
    fn assign_handle(
        &mut self,
        kind: AliasKind,
        canonical: &RefHandle,
        turn: u32,
    ) -> Result<(MicroToken, bool), WireOptError> {
        let key = canonical.lookup_key();
        if let Some(existing) = self.by_canonical.get(&key) {
            if existing.kind() != kind {
                return Err(WireOptError::KindConflict {
                    lookup_key: key,
                    existing_prefix: existing.kind().prefix(),
                    requested_prefix: kind.prefix(),
                });
            }
            return Ok((existing.clone(), false));
        }
        let counter = self
            .next_id
            .get_mut(ref_slot(kind))
            .ok_or_else(|| WireOptError::CounterExhausted(kind.prefix()))?;
        let next = counter.checked_add(1).ok_or_else(|| WireOptError::CounterExhausted(kind.prefix()))?;
        *counter = next;
        let token = MicroToken::new(kind, next)?;
        self.by_canonical.insert(key, token.clone());
        self.by_token.insert(token.as_str().to_owned(), canonical.as_str().to_owned());
        self.ledger.push((token.as_str().to_owned(), canonical.as_str().to_owned(), turn));
        Ok((token, true))
    }

    fn encode_text(
        &mut self,
        text: &str,
        kind_for: impl Fn(&RefHandle) -> AliasKind,
        turn: u32,
    ) -> Result<String, WireOptError> {
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for span in iter_handles(text) {
            if let Some(gap) = text.get(cursor..span.start) { ref_push_escaped_at_40d33fc(&mut out, gap); }
            let followed_by_digit =
                text.get(span.end..).and_then(|s| s.as_bytes().first()).is_some_and(u8::is_ascii_digit);
            let canonical = ref_canonicalize_40d33fc(&span.handle)?;
            if followed_by_digit {
                out.push_str(canonical.as_str());
            } else {
                let (token, _) = self.assign_handle(kind_for(&span.handle), &canonical, turn)?;
                out.push_str(token.as_str());
            }
            cursor = span.end;
        }
        if let Some(tail) = text.get(cursor..) { ref_push_escaped_at_40d33fc(&mut out, tail); }
        Ok(out)
    }

    fn decode_text(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes.get(i) != Some(&b'@') {
                let ch_len = text.get(i..).and_then(|s| s.chars().next()).map_or(1, char::len_utf8);
                if let Some(s) = text.get(i..i + ch_len) { out.push_str(s); }
                i += ch_len;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'@') {
                out.push('@');
                i += 2;
                continue;
            }
            if let Some((consumed, replacement)) = self.try_decode_alias(text, i) {
                out.push_str(replacement);
                i += consumed;
                continue;
            }
            out.push('@');
            i += 1;
        }
        out
    }

    fn try_decode_alias<'a>(&'a self, text: &str, start: usize) -> Option<(usize, &'a str)> {
        let rest = text.get(start + 1..)?;
        let prefix = rest.chars().next()?;
        AliasKind::from_prefix(prefix)?;
        let after_prefix = rest.get(prefix.len_utf8()..)?;
        let digit_len = after_prefix.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len == 0 { return None; }
        let total = 1 + prefix.len_utf8() + digit_len;
        let candidate = text.get(start..start + total)?;
        let canonical = self.by_token.get(candidate)?;
        Some((total, canonical.as_str()))
    }
}

fn classify_ref(handle: &RefHandle) -> AliasKind {
    match handle.kind() {
        RefKind::Sha256 | RefKind::Hash | RefKind::Uuid => AliasKind::Hash,
        RefKind::Env => AliasKind::Proprietor,
        RefKind::Pii => AliasKind::Person,
        RefKind::Patient => AliasKind::Patient,
        RefKind::Account => AliasKind::BankAccount,
        RefKind::Org | RefKind::Secret | RefKind::Pem | RefKind::Jwt | RefKind::Log => {
            AliasKind::Company
        }
    }
}

fn raw_handle(body: &str) -> String {
    format!("{HANDLE_PREFIX}{body}{HANDLE_SUFFIX}")
}

fn canon_str(kind: RefKind, hex_id: &str) -> String {
    raw_handle(&format!("{}_{hex_id}", kind.tag()))
}

fn passport_str(kind: RefKind, hex_id: &str, preview: &[u8]) -> String {
    RefHandle::build(kind, hex_id, preview).expect("valid passport handle").as_str().to_owned()
}

fn ledger_snapshot(aliaser: &AppendOnlyAliaser) -> Vec<(String, String, u32)> {
    aliaser.ledger().iter().map(|b| (b.token.as_str().to_owned(), b.target.as_str().to_owned(), b.turn_assigned)).collect()
}

fn assert_turns_parity(turns: &[String]) -> (AppendOnlyAliaser, RefAliaser40d33fc) {
    let mut actual = AppendOnlyAliaser::new();
    let mut reference = RefAliaser40d33fc::default();
    for (idx, text) in turns.iter().enumerate() {
        let turn = u32::try_from(idx + 1).expect("turn fits in u32");
        let got_enc = actual.encode_text(text, classify_ref, turn).expect("actual encode");
        let exp_enc = reference.encode_text(text, classify_ref, turn).expect("ref encode");
        assert_eq!(got_enc, exp_enc, "encoded mismatch on turn {turn}");
        let got_dec = actual.decode_text(&got_enc);
        let exp_dec = reference.decode_text(&exp_enc);
        assert_eq!(got_dec, exp_dec, "decoded mismatch on turn {turn}");
        assert_eq!(got_dec, compact_handles(text.clone(), |_| {}), "round-trip mismatch");
        assert_eq!(ledger_snapshot(&actual), reference.ledger, "ledger mismatch on turn {turn}");
    }
    (actual, reference)
}

fn sample_handles() -> [String; 10] {
    let sha_bytes = b"d7b9209a1725087d5e3840c4b16f92a3c8d4e1f05a7b2c3d4e5f6a7b8c9d0e12";
    [
        canon_str(RefKind::Org, "a101b202"),
        canon_str(RefKind::Env, "b202c303"),
        canon_str(RefKind::Pii, "c303d404"),
        canon_str(RefKind::Patient, "d404e505"),
        canon_str(RefKind::Account, "e505f606"),
        passport_str(RefKind::Sha256, "d7b9209a1725", sha_bytes),
        passport_str(RefKind::Sha256, "d7b9209a1725", b"short"),
        canon_str(RefKind::Sha256, "d7b9209a1725"),
        passport_str(RefKind::Hash, "a4c18f029b73", b"a4c18f029b7311223344556677889900aabbccdd"),
        passport_str(RefKind::Uuid, "550e8400e29b", b"550e8400-e29b-41d4-a716-446655440000"),
    ]
}

fn encode_atoms() -> Vec<String> {
    let mut atoms = sample_handles().to_vec();
    for s in [
        "@", "@@", "@@@", "@O1", "@P1", "@H1", "@X99", "user@O1.ru", "/srv/@P1/файл",
        "привет", "🔥", "0", "9",
    ] {
        atoms.push(s.to_owned());
    }
    atoms.extend([raw_handle("env_a101@bad"), raw_handle("bad_1234")]);
    atoms
}

fn decode_atoms() -> Vec<String> {
    [
        "", "@", "@@", "@@@", "@@@@", "@O", "@O0", "@O1", "@I1", "@P1", "@M1", "@A1",
        "@H1", "@H2", "@H3", "@O10", "@O01", "@O99", "@X99", "@@O1", "@@@O1",
        "user@O1.ru", "/var/@P1/log", "привет@O1мир", "тест@Привет", "🔥@H1🚀", "🔥@🔥",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect()
}

#[test]
fn table_encode_decode_and_escape_parity_covers_all_edge_cases() {
    let [org, env, pii, pat, acct, sha_full, sha_len, sha_canon, hash_pass, uuid_pass] =
        sample_handles();
    let turns = vec![
        String::new(),
        "Обычный русский текст и ASCII без собаки 12345 🚀".to_owned(),
        "@ @@ @@@ @@@@ trailing@ a@b@c@ привет@мир@🔥".to_owned(),
        format!("ООО {org} ИП {env} ФизЛицо {pii} Пациент {pat} Счет {acct} SHA {sha_full}"),
        format!("Повтор кэш-хит: {org} {pii} {sha_len} {sha_canon} {hash_pass} {uuid_pass}"),
        format!("Кириллица{org}рядом{pii}и{sha_full}плюс user@O1.ru /opt/@P1/log @X99 @O1 @H1"),
        format!("Цифра после хендла: {org}0 и паспорт: {sha_full}7 и битый {}", raw_handle("env_a101@x")),
    ];
    let (mut actual, reference) = assert_turns_parity(&turns);
    for seg in ["", "plain ascii", "русский без собаки", "@", "@@", "@@@", "a@b@c@", "🔥@🚀"] {
        let mut expected_escaped = String::new();
        ref_push_escaped_at_40d33fc(&mut expected_escaped, seg);
        assert_eq!(actual.encode_text(seg, classify_ref, 9).expect("enc"), expected_escaped);
    }
    for case in [
        "", "без собаки вообще", "@", "@@", "@@@", "@@@@", "trailing@",
        "@O1@I1@P1@M1@A1@H1@H2@H3", "кириллица@O1кириллица@P1конец@H1",
        "user@O1.ru /srv/@P1/файл @@O1 @@@O1 @O10 @O01 @O99 @X99 @O @Привет 🔥@H1🚀",
    ] {
        assert_eq!(actual.decode_text(case), reference.decode_text(case), "decode mismatch: {case}");
    }
}

#[test]
fn cache_hit_assign_lookup_and_validation_parity() {
    let [org, _, _, _, _, sha_full, sha_len, sha_canon, hash_pass, uuid_pass] = sample_handles();
    for raw in [&org, &sha_full, &sha_len, &sha_canon, &hash_pass, &uuid_pass] {
        let parsed = RefHandle::parse(raw).expect("valid raw handle");
        let expected = ref_canonicalize_40d33fc(&parsed).expect("ref canon");
        assert_eq!(CanonicalRef::from_handle(&parsed).expect("from_handle").as_str(), expected.as_str());
        assert_eq!(CanonicalRef::parse(raw).expect("parse").as_str(), expected.as_str());
    }
    let mut bad_handles: Vec<String> = [
        "env_a101|len=4", "pii_c303|len=4", "sha_d7b9209a1725|bad!meta",
        "sha_d7b9209a1725|", "bad_a1b2", "env_ZZZZ", "env_a1b",
    ]
    .into_iter()
    .map(raw_handle)
    .collect();
    bad_handles.push(format!("{}extra", raw_handle("env_a101")));
    bad_handles.push(raw_handle(&format!("sha_d7b9209a1725|len={}", "9".repeat(80))));
    for bad in &bad_handles {
        assert!(CanonicalRef::parse(bad).is_err(), "must reject invalid handle: {bad}");
    }
    let mut actual = AppendOnlyAliaser::new();
    let mut reference = RefAliaser40d33fc::default();
    let sha_ref = CanonicalRef::parse(&sha_full).expect("sha canon");
    let sha_raw_ref = RefHandle::parse(&sha_canon).expect("sha raw");
    let (tok1, new1) = actual.assign(AliasKind::Hash, &sha_ref, 1).expect("first assign");
    let (tok2, new2) = actual.assign(AliasKind::Hash, &sha_ref, 2).expect("hit assign");
    let (ref1, r_new1) = reference.assign_handle(AliasKind::Hash, &sha_raw_ref, 1).expect("r1");
    let (ref2, r_new2) = reference.assign_handle(AliasKind::Hash, &sha_raw_ref, 2).expect("r2");
    assert!(new1 && !new2);
    assert_eq!((&tok1, new1), (&ref1, r_new1));
    assert_eq!((&tok2, new2), (&ref2, r_new2));
    assert_eq!(actual.lookup_token(&sha_ref), Some(&tok1));
    assert_eq!(actual.resolve(&tok1), Some(&sha_ref));
    let err_assign = actual.assign(AliasKind::Company, &sha_ref, 3);
    assert_eq!(err_assign, reference.assign_handle(AliasKind::Company, &sha_raw_ref, 3));
    assert!(matches!(err_assign, Err(WireOptError::KindConflict { .. })));
    let err_enc = actual.encode_text(&sha_full, |_| AliasKind::Person, 4);
    assert_eq!(err_enc, reference.encode_text(&sha_full, |_| AliasKind::Person, 4));
    assert!(matches!(err_enc, Err(WireOptError::KindConflict { .. })));
}

#[test]
fn large_100kib_prompt_encode_decode_parity() {
    let [org, env, pii, pat, acct, sha_full, sha_len, sha_canon, hash_pass, uuid_pass] =
        sample_handles();
    let row = format!(
        "Сверка {org} {env} {pii} {pat} {acct} sha={sha_full} alt={sha_len} canon={sha_canon} \
         hash={hash_pass} uuid={uuid_pass} mail=user@O1.ru path=/srv/@P1/out inert=@X99 \
         escaped=@@ adj={org}0 pad={sha_full}9\n"
    );
    let mut turn1 = String::with_capacity(110 * 1024);
    while turn1.len() < 102 * 1024 {
        turn1.push_str(&row);
    }
    let mut turn2 = turn1.clone();
    turn2.push_str("хвост с собакой в конце @");
    assert!(turn1.len() >= 100 * 1024 && turn2.len() >= 100 * 1024);
    assert_turns_parity(&[turn1, turn2]);
}

proptest! {
    #[test]
    fn prop_encode_decode_matches_40d33fc_reference(
        turns in proptest::collection::vec(
            proptest::collection::vec(
                prop_oneof!["[a-zA-Zа-яА-ЯёЁ0-9@_{}:,\\-\\./ \n]{0,16}", proptest::sample::select(encode_atoms())],
                0..16,
            ),
            1..4,
        )
    ) {
        let mut actual = AppendOnlyAliaser::new();
        let mut reference = RefAliaser40d33fc::default();
        for (idx, parts) in turns.iter().enumerate() {
            let text = parts.concat();
            let turn = u32::try_from(idx + 1).expect("turn fits in u32");
            let got_enc = actual.encode_text(&text, classify_ref, turn).expect("actual encode");
            let exp_enc = reference.encode_text(&text, classify_ref, turn).expect("ref encode");
            prop_assert_eq!(&got_enc, &exp_enc);
            let got_dec = actual.decode_text(&got_enc);
            prop_assert_eq!(&got_dec, &reference.decode_text(&exp_enc));
            prop_assert_eq!(got_dec, compact_handles(text, |_| {}));
            prop_assert_eq!(&ledger_snapshot(&actual), &reference.ledger);
        }
    }

    #[test]
    fn prop_untrusted_decode_matches_40d33fc_reference(
        parts in proptest::collection::vec(
            prop_oneof!["[a-zA-Zа-яА-ЯёЁ0-9@._/\\- ]{0,16}", proptest::sample::select(decode_atoms())],
            0..24,
        )
    ) {
        let (actual, reference) = assert_turns_parity(&[sample_handles().join(" ")]);
        let untrusted = parts.concat();
        prop_assert_eq!(actual.decode_text(&untrusted), reference.decode_text(&untrusted));
    }
}

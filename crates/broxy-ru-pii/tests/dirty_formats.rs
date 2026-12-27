//! Integration tests for consolidated real-world ugly Russian formats in `broxy-ru-pii`:
//! `windows-1251` ClientBank, `+2000` 1C PostgreSQL dates, Cyrillic/Latin homoglyphs,
//! zero-width evasion, and fail-closed binary magic detection (PDF/DICOM/PNG/ZIP-Office).

use broxy_ru_pii::{
    AuditDay, BinaryKind, RawBytesOutcome, RuEntityKind, RuPiiSession, SessionDictionary,
    SessionDictionaryBuilder, SourceEncoding, scan_ru_pii,
};
use broxy_vault::{Vault, VaultConfig};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample_session() -> Result<RuPiiSession, Box<dyn std::error::Error>> {
    let vault = Vault::new(VaultConfig::default())?;
    let mut builder = SessionDictionaryBuilder::new();
    builder.add_person(RuEntityKind::EmployeeName, "Иванов Иван Иванович")?;
    builder.add_organization("ООО «Вектор-Сервис»")?;
    Ok(RuPiiSession::new(vault, builder.build()?))
}

#[test]
fn binary_magic_headers_fail_closed() -> TestResult {
    let mut session = sample_session()?;
    let day = AuditDay::from_ymd(2026, 12, 19)?;

    let mut dicom = vec![0u8; 140];
    dicom
        .get_mut(128..132)
        .ok_or("short DICOM header")?
        .copy_from_slice(b"DICM");

    let traps: &[(&[u8], BinaryKind)] = &[
        (b"%PDF-1.7\n%synthetic\n", BinaryKind::Pdf),
        (&dicom, BinaryKind::Dicom),
        (b"\x89PNG\r\n\x1a\n\x00\x00", BinaryKind::Png),
        (b"\xFF\xD8\xFF\xE0JFIF", BinaryKind::Jpeg),
        (b"PK\x03\x04\x14\x00", BinaryKind::ZipOffice),
    ];

    for &(payload, expected) in traps {
        let outcome = session.pseudonymize_raw_bytes(payload, 100, day)?;
        assert_eq!(outcome, RawBytesOutcome::BinaryBlocked(expected));
    }
    Ok(())
}

#[test]
fn cp1251_client_bank_and_plus2000_1c_dates_pseudonymized() -> TestResult {
    let mut session = sample_session()?;
    let day = AuditDay::from_ymd(2026, 12, 19)?;

    // "1CClientBankExchange\nПлательщикИНН=7707083893\nИванову 4026-03-14" in genuine cp1251 bytes.
    let mut cp1251 = Vec::new();
    cp1251.extend_from_slice(b"1CClientBankExchange\n");
    cp1251.extend_from_slice(&[
        0xCF, 0xEB, 0xE0, 0xF2, 0xE5, 0xEB, 0xFC, 0xF9, 0xE8, 0xEA, 0xC8, 0xCD, 0xCD, b'=',
    ]);
    cp1251.extend_from_slice(b"7707083893\n");
    cp1251.extend_from_slice(&[0xC8, 0xE2, 0xE0, 0xED, 0xEE, 0xE2, 0xF3, b' ']);
    cp1251.extend_from_slice(b"4026-03-14");

    let outcome = session.pseudonymize_raw_bytes(&cp1251, 200, day)?;
    let RawBytesOutcome::Pseudonymized { decoded, output } = outcome else {
        return Err("expected text pseudonymization".into());
    };
    assert_eq!(decoded.source_encoding, SourceEncoding::Windows1251);
    assert!(decoded.is_client_bank);
    assert_eq!(decoded.dates_1c.len(), 1);
    assert_eq!(
        decoded
            .dates_1c
            .first()
            .ok_or("missing 1C date")?
            .normalized,
        "2026-03-14"
    );
    assert!(output.text.contains("2026-03-14"));
    assert!(!output.text.contains("7707083893"));
    assert!(!output.text.contains("Иванову"));
    assert!(output.replacements >= 2);
    Ok(())
}

#[test]
fn homoglyphs_and_zero_width_evasions_are_caught_on_exact_spans() -> TestResult {
    let mut session = sample_session()?;
    let day = AuditDay::from_ymd(2026, 12, 19)?;

    // Latin 'a', 'o', 'B', 'C' confusables inside Cyrillic + ZWSP inside valid INN-10.
    let obfuscated = "Оплата Ивaнoву по ИНН 7707\u{200B}083893 и ООО Bектop-Cервис без НДС";
    let res = session.pseudonymize_for_cloud(obfuscated, 300, day)?;

    assert!(
        !res.text.contains("Ивaнoву"),
        "homoglyph FIO leaked: {}",
        res.text
    );
    assert!(!res.text.contains("7707"), "ZWSP INN leaked: {}", res.text);
    assert!(
        !res.text.contains("Bектop"),
        "homoglyph org leaked: {}",
        res.text
    );
    assert!(res.text.contains("НДС"), "accounting term must survive");
    assert!(res.replacements >= 3);
    Ok(())
}

#[test]
fn lossless_positive_matrix_for_all_20_rules_pairs_phones_military_confusable_and_spoken()
-> TestResult {
    let cases: &[(&str, &str, RuEntityKind)] = &[
        // Rule 0: данные паспорта / реквизиты паспорта / паспортные данные
        (
            "Данные паспорта: серия 4509, номер 123456.",
            "серия 4509, номер 123456",
            RuEntityKind::PassportRf,
        ),
        (
            "Паспортные данные серия 4509 номер 123456.",
            "серия 4509 номер 123456",
            RuEntityKind::PassportRf,
        ),
        // Rule 1: паспорт / пасп. / документ / загранпаспорт / загранпасп.
        (
            "Загранпаспорт 75-12-654321 выдан.",
            "75-12-654321",
            RuEntityKind::PassportRf,
        ),
        (
            "Загранпасп. 75 12 654321.",
            "75 12 654321",
            RuEntityKind::PassportRf,
        ),
        (
            "Документ 45 09 123456.",
            "45 09 123456",
            RuEntityKind::PassportRf,
        ),
        // Rule 2: в/у, в / у, в у, ву, права, водительское удостоверение, вод. уд.
        (
            "В/у 77 АБ 123456.",
            "77 АБ 123456",
            RuEntityKind::IdentityDocument,
        ),
        (
            "в / у 77-АБ-123456.",
            "77-АБ-123456",
            RuEntityKind::IdentityDocument,
        ),
        (
            "В у 77 12 123456.",
            "77 12 123456",
            RuEntityKind::IdentityDocument,
        ),
        (
            "ВУ 77-АБ-654321.",
            "77-АБ-654321",
            RuEntityKind::IdentityDocument,
        ),
        (
            "Права 77-АБ-654321.",
            "77-АБ-654321",
            RuEntityKind::IdentityDocument,
        ),
        (
            "Водительское удостоверение 77 АБ 123456.",
            "77 АБ 123456",
            RuEntityKind::IdentityDocument,
        ),
        (
            "Вод. уд. 77 АБ 123456.",
            "77 АБ 123456",
            RuEntityKind::IdentityDocument,
        ),
        (
            "Вод\tудостоверение 77 АБ 123456.",
            "77 АБ 123456",
            RuEntityKind::IdentityDocument,
        ),
        // Rule 3: военный билет / военник / в/б / в / б / билет
        (
            "Военник АБ-12-34567.",
            "АБ-12-34567",
            RuEntityKind::IdentityDocument,
        ),
        (
            "В/б АБ-12-34567.",
            "АБ-12-34567",
            RuEntityKind::IdentityDocument,
        ),
        (
            "В / б АБ 12 34567.",
            "АБ 12 34567",
            RuEntityKind::IdentityDocument,
        ),
        (
            "Билет АБ-12-34567.",
            "АБ-12-34567",
            RuEntityKind::IdentityDocument,
        ),
        // Rule 4: свидетельство о рождении / свид. о рожд. / св-во о рожд. (incl. tab whitespace)
        (
            "Свидетельство о рождении: IV-АБ 123456.",
            "IV-АБ 123456",
            RuEntityKind::IdentityDocument,
        ),
        (
            "Св-во\tо\tрождении: II-МЮ 654321.",
            "II-МЮ 654321",
            RuEntityKind::IdentityDocument,
        ),
        // Rule 5: омс / OMS (pure ASCII) / полис / енп
        (
            "OMS 0000 1111 2222 3333.",
            "0000 1111 2222 3333",
            RuEntityKind::OmsPolicy,
        ),
        (
            "Полис 0000-1111-2222-3333.",
            "0000-1111-2222-3333",
            RuEntityKind::OmsPolicy,
        ),
        (
            "ЕНП 0000111122223333.",
            "0000111122223333",
            RuEntityKind::OmsPolicy,
        ),
        // Rule 6 & Rule 7: паспорт ... серия / паспорт ... номер
        (
            "Паспорт гражданина РФ серия 4509.",
            "4509",
            RuEntityKind::PassportRf,
        ),
        (
            "Паспорт гражданина РФ номер 123456.",
            "123456",
            RuEntityKind::PassportRf,
        ),
        // Rule 8: ИНН с разделителями
        (
            "ИНН 12аб34вг567де890жз12.",
            "12аб34вг567де890жз12",
            RuEntityKind::InnPerson,
        ),
        // Rule 9: дата рождения / родился / д.р. / др / день рождения / born / DOB (pure ASCII)
        (
            "Дата рождения 14.05.1991.",
            "14.05.1991",
            RuEntityKind::BirthDate,
        ),
        ("Родилась 1992-07-19.", "1992-07-19", RuEntityKind::BirthDate),
        ("Д.р. 01.02.1988.", "01.02.1988", RuEntityKind::BirthDate),
        ("Д. р. 01.02.1988.", "01.02.1988", RuEntityKind::BirthDate),
        ("ДР 01.02.1988.", "01.02.1988", RuEntityKind::BirthDate),
        (
            "День рождения 03.04.1995.",
            "03.04.1995",
            RuEntityKind::BirthDate,
        ),
        ("born 1990-01-15", "1990-01-15", RuEntityKind::BirthDate),
        ("DOB: 1985-11-20", "1985-11-20", RuEntityKind::BirthDate),
        // Rule 10: р/с, р / с, расчётный счёт (ё), счёт получателя (ё)
        (
            "Р/с 40702 810 0 0000 1234567.",
            "40702 810 0 0000 1234567",
            RuEntityKind::BankAccountSettlement,
        ),
        (
            "Р / с 40702 810 0 0000 1234567.",
            "40702 810 0 0000 1234567",
            RuEntityKind::BankAccountSettlement,
        ),
        (
            "Расчётный счёт 40702 810 0 0000 1234567.",
            "40702 810 0 0000 1234567",
            RuEntityKind::BankAccountSettlement,
        ),
        (
            "Счёт получателя 40702 810 0 0000 1234567.",
            "40702 810 0 0000 1234567",
            RuEntityKind::BankAccountSettlement,
        ),
        // Rule 11: passport (pure ASCII) + long-s Unicode (?i) folding (`ſ -> s`),
        // hyphenated series `45-09` isolates Rule 11 from `context::scan_passports`.
        ("PASSPORT: 45-09 123456", "45-09 123456", RuEntityKind::PassportRf),
        (
            "paſsport: 45-09 123456",
            "45-09 123456",
            RuEntityKind::PassportRf,
        ),
        // Rule 12 & Rule 13: серия паспорта / номер паспорта
        ("Серия паспорта 4509.", "4509", RuEntityKind::PassportRf),
        ("Номер паспорта 123456.", "123456", RuEntityKind::PassportRf),
        // Rule 14: phones (212-prefixed / compact isolates Rule 14 from FORMATTED_PHONES)
        ("WhatsApp 212 555 01 99", "212 555 01 99", RuEntityKind::PhoneRf),
        (
            "TELEGRAM: 212 555 01 99",
            "212 555 01 99",
            RuEntityKind::PhoneRf,
        ),
        ("SMS 2125550199", "2125550199", RuEntityKind::PhoneRf),
        ("ſms 2125550199", "2125550199", RuEntityKind::PhoneRf),
        (
            "Для связи 2125550199.",
            "2125550199",
            RuEntityKind::PhoneRf,
        ),
        (
            "Тел. 2125550199.",
            "2125550199",
            RuEntityKind::PhoneRf,
        ),
        (
            "Телеграм 2125550199.",
            "2125550199",
            RuEntityKind::PhoneRf,
        ),
        (
            "Наберите 2125550199.",
            "2125550199",
            RuEntityKind::PhoneRf,
        ),
        (
            "Перезвоните 2125550199.",
            "2125550199",
            RuEntityKind::PhoneRf,
        ),
        (
            "СМС 2125550199.",
            "2125550199",
            RuEntityKind::PhoneRf,
        ),
        // Rule 15: номер (212-prefixed isolates Rule 15 from FORMATTED_PHONES)
        (
            "Номер 212-555-01-99.",
            "212-555-01-99",
            RuEntityKind::PhoneRf,
        ),
        // Rule 16: SNILS (pure ASCII) / СНИЛС / страх. свид.
        ("SNILS 123-456-789 01", "123-456-789 01", RuEntityKind::Snils),
        (
            "Страх. свид. 123-456-789 01.",
            "123-456-789 01",
            RuEntityKind::Snils,
        ),
        // Rule 17: ИНН физлица (12 digits)
        (
            "ИНН физлица 123456789012.",
            "123456789012",
            RuEntityKind::InnPerson,
        ),
        // Rule 18: card / VISA / MasterCard (pure ASCII) / карта
        (
            "CARD 0000 1111 2222 3333",
            "0000 1111 2222 3333",
            RuEntityKind::IdentityDocument,
        ),
        (
            "VISA 0000-1111-2222-3333",
            "0000-1111-2222-3333",
            RuEntityKind::IdentityDocument,
        ),
        (
            "MasterCard 0000-1111-2222-3333",
            "0000-1111-2222-3333",
            RuEntityKind::IdentityDocument,
        ),
        (
            "Карта 0000 1111 2222 3333.",
            "0000 1111 2222 3333",
            RuEntityKind::IdentityDocument,
        ),
        // Rule 19: spaced IPv4 isolates Rule 19 from bare `ip::scan`
        (
            "IP 192 . 0 . 2 . 10",
            "192 . 0 . 2 . 10",
            RuEntityKind::NetworkAddress,
        ),
        (
            "Сервер 192 . 0 . 2 . 13.",
            "192 . 0 . 2 . 13",
            RuEntityKind::NetworkAddress,
        ),
        (
            "Вход с 192 . 0 . 2 . 15.",
            "192 . 0 . 2 . 15",
            RuEntityKind::NetworkAddress,
        ),
        (
            "Подключены с 192 . 0 . 2 . 17.",
            "192 . 0 . 2 . 17",
            RuEntityKind::NetworkAddress,
        ),
        // FORMATTED_PHONES (pure ASCII & Unicode dashes, no keyword anchor)
        ("+38 099 123 45 67", "+38 099 123 45 67", RuEntityKind::PhoneRf),
        ("916 555 01 99", "916 555 01 99", RuEntityKind::PhoneRf),
        (
            "Контроль 916–555–01–99.",
            "916–555–01–99",
            RuEntityKind::PhoneRf,
        ),
        (
            "Контроль 916—555—01—99.",
            "916—555—01—99",
            RuEntityKind::PhoneRf,
        ),
        // Bare military ID (no keyword anchor)
        (
            "Код АБ1234567 конец.",
            "АБ1234567",
            RuEntityKind::IdentityDocument,
        ),
        ("ЁЖ7654321", "ЁЖ7654321", RuEntityKind::IdentityDocument),
        // Confusable (pure ASCII + Cyrillic exact `сер`)
        (
            "passport: 4510 12O456",
            "4510 12O456",
            RuEntityKind::PassportRf,
        ),
        ("snils: 123-456-78O 12", "123-456-78O 12", RuEntityKind::Snils),
        (
            "oms: 7712 3456 789O 1234",
            "7712 3456 789O 1234",
            RuEntityKind::OmsPolicy,
        ),
        ("Сер 4510 12О456.", "4510 12О456", RuEntityKind::PassportRf),
        (
            "Свид. о рождении: II-ВА № 12О456.",
            "II-ВА № 12О456",
            RuEntityKind::IdentityDocument,
        ),
        // Spoken numerals (CVV, passport, single-letter gaps а/б)
        (
            "cvv двести тридцать четыре",
            "двести тридцать четыре",
            RuEntityKind::IdentityDocument,
        ),
        (
            "паспорт четыре пять один ноль один два три четыре пять шесть",
            "четыре пять один ноль один два три четыре пять шесть",
            RuEntityKind::PassportRf,
        ),
        (
            "водительское удостоверение семь семь а б один два три четыре пять шесть",
            "семь семь а б один два три четыре пять шесть",
            RuEntityKind::IdentityDocument,
        ),
    ];

    for &(text, expected, kind) in cases {
        let spans = scan_ru_pii(text);
        assert!(
            spans
                .iter()
                .any(|s| s.kind == kind && text.get(s.start..s.end) == Some(expected)),
            "expected {kind:?} span {expected:?} in {text:?}, got {spans:?}"
        );
    }

    // SERIES_PAIR & MIL_SPLIT_PAIR emit both halves
    let series = "Сер. 45 09, ном. 123456.";
    let series_hits = scan_ru_pii(series);
    assert!(
        series_hits
            .iter()
            .any(|s| s.kind == RuEntityKind::PassportRf && series.get(s.start..s.end) == Some("45 09"))
    );
    assert!(
        series_hits
            .iter()
            .any(|s| s.kind == RuEntityKind::PassportRf && series.get(s.start..s.end) == Some("123456"))
    );

    let mil = "1234567, серия АБ.";
    let mil_hits = scan_ru_pii(mil);
    assert!(
        mil_hits
            .iter()
            .any(|s| s.kind == RuEntityKind::IdentityDocument && mil.get(s.start..s.end) == Some("1234567"))
    );
    assert!(
        mil_hits
            .iter()
            .any(|s| s.kind == RuEntityKind::IdentityDocument && mil.get(s.start..s.end) == Some("АБ"))
    );

    // Pure-ASCII fast-path cleanly skips spoken/confusable/rules when no anchors exist
    assert!(scan_ru_pii("SELECT id, qty FROM document_control WHERE status = 42;").is_empty());
    Ok(())
}

#[test]
fn wire_bytes_normalized_fast_path_preserves_invisibles_and_dictionary_homoglyphs() -> TestResult {
    let day = AuditDay::from_ymd(2026, 12, 19)?;

    // Empty dictionary + invisible char inside checksummed INN must still be caught.
    let mut empty_dict_session = RuPiiSession::new(
        Vault::new(VaultConfig::default())?,
        SessionDictionary::empty(),
    );
    let zwsp_inn = "Платёж по ИНН 7707\u{200B}083893 без НДС";
    let res_inn = empty_dict_session.pseudonymize_for_cloud(zwsp_inn, 100, day)?;
    assert!(!res_inn.text.contains("7707"));
    assert_eq!(res_inn.replacements, 1);

    // Non-empty dictionary + pure Cyrillic (no invisible, no Latin confusables) matches directly.
    let mut dict_session = sample_session()?;
    let pure_cyr = "Отгрузка для Иванов Иван Иванович в подразделение без НДС";
    let res_cyr = dict_session.pseudonymize_for_cloud(pure_cyr, 200, day)?;
    assert!(!res_cyr.text.contains("Иванов"));
    assert_eq!(res_cyr.replacements, 1);

    // Non-empty dictionary + ZWSP inside Cyrillic FIO (no Latin confusables) still caught.
    let zwsp_fio = "Отгрузка для Ива\u{200B}нову без НДС";
    let res_zwsp_fio = dict_session.pseudonymize_for_cloud(zwsp_fio, 300, day)?;
    assert!(!res_zwsp_fio.text.contains("Ива"));
    assert_eq!(res_zwsp_fio.replacements, 1);

    // Non-empty dictionary + Latin homoglyphs (no invisibles) still caught.
    let homo = "Контрагент ООО Bектop-Cервис проверен";
    let res_homo = dict_session.pseudonymize_for_cloud(homo, 400, day)?;
    assert!(!res_homo.text.contains("Bектop"));
    assert_eq!(res_homo.replacements, 1);
    Ok(())
}

fn build_document_control_payload(rows: usize) -> String {
    let mut out = String::with_capacity(rows.saturating_mul(185));
    for i in 0..rows {
        let code = 10_000 + i;
        let line = format!(
            "Document_control|{code}|СчетДт=60.01|СчетКт=51|СтавкаНДС=20%|Покупатель=Отдел_{code}|Подразделение=Склад_{code}|Проводка=Вектор-Сервис|Сумма=12345.67|Комментарий=Отгрузка позиции без НДС\n"
        );
        out.push_str(&line);
    }
    out
}

#[test]
fn document_control_1024_and_4096_rows_zero_false_positives_and_tail_pii_detected() -> TestResult {
    let day = AuditDay::from_ymd(2026, 12, 19)?;
    for rows in [1_024usize, 4_096usize] {
        let clean = build_document_control_payload(rows);
        assert!(
            scan_ru_pii(&clean).is_empty(),
            "expected zero false positives on {rows}-row Document_control"
        );
        let mut session = RuPiiSession::new(
            Vault::new(VaultConfig::default())?,
            SessionDictionary::empty(),
        );
        let out = session.pseudonymize_for_cloud(&clean, 100, day)?;
        assert_eq!(out.replacements, 0);
        assert_eq!(out.text, clean);
    }

    // Tail PII on a 4096-row Document_control must be caught with exact spans.
    let mut with_tail = build_document_control_payload(4_096);
    let tail = concat!(
        "Паспорт РФ 45 09 123456; ",
        "СНИЛС 112-233-445 95; ",
        "Телефон +7 (916) 555-01-99; ",
        "Карта 0000 1111 2222 3333; ",
        "CVV двести тридцать четыре."
    );
    with_tail.push_str(tail);

    let spans = scan_ru_pii(&with_tail);
    let expected: &[(&str, RuEntityKind)] = &[
        ("45 09 123456", RuEntityKind::PassportRf),
        ("112-233-445 95", RuEntityKind::Snils),
        ("+7 (916) 555-01-99", RuEntityKind::PhoneRf),
        ("0000 1111 2222 3333", RuEntityKind::IdentityDocument),
        ("двести тридцать четыре", RuEntityKind::IdentityDocument),
    ];
    for &(needle, kind) in expected {
        assert!(
            spans
                .iter()
                .any(|s| s.kind == kind && with_tail.get(s.start..s.end) == Some(needle)),
            "missing tail {kind:?} {needle:?} in 4096-row Document_control, got {spans:?}"
        );
    }
    assert_eq!(spans.len(), expected.len());
    Ok(())
}

#[test]
fn detect_all_spans_preserves_two_stage_dictionary_and_normalized_masking() -> TestResult {
    let mut session = sample_session()?;
    let day = AuditDay::from_ymd(2026, 12, 26)?;
    let mixed = concat!(
        "Сотрудник Ивaнoв Иван Иванович (ООО «Вeктoр-Сeрвис»), ",
        "СНИЛС 112\u{200B}-233-445 95, ",
        "Паспорт РФ 45 09 123456, ",
        "ИНН 7707083893."
    );
    let out = session.pseudonymize_for_cloud(mixed, 100, day)?;
    assert!(out.replacements >= 5, "expected >=5 replacements, got {out:?}");
    for forbidden in ["Иванович", "Вeктoр", "112", "445 95", "123456", "7707083893"] {
        assert!(
            !out.text.contains(forbidden),
            "leaked {forbidden:?} in {:?}",
            out.text
        );
    }
    assert!(!session.has_residual_pii(&out.text, 100)?);
    Ok(())
}

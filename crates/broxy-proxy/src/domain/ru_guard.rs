//! Pure Sans-I/O configuration and danger-key classification for the live RU-152FZ / 323-ФЗ guard.

use std::path::PathBuf;

use broxy_ru_pii::{RuEntityKind, SafeFieldReason};
use broxy_wire_opt::AliasKind;

/// Explicit binary switch (P3: enums over raw booleans).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ContourToggle {
    #[default]
    Off,
    On,
}

impl ContourToggle {
    #[must_use]
    pub const fn is_on(self) -> bool {
        matches!(self, Self::On)
    }
}

/// Free-text protection posture for unstructured Russian fields and cloud chat natural language.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum FreeTextGuardMode {
    /// Default (3A): drop unverified natural-language free text fail-closed without Gate 2.
    #[default]
    StrictDrop,
    /// Route untrusted free text to a local `0600` peer-authenticated Unix-socket Gate-2 sidecar.
    Gate2UnixSocket(PathBuf),
    /// Opt-in (3B, policy owner acknowledged liability): run deterministic Gate 1+ only.
    AllowAfterGate1Ack,
}

/// Configuration for the live RU-152FZ / 323-ФЗ guard actor attached to proxy or contour gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuGuardConfig {
    pub enabled: ContourToggle,
    pub free_text: FreeTextGuardMode,
    pub clinical_mode: ContourToggle,
    pub wire_micro_tokens: ContourToggle,
    pub gate2_timeout_ms: u64,
    pub visual_socket: Option<PathBuf>,
    pub visual_timeout_ms: u64,
    pub authorized_sinks: Vec<String>,
    pub dictionary_entities: Vec<(RuEntityKind, String)>,
    pub audit_log_path: Option<PathBuf>,
}

impl Default for RuGuardConfig {
    fn default() -> Self {
        Self {
            enabled: ContourToggle::Off,
            free_text: FreeTextGuardMode::StrictDrop,
            clinical_mode: ContourToggle::Off,
            wire_micro_tokens: ContourToggle::Off,
            gate2_timeout_ms: 1500,
            visual_socket: None,
            visual_timeout_ms: 15_000,
            authorized_sinks: Vec::new(),
            dictionary_entities: Vec::new(),
            audit_log_path: None,
        }
    }
}

/// Placeholder emitted when unstructured free text is dropped under 3A (`StrictDrop`).
pub const DROPPED_FREE_TEXT_MARKER: &str = "[DROPPED_FREE_TEXT_NO_GATE2]";
/// Placeholder emitted when Gate-2 verification fails closed (timeout, crash, or hallucination).
pub const BLOCKED_GATE2_MARKER: &str = "[BLOCKED_GATE2_FAIL_CLOSED]";

const FREE_TEXT_KEYS: &[&str] = &[
    "комментарий",
    "назначениеплатежа",
    "анамнез",
    "жалобы",
    "примечание",
    "описание",
    "допсвинф",
    "hrзаметки",
    "comment",
    "comments",
    "paymentpurpose",
    "anamnesis",
    "complaints",
    "clinicalnotes",
    "hrnotes",
];

/// Returns true when a JSON property name denotes an unstructured free-text danger zone.
#[must_use]
pub fn is_free_text_danger_key(key: &str) -> bool {
    let folded: String = key
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | ' '))
        .flat_map(char::to_lowercase)
        .collect();
    FREE_TEXT_KEYS.iter().any(|&k| folded == k)
}

/// Returns true for every Unicode General Category `Cf` (Format) code point.
#[must_use]
pub const fn is_unicode_format_char(ch: char) -> bool {
    broxy_scanner::is_format_char(ch)
}

/// Returns true for NBSP and other non-ASCII Unicode horizontal space separators.
#[must_use]
pub const fn is_non_ascii_horizontal_space(ch: char) -> bool {
    !ch.is_ascii() && broxy_scanner::is_horizontal_space(ch)
}

/// Normalizes NBSP/Unicode horizontal spaces to ASCII space and strips Unicode `Cf` format chars.
/// Returns `None` on the fast path when no such characters are present.
#[must_use]
pub fn normalize_nbsp_and_cf(raw: &str) -> Option<String> {
    if raw.is_ascii()
        || !raw
            .chars()
            .any(|c| is_unicode_format_char(c) || is_non_ascii_horizontal_space(c))
    {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if is_unicode_format_char(ch) {
            continue;
        }
        if is_non_ascii_horizontal_space(ch) {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

/// Closed-set validator for `SafePreserved` JSON field values across all proxy surfaces.
/// Arbitrary text in `module_name` / `НомерДокумента` returns `false` and routes through free-text policy.
#[must_use]
pub fn is_strict_safe_field_value(reason: SafeFieldReason, raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > 64
        || raw != raw.trim()
        || raw
            .chars()
            .any(|c| is_unicode_format_char(c) || is_non_ascii_horizontal_space(c))
    {
        return false;
    }
    match reason {
        SafeFieldReason::ChartOfAccounts => broxy_ru_pii::is_chart_of_accounts_code(raw),
        SafeFieldReason::TaxAndVat => {
            let lower = raw.to_lowercase();
            broxy_ru_pii::is_vat_rate(raw)
                || matches!(
                    lower.as_str(),
                    "осно"
                        | "усн"
                        | "усн доходы"
                        | "усн доходы-расходы"
                        | "псн"
                        | "есхн"
                        | "аусн"
                        | "нпд"
                )
        }
        SafeFieldReason::DocumentMetadata => {
            is_strict_document_date(raw)
                || matches!(
                    raw,
                    "RUB"
                        | "RUR"
                        | "USD"
                        | "EUR"
                        | "CNY"
                        | "KZT"
                        | "BYN"
                        | "643"
                        | "810"
                        | "840"
                        | "978"
                        | "156"
                        | "руб."
                        | "руб"
                        | "₽"
                )
        }
        SafeFieldReason::BslCodeMetadata => broxy_ru_pii::is_bsl_identifier(raw),
    }
}

/// Full-string validator for accounting/document dates and ISO-8601 date-times.
/// Rejects arbitrary trailing text after `YYYY-MM-DDTHH:MM:SS`.
#[must_use]
pub fn is_strict_document_date(raw: &str) -> bool {
    if raw.is_empty() || raw != raw.trim() {
        return false;
    }
    if raw.len() == 10 {
        return broxy_ru_pii::is_document_date(raw);
    }
    if let Some((date_part, time_part)) = raw.split_once('T') {
        return date_part.len() == 10
            && date_part.as_bytes().get(4) == Some(&b'-')
            && broxy_ru_pii::is_document_date(date_part)
            && is_strict_iso_time(time_part);
    }
    false
}

fn is_strict_iso_time(s: &str) -> bool {
    let Some((hms, rest)) = s.as_bytes().split_at_checked(8) else {
        return false;
    };
    let Ok([h0, h1, b':', m0, m1, b':', s0, s1]) = <[u8; 8]>::try_from(hms) else {
        return false;
    };
    let hms_ok = parse_ascii_pair(h0, h1).is_some_and(|h| h <= 23)
        && parse_ascii_pair(m0, m1).is_some_and(|m| m <= 59)
        && parse_ascii_pair(s0, s1).is_some_and(|sec| sec <= 59);
    hms_ok && is_strict_iso_tail(rest)
}

fn is_strict_iso_tail(mut rest: &[u8]) -> bool {
    if let Some(after_dot) = rest.strip_prefix(b".") {
        let digits = after_dot.iter().take_while(|b| b.is_ascii_digit()).count();
        let Some(tail) = after_dot.get(digits..) else {
            return false;
        };
        if !(1..=9).contains(&digits) {
            return false;
        }
        rest = tail;
    }
    match rest {
        [] | [b'Z'] => true,
        [b'+' | b'-', zh0, zh1, b':', zm0, zm1] => {
            parse_ascii_pair(*zh0, *zh1).is_some_and(|h| h <= 23)
                && parse_ascii_pair(*zm0, *zm1).is_some_and(|m| m <= 59)
        }
        _ => false,
    }
}

fn parse_ascii_pair(hi: u8, lo: u8) -> Option<u8> {
    if !hi.is_ascii_digit() || !lo.is_ascii_digit() {
        return None;
    }
    Some((hi - b'0') * 10 + (lo - b'0'))
}

/// Maps a [`RuEntityKind`] to its prompt-cache-stable [`AliasKind`] prefix (`@O/@I/@P/@M/@A`).
#[must_use]
pub const fn alias_kind_for_ru_entity(kind: RuEntityKind) -> AliasKind {
    match kind {
        RuEntityKind::OrgOoo
        | RuEntityKind::OrgAo
        | RuEntityKind::OrgOther
        | RuEntityKind::InnOrg
        | RuEntityKind::Kpp
        | RuEntityKind::Ogrn
        | RuEntityKind::CadastralNumber => AliasKind::Company,
        RuEntityKind::OrgIp | RuEntityKind::Ogrnip => AliasKind::Proprietor,
        RuEntityKind::PatientName | RuEntityKind::OmsPolicy => AliasKind::Patient,
        RuEntityKind::BankAccountSettlement
        | RuEntityKind::BankAccountCorrespondent
        | RuEntityKind::Bik
        | RuEntityKind::BankCardMir
        | RuEntityKind::BankCardVisa
        | RuEntityKind::BankCardMastercard => AliasKind::BankAccount,
        RuEntityKind::PersonName
        | RuEntityKind::EmployeeName
        | RuEntityKind::InnPerson
        | RuEntityKind::Snils
        | RuEntityKind::PassportRf
        | RuEntityKind::PassportDeptCode
        | RuEntityKind::PhoneRf
        | RuEntityKind::AddressRf
        | RuEntityKind::NetworkAddress
        | RuEntityKind::IdentityDocument
        | RuEntityKind::BirthDate => AliasKind::Person,
    }
}

//! Static grapheme, OCR, and Latin transliteration tables for CanonView P0+P1+P3.

/// Maps RF republic and CIS Cyrillic extensions (28+ graphemes across Tatar, Bashkir, Chuvash,
/// Mari, Udmurt, Komi, Sakha/Yakut, Tuva, Buryat, Kalmyk, Ossetian, North Caucasus, Kazakh,
/// Kyrgyz, Uzbek, and Tajik) to Russian Cyrillic base letters while preserving case.
#[must_use]
pub const fn republic_p1_map(ch: char) -> Option<char> {
    match ch {
        'Ә' | 'Ӑ' | 'Ă' | 'Ӓ' | 'Æ' | 'Ӕ' => Some('А'),
        'ә' | 'ӑ' | 'ă' | 'ӓ' | 'æ' | 'ӕ' => Some('а'),
        'Ө' | 'Ӧ' => Some('О'),
        'ө' | 'ӧ' => Some('о'),
        'Ү' | 'Ұ' | 'Ў' | 'Ӯ' | 'Ӳ' | 'Ӱ' => Some('У'),
        'ү' | 'ұ' | 'ў' | 'ӯ' | 'ӳ' | 'ӱ' => Some('у'),
        'Җ' | 'Ӝ' => Some('Ж'),
        'җ' | 'ӝ' => Some('ж'),
        'Ң' | 'Ҥ' => Some('Н'),
        'ң' | 'ҥ' => Some('н'),
        'Һ' | 'Ҳ' => Some('Х'),
        'һ' | 'ҳ' => Some('х'),
        'Ғ' | 'Ҕ' => Some('Г'),
        'ғ' | 'ҕ' => Some('г'),
        'Ҙ' | 'Ӟ' => Some('З'),
        'ҙ' | 'ӟ' => Some('з'),
        'Ҡ' | 'Қ' => Some('К'),
        'ҡ' | 'қ' => Some('к'),
        'Ҫ' | 'Ç' => Some('С'),
        'ҫ' | 'ç' => Some('с'),
        'Ҷ' | 'Ӵ' | 'Ӌ' => Some('Ч'),
        'ҷ' | 'ӵ' | 'ӌ' => Some('ч'),
        'Ӣ' | 'І' | 'Ӥ' => Some('И'),
        'ӣ' | 'і' | 'ӥ' => Some('и'),
        'Ӗ' | 'Ĕ' => Some('Е'),
        'ӗ' | 'ĕ' => Some('е'),
        'Ӹ' => Some('Ы'),
        'ӹ' => Some('ы'),
        'Ј' => Some('Й'),
        'ј' => Some('й'),
        'Ӏ' | 'ӏ' => Some('ъ'),
        _ => None,
    }
}

/// Returns `true` for Cyrillic block letters (`U+0400..=U+052F`) and republic P1 graphemes.
#[must_use]
pub const fn is_cyrillic_ext(ch: char) -> bool {
    matches!(ch, '\u{0400}'..='\u{052F}') || republic_p1_map(ch).is_some()
}

/// Returns `true` for Latin-block graphemes used in Ossetian/Chuvash Cyrillic orthography.
#[must_use]
pub const fn is_latin_republic_grapheme(ch: char) -> bool {
    matches!(ch, 'Æ' | 'æ' | 'Ă' | 'ă' | 'Ĕ' | 'ĕ' | 'Ç' | 'ç')
}

/// Maps inline OCR digits flanked by Cyrillic letters to their Cyrillic letter equivalents.
#[must_use]
pub const fn ocr_digit_to_cyr(ch: char, upper: bool) -> Option<char> {
    match (ch, upper) {
        ('0', true) => Some('О'),
        ('0', false) => Some('о'),
        ('1', true) => Some('И'),
        ('1', false) => Some('и'),
        ('3', true) => Some('З'),
        ('3', false) => Some('з'),
        _ => None,
    }
}

pub(super) const LATIN_DIGRAPHS: &[(&str, &str)] = &[
    ("shch", "щ"),
    ("sch", "щ"),
    ("zh", "ж"),
    ("kh", "х"),
    ("ts", "ц"),
    ("ch", "ч"),
    ("sh", "ш"),
    ("yu", "ю"),
    ("ya", "я"),
    ("yo", "ё"),
    ("ye", "е"),
    ("iy", "ий"),
    ("yi", "ый"),
    ("oo", "оо"),
];

pub(super) const fn latin_single_to_cyr(b: u8) -> Option<&'static str> {
    match b {
        b'a' => Some("а"),
        b'b' => Some("б"),
        b'c' => Some("ц"),
        b'd' => Some("д"),
        b'e' => Some("е"),
        b'f' => Some("ф"),
        b'g' => Some("г"),
        b'h' => Some("х"),
        b'i' => Some("и"),
        b'j' => Some("ж"),
        b'k' | b'q' => Some("к"),
        b'l' => Some("л"),
        b'm' => Some("м"),
        b'n' => Some("н"),
        b'o' => Some("о"),
        b'p' => Some("п"),
        b'r' => Some("р"),
        b's' => Some("с"),
        b't' => Some("т"),
        b'u' => Some("у"),
        b'v' | b'w' => Some("в"),
        b'x' => Some("кс"),
        b'y' => Some("ы"),
        b'z' => Some("з"),
        _ => None,
    }
}

pub(super) const SNAKE_PERSON_KEYS: &[&str] = &[
    "user_fio",
    "client_name",
    "passenger_name",
    "employee_fio",
    "patient_name",
    "owner_fio",
    "actor_name",
    "customer_fio",
    "courier_fio",
    "applicant_name",
    "patient_fio",
    "visitor_name",
    "recipient_fio",
    "worker_name",
    "subject_fio",
    "full_name",
    "person_name",
    "fio",
    "surname",
];

pub(super) const TRANSLIT_PARTICLES: &[&str] = &[
    "ogly", "oglu", "kyzy", "kizi", "uly", "uulu", "ugli", "zoda", "zade",
];

pub(super) const EN_STOPWORDS: &[&str] = &[
    "the", "and", "for", "with", "from", "that", "this", "have", "will", "into", "contract",
    "signed", "delivery", "forward", "invoice", "before", "friday", "monday", "tuesday",
    "wednesday", "thursday", "saturday", "sunday", "select", "where", "order", "group", "table",
    "values", "insert", "update", "delete", "create", "index", "count", "status", "active",
    "true", "false", "null", "return", "function", "struct", "impl", "const", "async", "await",
    "import", "export", "class", "public", "private", "static", "string", "error", "warning",
    "debug", "trace", "info", "event", "login", "logout", "retry", "stage", "done", "closed",
    "open", "pending", "failed", "success", "queued", "check", "checkin", "boarded", "boarding",
    "seat", "gate", "flight", "route", "east", "west", "north", "south", "shift", "badge",
    "visit", "ward", "dept", "audit", "sync", "task", "ticket", "billing", "dispatch", "portal",
    "clinic", "case", "pass", "ctrl", "hook", "auth", "work", "name", "user", "client",
    "passenger", "employee", "patient", "owner", "actor", "customer", "courier", "applicant",
    "visitor", "recipient", "worker", "subject", "q1", "q2", "q3", "q4", "mr", "mrs", "ms", "dr",
    "flt", "pnr", "pax", "seq", "bag", "http", "https", "json", "odata", "metadata", "catalog",
    "excp", "sheet", "warehouse", "logistics", "shipments", "events", "customers", "branches",
    "regions", "code", "title", "city", "email", "type", "id", "ok", "day", "box", "ops",
    "russia", "moscow", "kazan", "siberia", "ural", "caucasus", "yakutia", "tatarstan", "apache",
    "license", "github", "master", "main", "release", "version", "config", "jan", "feb", "mar",
    "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec", "mon", "tue", "wed", "thu",
    "fri", "sat", "sun", "display", "screen", "none", "window", "windows", "linux", "macos",
    "bootstrap", "loader", "loading", "installer", "early", "texture", "maximum", "physical",
    "virtual", "drawable",
];

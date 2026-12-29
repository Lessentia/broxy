//! Public symbols and synthetic credentials sharing the same lexical boundaries.
use broxy_scanner::domain::entropy::find_high_entropy_spans;
use broxy_scanner::{ScanPolicy, ScannerEngine, ScannerError, redact_text};
use broxy_vault::{RefKind, SessionSalt, Vault, VaultConfig};

// Keep components separate in source. The scanner under test sees the entire
// symbol or synthetic credential, including every delimiter.
const WORKER_EXCEPTION: &str = concat!("WorkerOutcome.", "FAILED_EXCEPTION");
const HISTORY_WINDOW: &str = concat!("OperationKind.", "READ_HISTORY_WINDOW");
const MIXED_VALUE: &str = concat!("Ab3xK9mQpL2vR8nW", "6jSdT5uY");

const IDENTIFIERS: &[&str] = &[
    WORKER_EXCEPTION,
    HISTORY_WINDOW,
    concat!("ModuleName.", "SOME_LONG_ENUM_VARIANT"),
    concat!("PureWorkerSupervisionTests.", "test_wait_status"),
    concat!("PureWorkerSupervisionTests.", "test_worker_close"),
    concat!("NotificationServiceTests.", "test_cancel_pending_job"),
    concat!("worker_pool.", "WorkerOutcome.", "FAILED_EXCEPTION"),
    concat!("history.", "OperationKind.", "READ_HISTORY_WINDOW"),
    concat!("transport.http_client.", "ResponseKind.", "INVALID_REQUEST"),
    concat!("ResultKind.", "PARTIAL_SUCCESS"),
    concat!("DatabaseTransactionState.", "ROLLBACK_REQUIRED"),
    concat!("RequestLifecycleEvent.", "CONNECTION_ESTABLISHED"),
    concat!("NetworkOperationStatus.", "PERMISSION_DENIED"),
    concat!("JobExecutionPolicy.", "RETRY_WITH_BACKOFF"),
    concat!("ResourceAccessMode.", "READ_WRITE_EXCLUSIVE"),
    concat!("ThreadPoolExecutor.", "RejectionPolicy.", "CALLER_RUNS"),
    concat!("java.", "util.", "concurrent.", "TimeUnit.", "MILLISECONDS"),
    concat!("ValidationErrorCode.", "MISSING_REQUIRED_FIELD"),
    concat!("api.", "ResponseStatus.", "REQUEST_TIMED_OUT"),
    concat!("document_state.selection_history.", "read_previous_window"),
    "HTTP2_TIMEOUT_ERROR",
    "GATE2_POLICY_LOCKED",
    "V2_TRANSACTION_VALIDATION_FAILED",
    "PROTOCOL_V2_NEGOTIATION_FAILURE",
    "TRANSPORT_HTTP2_CONNECTION_RESET",
    concat!("TransportStatus.", "HTTP2_TIMEOUT_ERROR"),
    concat!("PolicyResult.", "GATE2_POLICY_LOCKED"),
    concat!("RuntimeFlags.", "ENABLE_V2_HISTORY_READER"),
    "HttpRpcErrorHandler",
    "HttpTLSConfig",
    "JsonRPCError",
    "UTF8ValidationError",
    "IOErrorHandler",
    "HTTPConnectionTimeoutException",
    "PostgreSQLTransactionManager",
    "validateAPIResponseHeaders",
    "loadTLSCertificateFromDisk",
    "DatabaseIOOperationException",
    concat!("JsonRPCRequestDispatcher.", "handle_request"),
    concat!("HTTPClientTests.", "test_request_timeout"),
    concat!("services.", "userAccount.", "fetchAPIResponse"),
    concat!("events.", "EventType.", "SESSION_EXPIRED"),
    concat!("SnapshotWorkerOutcome.", "PARTIAL_RECOVERY"),
    concat!("FileSystemOperation.", "WRITE_PERMISSION_DENIED"),
    concat!("GraphExecutionMode.", "DYNAMIC_SCHEDULING"),
    concat!("MessageDispatchResult.", "SUBSCRIBER_UNAVAILABLE"),
    concat!("BrowserNavigationEvent.", "DOCUMENT_READY"),
    concat!("AuthenticationPolicy.", "REQUIRE_MFA_CHALLENGE"),
    concat!("HttpResponseStatus.", "UNPROCESSABLE_ENTITY"),
    concat!("NetworkAdapterState.", "WAITING_FOR_CONNECTION"),
    concat!("BinaryCodecError.", "UNSUPPORTED_FORMAT_VERSION"),
    concat!("QueueProcessingResult.", "RETRY_BUDGET_EXHAUSTED"),
    concat!("TaskSchedulerEvent.", "WORKER_SHUTDOWN"),
    concat!("package_name.", "TransportMode.", "ASYNC_DUPLEX"),
];

// Each prefix is public. Require protection of every byte of the value, even
// when the credential grammar and the entropy fallback could both fire.
const CREDENTIALS: &[(&str, &str)] = &[
    ("prod.", MIXED_VALUE),
    ("app.", concat!("x9K2mL7pQ4rT", "8vW1bH5nC3sA")),
    ("cfg.", concat!("SECRET_", "9xK2mL7pQ4rT8vW1bH5nC")),
    ("service.config.", "Ab3xK9mQpL2vR8nW"),
    ("WorkerOutcome.", "X9K2M7Q4P8L3N5R1"),
    ("ModuleName.", concat!("X9K2M7Q4P8L3N5R1.", "SECRET_KEY")),
    ("", concat!("aZpKwMjQoReT", "yNsVuLiHbFcDxG")),
    ("", concat!("X9K2M7Q4P8L3", "N5R1Y0S6V2C7")),
    ("", concat!("9s8QZbjWxf4e", "UrJ+v5A2mLtB")),
    ("", concat!("eD7gS2cXoZ8W", "+bnY6vI3qJ1kLw==")),
    ("", concat!("uZ6q2iRx5WeM", "9/Ab7KnyGf8V")),
    (
        "",
        concat!("wJalrXUtnFEMI/", "K7MDENG/", "bPxRfiCYEXAMPLEKEY"),
    ),
    ("", concat!("c3Vf1sN9a5YLq0BfjzSG", "m4iRb7pdJ2xXoH8Ut6Kw")),
    ("", concat!("0123456789abcdef", "0123456789abcdef")),
    ("", concat!("AKIA", "IOSFODNN7EXAMPLE")),
    ("env.", concat!("ASIA", "IOSFODNN7EXAMPLE")),
    (
        "env.",
        concat!("ghp_", "1234567890abcdef", "1234567890abcdef1234"),
    ),
    ("", concat!("github_pat_", "aB3dE5fG7hI9jK1lM3nO5p")),
    ("", concat!("sk_live_", "aB3dE5fG7hI9jK1lM3nO5p")),
    ("svc.", concat!("sk-live-", "eF3jH7gL9mS2aQ5xW8pZ")),
    ("", concat!("xoxb-", "1234567890-1234567890-abcdef")),
    ("svc.", concat!("eyJhbGciOiJIUzI1NiJ9.", "payload.sig")),
    (
        "",
        concat!(
            "eyJhbGciOiJIUzI1NiJ9.",
            "eyJzdWIiOiIxMjM0",
            "NTY3ODkwIn0.",
            "AbcDEFgh12345"
        ),
    ),
    (
        concat!("token", "="),
        concat!("WorkerOutcome.", "FAILED_EXCEPTION"),
    ),
    (
        concat!("secret", "="),
        concat!("PureWorkerSupervisionTests.", "test_wait_status"),
    ),
    (concat!("password", "="), HISTORY_WINDOW),
    ("Authorization: Bearer ", "HTTP2_TIMEOUT_ERROR"),
    ("Authorization: Basic ", "HttpTLSConfig"),
    (
        concat!("WorkerOutcome.", "API_KEY", "="),
        "GATE2_POLICY_LOCKED",
    ),
    (
        concat!("OperationKind.", "ACCESS_TOKEN", "="),
        "JsonRPCError",
    ),
    (
        concat!("ServiceConfig.", "CLIENT_SECRET", "="),
        "UTF8ValidationError",
    ),
    (concat!("SERVICE_V2_API_KEY", "="), "IOErrorHandler"),
    (
        concat!("TransportStatus.", "HTTP2_TIMEOUT_ERROR", "="),
        MIXED_VALUE,
    ),
];

#[test]
fn symbols_stay_literal_under_default_policy() -> Result<(), ScannerError> {
    let engine = ScannerEngine::new()?;
    let mut flagged = Vec::new();
    for &name in IDENTIFIERS {
        let hits = engine.find_spans(name, &ScanPolicy::default());
        if hits.iter().any(|hit| hit.kind == RefKind::Secret) {
            flagged.push(name);
        }
    }
    assert!(
        flagged.is_empty(),
        "{}/{} {flagged:?}",
        flagged.len(),
        IDENTIFIERS.len()
    );
    Ok(())
}

#[test]
fn credential_values_remain_protected_under_default_policy() -> Result<(), ScannerError> {
    let engine = ScannerEngine::new()?;
    let mut missed = Vec::new();
    for (i, &(prefix, value)) in CREDENTIALS.iter().enumerate() {
        let input = format!("{prefix}{value}");
        let hits = engine.find_spans(&input, &ScanPolicy::default());
        if !hits.iter().any(|hit| {
            matches!(hit.kind, RefKind::Secret | RefKind::Jwt)
                && hit.start <= prefix.len()
                && hit.end == input.len()
        }) {
            missed.push(i);
        }
    }
    assert!(
        missed.is_empty(),
        "{}/{} missed {missed:?}",
        missed.len(),
        CREDENTIALS.len()
    );
    Ok(())
}

// Force the entropy decision independently of score, minimum length, and the
// higher-priority credential grammar. Several short examples never reach it
// under the default policy.
#[test]
fn identifier_shape_alone_exempts_the_public_symbols() {
    let mut flagged = Vec::new();
    for &name in IDENTIFIERS {
        if !find_high_entropy_spans(name, 1, 0, &[]).is_empty() {
            flagged.push(name);
        }
    }
    assert!(
        flagged.is_empty(),
        "{}/{} {flagged:?}",
        flagged.len(),
        IDENTIFIERS.len()
    );
}

#[test]
fn one_opaque_component_disqualifies_the_entire_symbol() {
    let opaque = [
        "prod.Ab3xK9mQpL2vR8nW",
        "app.x9K2mL7pQ4rT8vW1",
        "cfg.SECRET_9xK2mL7pQ4rT",
        concat!("env.", "ghp_", "1234567890abcdef", "1234567890abcdef1234"),
        concat!("svc.", "eyJhbGciOiJIUzI1NiJ9.", "payload.", "sig"),
        concat!("env.", "AKIA", "IOSFODNN7EXAMPLE"),
        "X9K2M7Q4P8L3N5R1",
        concat!("UserRole.", "X9_K2_M7_Q4_P8_L3_N5_R1"),
        concat!("PolicyStatus.", "GATE123_POLICY_LOCKED"),
        "Request.Q7BN8_CONNECT",
        concat!("WorkerOutcome.", "ABCDEFGHIJKLMNOP", "QRST_ERROR"),
        "WorkerOutcome.XYZZYConfig",
        concat!("WorkerOutcome.", "aBcDeFgHiJkLmNoP"),
        "WorkerOutcome.ghp_sample_value",
        concat!("env.", "xoxb-", "sample-value"),
        "sk-live-sample-value",
        concat!("cfg.", "abcdefghijklmnop", "qrstuvwxyz"),
        "settings.abc12345678901234567890",
        concat!("settings.", "ABCDEF0123456789", "ABCDEF0123456789"),
        "RequestHandlerTransportConfigurationData",
        "service.TLSConnectionHandlerRequestConfiguration",
        concat!("WorkerOutcome.", "FAILED_EXCEPTION+"),
        concat!("WorkerOutcome.", "FAILED_EXCEPTION=="),
        concat!("WorkerOutcome..", "FAILED_EXCEPTION"),
        concat!("WorkerOutcome.", "FAILED__EXCEPTION"),
        "WorkerOutcome.AKIAEXAMPLEKEYVALUE.json",
        "WorkerOutcome.X9_K2_M7_Q4_P8_L3_N5_R1.json",
        concat!("app.", "x9K2mL7pQ4rT8vW1.", "test_worker_close"),
        concat!("app.", "0123456789abcdef", "0123456789abcdef"),
        concat!("TLSConfig.", "RandomQwertyZXCVBNdata"),
        concat!("QWKXJMZNPRTV72.", "HYCGUOABDFSL94"),
        concat!("KXJM92.", "PQZV84.", "RTWB73.", "HNYC61"),
        concat!("prod_api.", "QWKXJMZNPRTVBLDF92"),
        concat!("prod_api.", "QWKXJMZNPRTVBLDF"),
        concat!("QWKXJMZN_", "PRTVBLDF_", "HYCGUO92"),
        concat!("SG.", "QWKXJMZNPRTVBL.", "HYCGUOABDFSLKP"),
        concat!("svc.", "SG.", "public-file.txt"),
        concat!("prod_api.", "qwkxjmznprtvbldfhycg"),
        concat!("WorkerOutcome.", "gho_", "qwkxjmzn_prtvbldf"),
        concat!("svc.", "rk_live_", "qwkxjmzn_prtvbldf"),
        concat!("prod-", "X9_K2_M7_Q4_P8_L3_N5_R1", ".txt"),
        concat!("prod_", "X9_K2_M7_Q4_P8_L3_N5_R1", ".txt"),
        "WAIT_STATE.test_wait_status",
        "WRONG_QUALIFIER.foo",
        concat!("WorkerOutcome.", "api.MILLISECONDS"),
        "WorkerOutcome.HTTP2",
        concat!("WorkerOutcome.", "HTTP2_GATE2_POLICY"),
        "HTTP2Client.GATE2_POLICY",
        "PREFIX2_VALIDATION_FAILED",
        "HTTP22_VALIDATION_FAILED",
        "svc.one.two.three.four.five.six.seven.eight",
    ];
    let mut exempted = Vec::new();
    for (i, value) in opaque.iter().enumerate() {
        let hits = find_high_entropy_spans(value, 1, 0, &[]);
        if !hits.iter().any(|s| s.start == 0 && s.end == value.len()) {
            exempted.push(i);
        }
    }
    assert!(
        exempted.is_empty(),
        "{}/{} exempted {exempted:?}",
        exempted.len(),
        opaque.len()
    );
}

#[test]
fn provider_literals_remain_reserved_after_a_dot() {
    for prefix in [
        "SG.", "gho_", "ghu_", "ghs_", "ghr_", "hf_", "npm_", "gsk_", "rk_live_", "rk_test_",
        "xai-", "nvapi-", "glpat-", "pypi-", "AIza", "xoxp-", "xoxo-", "xoxa-", "xoxr-", "xoxs-",
    ] {
        let value = format!("svc.{prefix}qwkxjmzn_prtvbldf");
        let hits = find_high_entropy_spans(&value, 1, 0, &[]);
        assert!(!hits.is_empty(), "{prefix}");
    }
}

#[test]
fn filenames_and_qualified_names_have_bounded_components() {
    let word = "Code".repeat(16);
    for name in [
        concat!("export_ledger_", "20261129_v2_final.tar.gz"),
        concat!("wb_api_v5_supplier_", "reportDetailByPeriod.json"),
        "w5-C08-20261017.json",
        concat!("one.two.three.four.five.six.", "TimeUnit.", "MILLISECONDS"),
        &format!("{word}-report.json"),
    ] {
        let hits = find_high_entropy_spans(name, 1, 0, &[]);
        assert!(hits.is_empty(), "{name}");
    }
    let too_long = format!("{word}s-report.json");
    assert!(!find_high_entropy_spans(&too_long, 1, 0, &[]).is_empty());
}

#[test]
fn overlapping_acronyms_require_an_actual_word_boundary() {
    for name in [
        "HTTPServerConfiguration",
        "HTTPSConfiguration",
        "loadHTTPSOptions",
    ] {
        assert!(
            find_high_entropy_spans(name, 1, 0, &[]).is_empty(),
            "{name}"
        );
    }
    for value in ["HTTPSxQ2rxk", "WorkerOutcome.APIxHandler", "cfg.ABCDConfig"] {
        assert!(
            !find_high_entropy_spans(value, 1, 0, &[]).is_empty(),
            "{value}"
        );
    }
}

#[test]
fn only_explicit_credential_use_seeds_an_exact_vault_match() -> Result<(), ScannerError> {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([7; 32]));
    let name = WORKER_EXCEPTION;
    let source = format!("match outcome {{\n    {name} => report(),\n}}");
    assert_eq!(
        redact_text(&engine, &policy, &mut vault, &source, 1)?,
        source
    );
    assert!(vault.detect_tainted_leak_lines(&source, 2).is_empty());

    let field = format!("token={name}");
    let masked = redact_text(&engine, &policy, &mut vault, &field, 3)?;
    assert!(!masked.contains(name));
    assert_eq!(vault.detect_tainted_leak_lines(&source, 4), [2]);
    Ok(())
}

#[test]
fn uuid_keeps_its_structural_kind() -> Result<(), ScannerError> {
    let uuid = "123e4567-e89b-12d3-a456-426614174000";
    let hits = ScannerEngine::new()?.find_spans(uuid, &ScanPolicy::default());
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].kind, RefKind::Uuid);
    Ok(())
}

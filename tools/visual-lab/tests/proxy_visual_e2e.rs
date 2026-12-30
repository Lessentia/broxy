//! End-to-end integration tests over real `broxy-proxy` + `broxy.visual.v1` UDS `0600`
//! + `broxy.gate2.v1` UDS `0600` + local mock upstream.

#[path = "proxy_visual_e2e/dense_form.rs"]
mod dense_form;
#[path = "proxy_visual_e2e/fast_suite.rs"]
mod fast_suite;
#[path = "proxy_visual_e2e/helpers.rs"]
mod helpers;
#[path = "proxy_visual_e2e/live_exchange.rs"]
mod live_exchange;
#[path = "proxy_visual_e2e/live_ocr_suite.rs"]
mod live_ocr_suite;
#[path = "proxy_visual_e2e/mock_gate2.rs"]
mod mock_gate2;
#[path = "proxy_visual_e2e/mock_visual.rs"]
mod mock_visual;

use std::{
    error::Error,
    io::{ErrorKind, Write},
    net::{SocketAddr, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use helpers::{load_fonts, read_http_body};
use serde_json::json;
use visual_lab::{
    domain::synth_docs::{SynthDocument, build_invoice_doc, synth_requisites},
    shell::{
        pdf_hostile::{HostilePageSpec, MultiPageHostilePdfSpec, build_multipage_hostile_pdf},
        raster_clean::encode_clean_png,
        w3_extras::build_barcode_scenarios,
    },
};

pub type TestResult = Result<(), Box<dyn Error>>;

pub const PDF_CANARIES: [&str; 5] = [
    "CANARY_TR3_E2E_111",
    "CANARY_INFO_E2E_222",
    "CANARY_ANNOT_E2E_333",
    "CANARY_EMBED_E2E_444",
    "CANARY_XMP_E2E_555",
];

/// Non-ignored fast deterministic E2E (runs on every `cargo test`): PNG wide `[V<16hex>_n]` +
/// narrow `<= 6 px` unrecoverable + secret + Gate-2-blocked, 2-page hostile PDF CDR, and
/// unavailable Gate-2 fail-closed (`415`, 0 raw upstream payloads).
#[test]
fn proxy_visual_e2e_fast_deterministic_png_multipage_pdf_and_fail_closed() -> TestResult {
    fast_suite::run_fast_deterministic_e2e()
}

/// Real ONNX OCR pixel read-back proof: wide boxes render `[V<16hex>_n]` that actual OCR reads
/// back from BOTH emitted PNG pixels AND re-rasterized emitted PDF pixels, while narrow boxes stay
/// solid opaque and prune unrecoverable aliases.
#[test]
#[ignore = "requires ONNX OCR models via VISUAL_E2E_MODELS_DIR and VISUAL_E2E_RUNTIME"]
fn live_ocr_reads_back_v16hex_placeholder_from_emitted_png_and_pdf() -> TestResult {
    live_ocr_suite::run_live_ocr_placeholder_and_pdf_verify()
}

struct E2eFixtures {
    invoice: SynthDocument,
    png_0: Vec<u8>,
    png_90: Vec<u8>,
    png_180: Vec<u8>,
    png_blur: Vec<u8>,
    png_corrupt: Vec<u8>,
    hostile_pdf_2p: Vec<u8>,
    inn: String,
    rs: String,
    accountant: String,
}

#[test]
#[ignore = "requires live Gate 2 UDS socket and ONNX models via VISUAL_E2E_* env vars"]
fn live_proxy_visuald_and_gate2d_e2e() -> TestResult {
    live_exchange::run_strict()
}

fn build_e2e_fixtures() -> Result<E2eFixtures, Box<dyn Error>> {
    let fonts = load_fonts()?;
    let invoice = build_invoice_doc(&fonts)?;
    let (_good_bc, corrupt_qr) = build_barcode_scenarios(&fonts)?;
    let req = synth_requisites()?;
    let hostile_pdf_2p = build_multipage_hostile_pdf(&MultiPageHostilePdfSpec {
        ttf_bytes: fonts.sans,
        pages: vec![
            HostilePageSpec {
                visible_lines: vec![
                    "Счет 1С № 991-ПДФ от 20.11.2026".to_owned(),
                    format!("Поставщик: {} ИНН {} КПП {}", req.org, req.inn, req.kpp),
                    format!("БИК {} р/с {}", req.bik, req.rs),
                    format!("Главный бухгалтер: {}", req.accountant),
                ],
                hidden_tr3_canary: Some(PDF_CANARIES[0].to_owned()),
                annot_canary: Some(PDF_CANARIES[2].to_owned()),
            },
            HostilePageSpec {
                visible_lines: vec![
                    "Приложение 2. Ответственное лицо".to_owned(),
                    "Контактное лицо: Соколова Наталья Викторовна".to_owned(),
                    "Условие оплаты: безналичный перевод".to_owned(),
                ],
                hidden_tr3_canary: None,
                annot_canary: None,
            },
        ],
        info_canary: PDF_CANARIES[1].to_owned(),
        embed_canary: PDF_CANARIES[3].to_owned(),
        xmp_canary: PDF_CANARIES[4].to_owned(),
    })?;
    Ok(E2eFixtures {
        png_0: encode_clean_png(&invoice.image)?,
        png_90: encode_clean_png(&invoice.image.rotate_90_cw()?)?,
        png_180: encode_clean_png(&invoice.image.rotate_180()?)?,
        png_blur: encode_clean_png(&invoice.image.box_blur(4)?)?,
        png_corrupt: encode_clean_png(&corrupt_qr.image)?,
        invoice,
        hostile_pdf_2p,
        inn: req.inn,
        rs: req.rs,
        accountant: req.accountant.to_owned(),
    })
}

type UpstreamHandle = (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<Vec<String>>);

fn spawn_mock_upstream<const N: usize>(
    replies: [String; N],
) -> Result<UpstreamHandle, Box<dyn Error>> {
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    upstream.set_nonblocking(true)?;
    let addr = upstream.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || -> Vec<String> {
        let mut received = Vec::new();
        while !stop_bg.load(Ordering::SeqCst) {
            match upstream.accept() {
                Ok((mut c, _)) => {
                    if c.set_nonblocking(false).is_err()
                        || c.set_read_timeout(Some(Duration::from_secs(10))).is_err()
                    {
                        break;
                    }
                    let idx = received.len();
                    received.push(read_http_body(&mut c));
                    let content = replies
                        .get(idx)
                        .map_or("UNEXPECTED_OUTAGE_HIT", String::as_str);
                    let reply = json!({"choices":[{"message":{"content":content}}]}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                        reply.len()
                    );
                    if c.write_all(resp.as_bytes()).is_err() {
                        break;
                    }
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        received
    });
    Ok((addr, stop, handle))
}

/// Requires a literal `[V<16 lowercase hex>_<ASCII digits>]` placeholder token from emitted OCR
/// pixels with zero character folding or normalization (`[`, uppercase `V`, exact 16 lowercase hex
/// digits `[0-9a-f]`, `_`, non-empty ASCII digits `[0-9]+`, and closing `]`).
fn ocr_reads_exact_v16hex_tag(ocr_text: &str, epoch: &str) -> bool {
    if epoch.len() != 16
        || !epoch
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return false;
    }
    let prefix = format!("[V{epoch}_");
    ocr_text.lines().any(|line| {
        let Some(rest) = line.trim().strip_prefix(&prefix) else {
            return false;
        };
        let Some(digits) = rest.strip_suffix(']') else {
            return false;
        };
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
    })
}

#[test]
fn ocr_reads_exact_v16hex_tag_requires_literal_ascii_without_folding() {
    let epoch = "abcd0123456789ef";
    assert!(ocr_reads_exact_v16hex_tag("[Vabcd0123456789ef_1]", epoch));
    assert!(ocr_reads_exact_v16hex_tag(
        "header\n  [Vabcd0123456789ef_12]  \nfooter",
        epoch
    ));
    assert!(!ocr_reads_exact_v16hex_tag("[vabcd0123456789ef_1]", epoch));
    assert!(!ocr_reads_exact_v16hex_tag("[VabcdO123456789ef_1]", epoch));
    assert!(!ocr_reads_exact_v16hex_tag("[Vabcd0123456789ef_O]", epoch));
    assert!(!ocr_reads_exact_v16hex_tag("[Vаbcd0123456789ef_1]", epoch));
    assert!(!ocr_reads_exact_v16hex_tag("[Vabcd0123456789ef_1", epoch));
    assert!(!ocr_reads_exact_v16hex_tag("[Vabcd0123456789ef_]", epoch));
}

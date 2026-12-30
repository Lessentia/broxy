//! Live profile selection, emitted-byte verification and fail-closed proxy boundaries.

use std::{
    fs,
    io::{ErrorKind, Write},
    net::{Shutdown, SocketAddr, TcpListener},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use broxy_proxy::{ProxyServer, SessionDaemon, VisualMediaKind, VisualRequest, VisualResponse};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use visual_lab::{
    domain::ocr_profile::OcrProfile,
    shell::{
        ort_ocr::init_ort_env, raster_clean::inject_synthetic_exif_and_xmp_jpeg,
        visual_daemon::BoundUnixSocket,
    },
};

use super::{
    PDF_CANARIES, TestResult, build_e2e_fixtures,
    helpers::{
        anthropic_pdf_payload, bind_proxy, create_private_tmp_dir, openai_image_payload,
        openai_png_payload, post_json, proxy_settings, verify_upstream_pdf_clean_and_ocr,
        verify_upstream_png_clean,
    },
    live_exchange::LiveInputs,
    live_ocr_suite::load_ocr_engine,
    mock_gate2::MockGate2Server,
    spawn_mock_upstream,
};

fn assert_blocked(addr: SocketAddr, body: &str) -> TestResult {
    let response = post_json(addr, body)?;
    assert!(
        response.starts_with("HTTP/1.1 415 Unsupported Media Type"),
        "{response}"
    );
    Ok(())
}

// A listening TCP socket retains even a connection closed before sending a body.
fn assert_no_upstream(upstream: &TcpListener) -> TestResult {
    upstream.set_nonblocking(true)?;
    assert!(matches!(upstream.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock));
    Ok(())
}

const TIMEOUT_MS: u64 = 150;

fn assert_timeout(addr: SocketAddr, body: &str) -> TestResult {
    let started = Instant::now();
    assert_blocked(addr, body)?;
    assert!(started.elapsed() >= Duration::from_millis(TIMEOUT_MS));
    Ok(())
}

#[test]
fn visual_timeout_and_disconnect_never_contact_upstream() -> TestResult {
    let dir = create_private_tmp_dir("timeout")?;
    let gate = dir.join("g");
    let socket = dir.join("v");
    let gate2 = MockGate2Server::spawn(gate.clone())?;
    let stalled = BoundUnixSocket::bind(&socket)?;
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let session = SessionDaemon::spawn_default()?;
    let (config, options) = proxy_settings(upstream.local_addr()?, &gate, Some(socket), TIMEOUT_MS);
    let proxy = ProxyServer::bind_with_options(config, options, session.client())?;
    let body = anthropic_pdf_payload(b"%PDF-1.7\n");
    assert_timeout(proxy.local_addr(), &body)?;
    stalled.listener().set_nonblocking(true)?;
    let (wire, _) = stalled.listener().accept()?;
    wire.set_read_timeout(Some(Duration::from_secs(1)))?;
    let request: VisualRequest = serde_json::from_reader(wire)?;
    assert_eq!(request.media, VisualMediaKind::Pdf);
    let mut forged = serde_json::to_value(request)?;
    assert!(forged.get("ocr_profile").is_none());
    forged["ocr_profile"] = json!("dense-form");
    assert!(serde_json::from_value::<VisualRequest>(forged).is_err());
    drop(stalled);
    assert_blocked(proxy.local_addr(), &body)?;
    proxy.shutdown();
    session.shutdown();
    assert_no_upstream(&upstream)?;
    gate2.shutdown();
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
#[ignore = "requires local VISUAL_E2E_* ONNX models, runtime and Gate 2"]
fn live_dense_form_verifies_png_jpeg_and_multipage_pdf() -> TestResult {
    let inputs = LiveInputs::from_env()?;
    let dir = create_private_tmp_dir("dense")?;
    let socket = dir.join("v");
    let (daemon, _) = inputs.start(&socket, OcrProfile::DenseForm)?;
    let fx = build_e2e_fixtures()?;
    let jpeg = inject_synthetic_exif_and_xmp_jpeg(&fx.invoice.image, "JPEG_METADATA_CANARY")?;
    let (addr, stop, handle) = spawn_mock_upstream(["PNG".into(), "JPEG".into(), "PDF".into()])?;
    let session = SessionDaemon::spawn_default()?;
    let proxy = bind_proxy(addr, &inputs.gate2, Some(socket), session.client())?;
    for body in [
        openai_png_payload(&fx.png_0),
        openai_image_payload("image/jpeg", &jpeg),
        anthropic_pdf_payload(&fx.hostile_pdf_2p),
    ] {
        let response = post_json(proxy.local_addr(), &body)?;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    }
    proxy.shutdown();
    session.shutdown();
    drop(daemon);
    stop.store(true, Ordering::SeqCst);
    let received = handle.join().map_err(|_| "upstream panicked")?;
    let [png, jpeg, pdf] = received.as_slice() else {
        return Err("expected exactly three sanitized upstream requests".into());
    };
    let env = init_ort_env(&inputs.runtime)?;
    let mut ocr = load_ocr_engine(&env, &inputs.models)?;
    for raster in [png, jpeg] {
        verify_upstream_png_clean(raster, &fx.invoice.canaries, &mut ocr, false)?;
    }
    let mut canaries = PDF_CANARIES.to_vec();
    canaries.extend([
        fx.inn.as_str(),
        fx.rs.as_str(),
        fx.accountant.as_str(),
        "Соколова",
    ]);
    verify_upstream_pdf_clean_and_ocr(pdf, 2, &canaries, &mut ocr)?;
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
#[ignore = "requires local VISUAL_E2E_* ONNX models, runtime and Gate 2"]
fn live_dense_form_corruption_timeout_and_daemon_stop_never_contact_upstream() -> TestResult {
    let inputs = LiveInputs::from_env()?;
    let dir = create_private_tmp_dir("outages")?;
    let socket = dir.join("v");
    let (daemon, _) = inputs.start(&socket, OcrProfile::DenseForm)?;
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let session = SessionDaemon::spawn_default()?;
    let proxy = bind_proxy(
        upstream.local_addr()?,
        &inputs.gate2,
        Some(socket.clone()),
        session.client(),
    )?;
    let fx = build_e2e_fixtures()?;
    for body in [
        anthropic_pdf_payload(b"%PDF-1.7\ninvalid xref"),
        openai_png_payload(b"\x89PNG\r\n\x1a\ntruncated"),
        openai_png_payload(&fx.png_corrupt),
        openai_png_payload(&fx.png_blur),
    ] {
        assert_blocked(proxy.local_addr(), &body)?;
    }
    // Hold the single-threaded daemon on an unfinished frame, independent of OCR speed.
    let hold = UnixStream::connect(&socket)?;
    let short_session = SessionDaemon::spawn_default()?;
    let (config, options) = proxy_settings(
        upstream.local_addr()?,
        &inputs.gate2,
        Some(socket),
        TIMEOUT_MS,
    );
    let short = ProxyServer::bind_with_options(config, options, short_session.client())?;
    let valid = openai_png_payload(&fx.png_0);
    assert_timeout(short.local_addr(), &valid)?;
    short.shutdown();
    short_session.shutdown();
    drop(hold);
    drop(daemon);
    assert_blocked(proxy.local_addr(), &valid)?;
    proxy.shutdown();
    session.shutdown();
    assert_no_upstream(&upstream)?;
    fs::remove_dir_all(dir)?;
    Ok(())
}

fn reject_wire_override(socket: &Path, pdf: &[u8]) -> TestResult {
    let req = VisualRequest::new("profile-test".into(), VisualMediaKind::Pdf, pdf);
    let mut forged = serde_json::to_value(req)?;
    forged["ocr_profile"] = json!("dense-form");
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(&serde_json::to_vec(&forged)?)?;
    stream.shutdown(Shutdown::Write)?;
    let response: VisualResponse = serde_json::from_reader(stream)?;
    assert_eq!(response.verdict, "fail_closed");
    assert_eq!(response.reason.as_deref(), Some("malformed_request"));
    Ok(())
}

#[test]
#[ignore = "also requires VISUAL_E2E_FORMS_DIR with the Phase 2B forms and pages.json"]
fn live_only_a_daemon_restart_can_opt_into_dense_form() -> TestResult {
    let inputs = LiveInputs::from_env()?;
    let forms = PathBuf::from(std::env::var("VISUAL_E2E_FORMS_DIR")?);
    let manifest: Vec<Value> = serde_json::from_slice(&fs::read(forms.join("pages.json"))?)?;
    let name = "profit-p2.pdf";
    let entry = manifest
        .iter()
        .find(|row| row["file"] == name)
        .ok_or("missing form")?;
    let pdf = fs::read(forms.join(name))?;
    assert_eq!(entry["sha256"], format!("{:x}", Sha256::digest(&pdf)));
    let dir = create_private_tmp_dir("restart")?;
    let socket = dir.join("v");
    let session = SessionDaemon::spawn_default()?;
    let (addr, stop, handle) = spawn_mock_upstream(["PDF".into()])?;
    let proxy = bind_proxy(addr, &inputs.gate2, Some(socket.clone()), session.client())?;
    let body = anthropic_pdf_payload(&pdf);
    let (strict, _) = inputs.start(&socket, OcrProfile::Strict)?;
    reject_wire_override(&socket, &pdf)?;
    let mut forged: Value = serde_json::from_str(&body)?;
    forged["ocr_profile"] = json!("dense-form");
    assert_blocked(proxy.local_addr(), &forged.to_string())?;
    assert_blocked(proxy.local_addr(), &body)?;
    drop(strict);
    let (dense, _) = inputs.start(&socket, OcrProfile::DenseForm)?;
    let response = post_json(proxy.local_addr(), &body)?;
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    drop(dense);
    proxy.shutdown();
    session.shutdown();
    stop.store(true, Ordering::SeqCst);
    let received = handle.join().map_err(|_| "upstream panicked")?;
    let [only] = received.as_slice() else {
        return Err("only the operator-enabled DenseForm request should reach upstream".into());
    };
    let env = init_ort_env(&inputs.runtime)?;
    let mut ocr = load_ocr_engine(&env, &inputs.models)?;
    let (clean, _) = verify_upstream_pdf_clean_and_ocr(only, 1, &[], &mut ocr)?;
    assert!(clean != pdf, "upstream received the raw PDF");
    fs::remove_dir_all(dir)?;
    Ok(())
}

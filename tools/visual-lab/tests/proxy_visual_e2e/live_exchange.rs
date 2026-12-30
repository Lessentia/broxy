//! Strict-profile exchange through the daemon, proxy, and live Gate 2.

use broxy_proxy::{SessionDaemon, encode_base64};
use serde_json::json;
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::atomic::Ordering,
};
use visual_lab::{domain::ocr_profile::OcrProfile, shell::ort_ocr::init_ort_env};

use super::{
    E2eFixtures, PDF_CANARIES, TestResult, build_e2e_fixtures,
    helpers::{
        ChildGuard, anthropic_pdf_payload, bind_proxy, create_private_tmp_dir, openai_png_payload,
        post_json, spawn_visual_daemon, verify_upstream_pdf_clean_and_ocr,
        verify_upstream_png_clean,
    },
    live_ocr_suite::load_ocr_engine,
    mock_gate2::MockGate2Server,
    ocr_reads_exact_v16hex_tag, spawn_mock_upstream,
};

pub(super) struct LiveInputs {
    pub gate2: PathBuf,
    pub models: PathBuf,
    pub runtime: PathBuf,
    doc_ori: Option<String>,
    dinov2: Option<String>,
}

impl LiveInputs {
    pub fn from_env() -> Result<Self, std::env::VarError> {
        Ok(Self {
            gate2: std::env::var("VISUAL_E2E_GATE2_SOCKET")?.into(),
            models: std::env::var("VISUAL_E2E_MODELS_DIR")?.into(),
            runtime: std::env::var("VISUAL_E2E_RUNTIME")?.into(),
            doc_ori: std::env::var("VISUAL_E2E_DOC_ORI_MODEL").ok(),
            dinov2: std::env::var("VISUAL_E2E_DINOV2_MODEL").ok(),
        })
    }

    pub fn start(
        &self,
        socket: &Path,
        profile: OcrProfile,
    ) -> Result<(ChildGuard, String), Box<dyn std::error::Error>> {
        spawn_visual_daemon(
            socket,
            &self.gate2,
            &self.models,
            &self.runtime,
            self.doc_ori.as_deref(),
            self.dinov2.as_deref(),
            profile,
        )
    }
}

pub(super) fn run_strict() -> TestResult {
    let inputs = LiveInputs::from_env()?;
    let dir = create_private_tmp_dir("live-e2e")?;
    let visual_sock = dir.join("v.s");
    let (daemon, alias_epoch) = inputs.start(&visual_sock, OcrProfile::Strict)?;
    assert_eq!(alias_epoch.len(), 16);
    let fx = build_e2e_fixtures()?;
    let (upstream_addr, upstream_stop, srv) = spawn_mock_upstream([
        format!("Оплата согласована для [V{alias_epoch}_1]"),
        format!("Сверка 90: [V{alias_epoch}_1] и [V{alias_epoch}_6]"),
        format!("Сверка 180: [V{alias_epoch}_11]"),
        "PDF документ принят".to_owned(),
    ])?;

    let session = SessionDaemon::spawn_default()?;
    run_proxy_exchange(
        upstream_addr,
        &inputs.gate2,
        &visual_sock,
        &dir,
        &fx,
        &alias_epoch,
        &session,
    )?;
    drop(daemon);
    // Keep upstream listening through the Gate 2 outage.
    verify_live_gate2_outage_fails_closed(
        upstream_addr,
        &dir,
        &inputs.models,
        &inputs.runtime,
        inputs.doc_ori.as_deref(),
        &fx,
        &session,
    )?;
    session.shutdown();
    upstream_stop.store(true, Ordering::SeqCst);

    let received = srv.join().map_err(|_| "upstream thread panicked")?;
    verify_upstream_payloads(
        &received,
        &fx,
        &alias_epoch,
        &inputs.models,
        &inputs.runtime,
    )?;
    fs::remove_dir_all(&dir)?;
    Ok(())
}

fn run_proxy_exchange(
    upstream_addr: SocketAddr,
    gate2_sock: &Path,
    visual_sock: &Path,
    dir: &Path,
    fx: &E2eFixtures,
    epoch: &str,
    session: &SessionDaemon,
) -> TestResult {
    let proxy = bind_proxy(
        upstream_addr,
        gate2_sock,
        Some(visual_sock.to_owned()),
        session.client(),
    )?;
    let t1 = format!("[V{epoch}_1]");
    let t6 = format!("[V{epoch}_6]");
    let t11 = format!("[V{epoch}_11]");

    let r0 = post_json(proxy.local_addr(), &openai_png_payload(&fx.png_0))?;
    assert!(r0.starts_with("HTTP/1.1 200 OK"), "{r0}");
    assert!(!r0.contains(&t1) && r0.contains(&fx.inn), "0deg {t1}: {r0}");

    let r90 = post_json(proxy.local_addr(), &openai_png_payload(&fx.png_90))?;
    assert!(r90.starts_with("HTTP/1.1 200 OK"), "{r90}");
    assert!(r90.contains(&t1) && !r90.contains(&t6) && r90.contains(&fx.inn));

    let gem180 = json!({"contents": [{"role": "user", "parts": [
        {"inlineData": {"mimeType": "image/png", "data": encode_base64(&fx.png_180)}}
    ]}]});
    let r180 = post_json(proxy.local_addr(), &gem180.to_string())?;
    assert!(r180.starts_with("HTTP/1.1 200 OK"), "{r180}");
    assert!(!r180.contains(&t11) && r180.contains(&fx.inn));

    let rpdf = post_json(
        proxy.local_addr(),
        &anthropic_pdf_payload(&fx.hostile_pdf_2p),
    )?;
    assert!(rpdf.starts_with("HTTP/1.1 200 OK"), "{rpdf}");

    for bad in [&fx.png_blur, &fx.png_corrupt] {
        let resp = post_json(proxy.local_addr(), &openai_png_payload(bad))?;
        assert!(
            resp.starts_with("HTTP/1.1 415 Unsupported Media Type"),
            "{resp}"
        );
    }
    proxy.shutdown();

    for opt_sock in [None, Some(dir.join("m.s"))] {
        let p = bind_proxy(upstream_addr, gate2_sock, opt_sock, session.client())?;
        let resp = post_json(p.local_addr(), &openai_png_payload(&fx.png_0))?;
        assert!(
            resp.starts_with("HTTP/1.1 415 Unsupported Media Type"),
            "{resp}"
        );
        p.shutdown();
    }
    Ok(())
}

fn verify_live_gate2_outage_fails_closed(
    upstream_addr: SocketAddr,
    dir: &Path,
    models_dir: &Path,
    runtime: &Path,
    doc_ori: Option<&str>,
    fx: &E2eFixtures,
    session: &SessionDaemon,
) -> TestResult {
    let temp_g2_sock = dir.join("eg.s");
    let temp_vis_sock = dir.join("ev.s");
    let g2 = MockGate2Server::spawn(temp_g2_sock.clone())?;
    let (_vis_guard, _ep) = spawn_visual_daemon(
        &temp_vis_sock,
        &temp_g2_sock,
        models_dir,
        runtime,
        doc_ori,
        None,
        OcrProfile::Strict,
    )?;
    g2.shutdown();
    let p = bind_proxy(
        upstream_addr,
        &temp_g2_sock,
        Some(temp_vis_sock),
        session.client(),
    )?;
    let resp = post_json(p.local_addr(), &openai_png_payload(&fx.png_0))?;
    assert!(
        resp.starts_with("HTTP/1.1 415 Unsupported Media Type"),
        "live serve-visual with dead Gate 2 must fail closed 415: {resp}"
    );
    p.shutdown();
    Ok(())
}

fn verify_upstream_payloads(
    received: &[String],
    fx: &E2eFixtures,
    epoch: &str,
    models_dir: &Path,
    runtime: &Path,
) -> TestResult {
    assert_eq!(received.len(), 4);
    let env = init_ort_env(runtime)?;
    let mut ocr = load_ocr_engine(&env, models_dir)?;
    let ocr_png0 = verify_upstream_png_clean(
        received.first().ok_or("missing req0")?,
        &fx.invoice.canaries,
        &mut ocr,
        false,
    )?;
    assert!(
        ocr_reads_exact_v16hex_tag(&ocr_png0, epoch),
        "actual OCR must read exact full [V{epoch}_<n>] from emitted PNG pixels; got: {ocr_png0:?}"
    );
    let _ = verify_upstream_png_clean(
        received.get(1).ok_or("missing req1")?,
        &fx.invoice.canaries,
        &mut ocr,
        false,
    )?;
    let _ = verify_upstream_png_clean(
        received.get(2).ok_or("missing req2")?,
        &fx.invoice.canaries,
        &mut ocr,
        true,
    )?;
    let all_pdf_canaries = [
        PDF_CANARIES[0],
        PDF_CANARIES[1],
        PDF_CANARIES[2],
        PDF_CANARIES[3],
        PDF_CANARIES[4],
        fx.inn.as_str(),
        fx.rs.as_str(),
        fx.accountant.as_str(),
        "Соколова",
    ];
    let (_cdr_bytes, pdf_texts) = verify_upstream_pdf_clean_and_ocr(
        received.get(3).ok_or("missing req3")?,
        2,
        &all_pdf_canaries,
        &mut ocr,
    )?;
    assert!(
        pdf_texts
            .iter()
            .any(|t| ocr_reads_exact_v16hex_tag(t, epoch)),
        "actual OCR must read exact full [V{epoch}_<n>] from emitted PDF pixels; got: {pdf_texts:?}"
    );
    Ok(())
}

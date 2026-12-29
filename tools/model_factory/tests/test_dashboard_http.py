"""HTTP integration, security, CSRF, Zero-Trace, and static snapshot tests for Module D.

Uses pure Python 3.13 stdlib (unittest, http.client, urllib.request, ast, json, re).
Zero Python `assert` statements anywhere in this test module.
"""

from __future__ import annotations

import ast
import http.client
import json
from pathlib import Path
import re
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from model_factory.domain import privacy_guard
from model_factory.domain.types import (
    BacklogItem,
    BacklogStatus,
    ColabQuotaSnapshot,
    ColabRunRecord,
    ColabRunState,
    ComputeBackend,
    DatasetProvenance,
    DistillationInfo,
    EvalSnapshot,
    ExperimentRecord,
    ExportProof,
    FailureRootCause,
    ModelRole,
    ModelTrack,
    NextActionKind,
    NightlyBudgetPolicy,
    PlainCard,
    PrivacyViolationError,
    SuiteMetric,
    TrainingRunSpec,
    Verdict,
    VerificationReport,
)
from model_factory.shell.web_server import (
    DashboardHTTPServer,
    create_dashboard_server,
    render_static_snapshot_html,
)


class _StubDashboardStore:
    """In-memory test double implementing DashboardStoreProtocol."""

    def __init__(
        self,
        *,
        experiments: list[ExperimentRecord] | None = None,
        backlog: list[BacklogItem] | None = None,
        colab_runs: list[ColabRunRecord] | None = None,
        quota: ColabQuotaSnapshot | None = None,
        sync_status: list[dict[str, str]] | None = None,
        policy: NightlyBudgetPolicy | None = None,
    ) -> None:
        self._experiments = list(experiments or [])
        self._backlog = list(backlog or [])
        self._colab_runs = list(colab_runs or [])
        self._quota = quota
        self._sync_status = list(sync_status or [])
        self._policy = policy or NightlyBudgetPolicy()

    def list_experiments(
        self,
        *,
        track: ModelTrack | None = None,
        verdict: Verdict | None = None,
    ) -> list[ExperimentRecord]:
        result = list(self._experiments)
        if track is not None:
            result = [item for item in result if item.track == track]
        if verdict is not None:
            result = [item for item in result if item.verdict == verdict]
        return result

    def get_experiment(self, experiment_id: str) -> ExperimentRecord | None:
        for item in self._experiments:
            if item.experiment_id == experiment_id:
                return item
        return None

    def list_backlog(
        self,
        *,
        track: ModelTrack | None = None,
        status: BacklogStatus | None = None,
    ) -> list[BacklogItem]:
        result = list(self._backlog)
        if track is not None:
            result = [item for item in result if item.track == track]
        if status is not None:
            result = [item for item in result if item.status == status]
        return result

    def list_colab_runs(self, *, limit: int = 50) -> list[ColabRunRecord]:
        return list(self._colab_runs[:limit])

    def get_latest_quota(self) -> ColabQuotaSnapshot | None:
        return self._quota

    def list_sync_status(self) -> list[dict[str, str]]:
        return [dict(entry) for entry in self._sync_status]

    def get_nightly_policy(self) -> NightlyBudgetPolicy:
        return self._policy


def _make_experiment(
    *,
    experiment_id: str,
    name_ru: str,
    track: ModelTrack = ModelTrack.GATE2_152FZ,
    role: ModelRole = ModelRole.STUDENT,
    verdict: Verdict = Verdict.BASELINE_CHAMPION,
    date_utc: str = "2026-04-10T10:00:00Z",
    leaks: int = 12,
    clean_fp: int = 1,
    fast_exit: float = 0.91,
    baseline_leaks: int | None = 16,
    distill_usd: float = 0.0,
    extra_summary: str = "Проверен на эталонных тестах без утечек.",
) -> ExperimentRecord:
    baseline_eval = (
        EvalSnapshot(
            snapshot_id=f"{experiment_id}-base",
            role=role,
            calibration_mode="frozen",
            vmhwm_mib=410.0,
            model_size_mib=132.4,
            latency_p50_ms=14.2,
            latency_p95_ms=24.8,
            canary_recall_leaks=baseline_leaks,
            canary_fullspan_misses=6,
            canary_cascade_leaks=0,
            canary_clean_fp=2,
            canary_clean_fast_exit_rate=0.87,
        )
        if baseline_leaks is not None
        else None
    )
    candidate_eval = EvalSnapshot(
        snapshot_id=f"{experiment_id}-cand",
        role=role,
        baseline_id=f"{experiment_id}-base" if baseline_leaks is not None else None,
        calibration_mode="frozen",
        vmhwm_mib=398.5,
        model_size_mib=128.0,
        latency_p50_ms=13.5,
        latency_p95_ms=22.1,
        leak_overlaps=0,
        blind_exam_touched=False,
        canary_recall_leaks=leaks,
        canary_fullspan_misses=4,
        canary_cascade_leaks=0,
        canary_clean_fp=clean_fp,
        canary_clean_fast_exit_rate=fast_exit,
        suites=(
            SuiteMetric(
                suite_id="ru_canary_v1",
                leaks=leaks,
                leaks_total=200,
                clean_fp=clean_fp,
                clean_total=200,
                fast_exit_rate=fast_exit,
            ),
        ),
        export_proof=ExportProof(
            method="SmoothQuant V7c",
            model_size_mib=128.0,
            matmul_int_count=48,
            excluded_nodes=("/risk/Gemm", "/risk/Gemm_MatMul", "/bio/MatMul"),
            excluded_nodes_quantized=0,
            per_channel=True,
            reduce_range=True,
            ort_1_32_parity_ok=True,
        ),
    )
    verification = VerificationReport(
        experiment_id=experiment_id,
        baseline_id=f"{experiment_id}-base" if baseline_leaks is not None else None,
        verdict=verdict,
        checkpoint_feasible=True,
        promotion_ready=(verdict == Verdict.PROMOTE_CANDIDATE),
        primary_cause=FailureRootCause.NONE if verdict != Verdict.HOLD else FailureRootCause.DATA_WALL,
        contributing_causes=(),
        failed_gates=() if verdict != Verdict.HOLD else ("canary_recall_leaks",),
        passed_gates=("vmhwm_budget", "zero_leak_overlap", "smoothquant_v7c"),
        missing_metrics=(),
        metric_deltas={"canary_recall_leaks": leaks - (baseline_leaks or leaks)},
        summary_ru=extra_summary,
        lessons_ru=("Проверен баланс между полнотой и ложными срабатываниями.",),
        return_trigger_ru="Вернуться после сбора свежей Zero-CoT синтетики по сложным срезам.",
        next_action=(
            NextActionKind.KEEP_CHAMPION
            if verdict == Verdict.BASELINE_CHAMPION
            else NextActionKind.GENERATE_ZEROCOT_DATASET
        ),
        next_action_detail_ru="Продолжить отбор кандидатов на закрытом эталоне.",
    )
    plain_card = PlainCard(
        experiment_id=experiment_id,
        title_ru=name_ru,
        verdict_badge_ru="Текущий чемпион" if verdict == Verdict.BASELINE_CHAMPION else "На доработке",
        user_benefit_ru="Меньше пропусков персональных данных в прокси и без лишних блокировок.",
        section_1_model_role_ru="Локальный фильтр Gate 2 проверяет исходящие запросы на ПДн по 152-ФЗ.",
        section_2_before_state_ru="До прогона базовая модель допускала больше утечек на редких шаблонах.",
        section_3_dataset_ru="Использована только чистая синтетика с зелёными лицензиями, 0 реальных ПДн.",
        section_4_training_ru="Обучение прошло на Colab T4 с фиксированным seed и контролем памяти.",
        section_5_distillation_ru="Дистилляция DeepSeek в режиме Zero-CoT без сохранения цепочек рассуждений.",
        section_6_result_explainer_ru=extra_summary,
        lessons_ru=("Узкое место — сложные составные адреса и сокращения.",),
        return_trigger_ru="Перезапуск при появлении 2000 новых триплетов Zero-CoT.",
        next_step_ru="Сгенерировать целевой батч Zero-CoT и прогнать верификацию.",
        style_lint_passed=True,
    )
    return ExperimentRecord(
        experiment_id=experiment_id,
        name_ru=name_ru,
        track=track,
        role=role,
        date_utc=date_utc,
        verdict=verdict,
        primary_cause=verification.primary_cause,
        contributing_causes=(),
        artifact_sha256="abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        source_report_ref="docs/engineering/knowledge/MODEL-EXPERIMENTS-LEDGER.md",
        user_value_ru="Надёжная защита запросов пользователя без задержки ответа.",
        before_summary_ru="Базовая версия до целевого дообучения.",
        after_summary_ru=extra_summary,
        dataset=DatasetProvenance(
            name="synth_152fz_clean_v1",
            sources=("synthetic_generator",),
            licenses=("Apache-2.0",),
            row_count=12000,
            dedup_summary_ru="Дедупликация MinHash, пересечение с тестами 0.",
            leak_overlaps=0,
            real_pii_count=0,
        ),
        training=TrainingRunSpec(
            backend=ComputeBackend.COLAB_T4,
            hardware_label="Colab T4 16GB",
            duration_seconds=2400.0,
            cu_spent=1.47,
            method_ru="Дообучение с дистилляцией и квантизацией SmoothQuant V7c.",
        ),
        distillation=DistillationInfo(
            used=distill_usd > 0.0,
            provider="deepseek" if distill_usd > 0.0 else "none",
            mode="zero_cot" if distill_usd > 0.0 else "none",
            why_ru="Усиление редких краевых случаев без реальных ПДн.",
            cost_usd=distill_usd,
            reasoning_tokens_saved=0,
            gain_before_after_ru="Снижение утечек на целевых срезах.",
        ),
        baseline_eval=baseline_eval,
        candidate_eval=candidate_eval,
        verification=verification,
        plain_card=plain_card,
    )


def _make_sample_store() -> _StubDashboardStore:
    exp_champ = _make_experiment(
        experiment_id="g2-v6a-champion",
        name_ru="Gate 2 v6a · Студент SmoothQuant V7c",
        track=ModelTrack.GATE2_152FZ,
        verdict=Verdict.BASELINE_CHAMPION,
        date_utc="2026-04-08T12:00:00Z",
        leaks=12,
        clean_fp=1,
        fast_exit=0.92,
        baseline_leaks=18,
    )
    exp_hold = _make_experiment(
        experiment_id="g2-r7-hold",
        name_ru="Gate 2 R7 · Пробный студент Zero-CoT",
        track=ModelTrack.GATE2_152FZ,
        verdict=Verdict.HOLD,
        date_utc="2026-04-11T12:00:00Z",
        leaks=15,
        clean_fp=2,
        fast_exit=0.89,
        baseline_leaks=12,
        distill_usd=0.2074,
    )
    exp_sec = _make_experiment(
        experiment_id="sec-bw-v1",
        name_ru="Секреты Bitwarden · Быстрый классификатор",
        track=ModelTrack.SECRETS_BITWARDEN,
        role=ModelRole.CLASSIFIER,
        verdict=Verdict.PROMOTE_CANDIDATE,
        date_utc="2026-04-12T12:00:00Z",
        leaks=1,
        clean_fp=0,
        fast_exit=0.98,
        baseline_leaks=4,
    )
    backlog = [
        BacklogItem(
            backlog_id="bk-p0-zerocot",
            priority="P0",
            track=ModelTrack.GATE2_152FZ,
            role=ModelRole.STUDENT,
            status=BacklogStatus.READY,
            title_ru="Целевой цикл Zero-CoT для сложных адресов",
            user_benefit_ru="Убирает пропуски в составных адресах и банковских реквизитах.",
            hypothesis_ru="2000 синтетических триплетов закроют разрыв без роста ложных.",
            recommended_backend=ComputeBackend.COLAB_T4,
            estimated_cu=1.47,
            estimated_usd=0.21,
            estimated_minutes=45,
            prerequisites_ru=("Проверенный манифест датасета",),
            drop_reason_ru=None,
            return_trigger_ru="Готово к первому пилотному запуску на Ступени 2.",
        ),
        BacklogItem(
            backlog_id="bk-arch-large",
            priority="ARCHIVED",
            track=ModelTrack.VISUAL_OCR,
            role=ModelRole.OCR_VISUAL,
            status=BacklogStatus.DROPPED,
            title_ru="Тяжёлая визуальная модель 7B",
            user_benefit_ru="Распознавание сканов документов на клиенте.",
            hypothesis_ru="Слишком тяжёлая для лимита памяти 512 MiB.",
            recommended_backend=ComputeBackend.COLAB_L4,
            estimated_cu=3.62,
            estimated_usd=0.0,
            estimated_minutes=60,
            prerequisites_ru=(),
            drop_reason_ru="Превышает бюджет памяти VmHWM <= 512 MiB.",
            return_trigger_ru="Вернуться, если появится квантизация < 250 MiB.",
        ),
    ]
    quota = ColabQuotaSnapshot(
        captured_at_utc="2026-04-12T15:00:00Z",
        balance_cu=84.50,
        usage_rate_cu_hr=0.0,
        active_assignments=0,
        active_session_names=(),
        source="colab_cli",
    )
    runs = [
        ColabRunRecord(
            run_id="run-001",
            backlog_id="bk-p0-zerocot",
            experiment_id="g2-r7-hold",
            job_uuid="11111111-2222-3333-4444-555555555555",
            session_name="mf-t4-001",
            backend=ComputeBackend.COLAB_T4,
            state=ColabRunState.RELEASED,
            started_at_utc="2026-04-11T10:00:00Z",
            finished_at_utc="2026-04-11T10:42:00Z",
            wall_budget_s=2400,
            elapsed_s=2520.0,
            estimated_cu=1.47,
            before_cu=86.0,
            after_cu=84.50,
            actual_cu_spent=1.50,
            post_active_assignments=0,
        )
    ]
    sync_status = [
        {"source": "model_experiments_ledger", "status": "ok", "detail": "Синхронизировано 3 записи"},
        {"source": "wave6_ml", "status": "unavailable", "detail": "Каталог отсутствует в рабочем дереве"},
    ]
    return _StubDashboardStore(
        experiments=[exp_champ, exp_hold, exp_sec],
        backlog=backlog,
        colab_runs=runs,
        quota=quota,
        sync_status=sync_status,
        policy=NightlyBudgetPolicy(),
    )


class _RunningServerFixture:
    def __init__(self, server: DashboardHTTPServer) -> None:
        self.server = server
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)

    def __enter__(self) -> DashboardHTTPServer:
        self._thread.start()
        return self.server

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        _ = (exc_type, exc, tb)
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=5.0)


class TestDashboardHttp(unittest.TestCase):
    def _assert_security_headers(self, headers: object) -> None:
        csp = headers.get("Content-Security-Policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertIn("style-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn("unsafe-inline", csp.lower())
        self.assertNotIn("unsafe-eval", csp.lower())
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("Referrer-Policy"), "no-referrer")
        self.assertEqual(headers.get("Cache-Control"), "no-store")

    def _raw_request(
        self,
        port: int,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
        try:
            req_headers = dict(headers or {})
            if "Host" not in req_headers:
                req_headers["Host"] = f"127.0.0.1:{port}"
            conn.putrequest(method, path, skip_host=True)
            for key, value in req_headers.items():
                conn.putheader(key, value)
            if body is not None:
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders()
            if body is not None:
                conn.send(body)
            resp = conn.getresponse()
            raw_body = resp.read()
            resp_headers = {k: v for k, v in resp.getheaders()}
            return resp.status, resp_headers, raw_body
        finally:
            conn.close()

    def test_rejects_non_loopback_hosts(self) -> None:
        store = _make_sample_store()
        for bad_host in ("0.0.0.0", "localhost", "::1", "127.0.0.2", "192.168.1.10", ""):
            with self.subTest(host=bad_host):
                with self.assertRaises(ValueError):
                    create_dashboard_server(store, host=bad_host, port=0)

    def test_wrong_host_header_rejected_with_403(self) -> None:
        store = _make_sample_store()
        server = create_dashboard_server(store, host="127.0.0.1", port=0)
        with _RunningServerFixture(server) as srv:
            for bad_host in (
                "evil.example",
                f"localhost:{srv.bound_port}",
                "127.0.0.1:9999",
                "0.0.0.0:8765",
            ):
                with self.subTest(bad_host=bad_host):
                    status, headers, body = self._raw_request(
                        srv.bound_port,
                        "GET",
                        "/api/overview",
                        headers={"Host": bad_host},
                    )
                    self.assertEqual(status, 403)
                    self._assert_security_headers(headers)
                    payload = json.loads(body.decode("utf-8"))
                    self.assertEqual(payload.get("error"), "forbidden_host")

    def test_all_get_routes_security_and_content(self) -> None:
        store = _make_sample_store()
        server = create_dashboard_server(store, host="127.0.0.1", port=0)
        with _RunningServerFixture(server) as srv:
            base_url = f"http://127.0.0.1:{srv.bound_port}"

            # 1. GET /
            with urlopen(Request(f"{base_url}/")) as resp:
                self.assertEqual(resp.status, 200)
                self._assert_security_headers(resp.headers)
                index_body = resp.read().decode("utf-8")
                self.assertIn(f'<meta name="factory-csrf" content="{srv.csrf_token}">', index_body)
                self.assertEqual(privacy_guard.scan_text(index_body, location="/"), ())
                self.assertNotIn("http://", index_body)
                self.assertNotIn("https://", index_body)

            # 2. Static assets + path traversal rejection
            for static_path in ("/static/styles.css", "/static/app.js"):
                with urlopen(Request(f"{base_url}{static_path}")) as resp:
                    self.assertEqual(resp.status, 200)
                    self._assert_security_headers(resp.headers)
                    asset_text = resp.read().decode("utf-8")
                    self.assertGreater(len(asset_text), 200)
                    self.assertEqual(privacy_guard.scan_text(asset_text, location=static_path), ())

            status_trav, headers_trav, _ = self._raw_request(
                srv.bound_port, "GET", "/static/../shell/web_server.py"
            )
            self.assertEqual(status_trav, 404)
            self._assert_security_headers(headers_trav)

            # 3. GET /api/overview
            with urlopen(Request(f"{base_url}/api/overview")) as resp:
                self.assertEqual(resp.status, 200)
                self._assert_security_headers(resp.headers)
                overview_raw = resp.read().decode("utf-8")
                self.assertEqual(privacy_guard.scan_text(overview_raw, location="/api/overview"), ())
                overview = json.loads(overview_raw)
                self.assertEqual(overview["counts"]["total_experiments"], 3)
                self.assertEqual(overview["champion"]["experiment_id"], "g2-v6a-champion")
                self.assertEqual(overview["nightly_forecast"]["reserve_cu"], 25.0)
                self.assertAlmostEqual(overview["nightly_forecast"]["spendable_cu"], 59.5, places=2)
                self.assertEqual(len(overview["ladder"]), 3)
                self.assertEqual(overview["zero_trace_shield"]["bind_host"], "127.0.0.1")

            # 4. GET /api/experiments + filters
            with urlopen(Request(f"{base_url}/api/experiments")) as resp:
                self.assertEqual(resp.status, 200)
                self._assert_security_headers(resp.headers)
                all_exps = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(all_exps["count"], 3)
                self.assertIsNotNone(all_exps["experiments"][0]["plain_card"])

            with urlopen(
                Request(f"{base_url}/api/experiments?track=gate2_152fz&verdict=HOLD")
            ) as resp:
                self.assertEqual(resp.status, 200)
                filtered = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(filtered["count"], 1)
                self.assertEqual(filtered["experiments"][0]["experiment_id"], "g2-r7-hold")

            # 5. GET /api/experiments/<id> and 404
            with urlopen(Request(f"{base_url}/api/experiments/g2-v6a-champion")) as resp:
                self.assertEqual(resp.status, 200)
                self._assert_security_headers(resp.headers)
                detail = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(detail["experiment_id"], "g2-v6a-champion")
                self.assertIn("section_6_result_explainer_ru", detail["plain_card"])

            with self.assertRaises(HTTPError) as missing_ctx:
                urlopen(Request(f"{base_url}/api/experiments/does-not-exist"))
            self.assertEqual(missing_ctx.exception.code, 404)
            self._assert_security_headers(missing_ctx.exception.headers)

            # 6. GET /api/backlog + filter
            with urlopen(Request(f"{base_url}/api/backlog?status=ready")) as resp:
                self.assertEqual(resp.status, 200)
                self._assert_security_headers(resp.headers)
                backlog_data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(backlog_data["count"], 1)
                self.assertEqual(backlog_data["items"][0]["backlog_id"], "bk-p0-zerocot")

            # 7. GET /api/colab/status
            with urlopen(Request(f"{base_url}/api/colab/status")) as resp:
                self.assertEqual(resp.status, 200)
                self._assert_security_headers(resp.headers)
                colab_data = json.loads(resp.read().decode("utf-8"))
                self.assertAlmostEqual(colab_data["quota"]["balance_cu"], 84.50, places=2)
                self.assertEqual(len(colab_data["runs"]), 1)
                self.assertIn("colab_t4", colab_data["cu_rates_per_hour"])

            # 8. GET /api/export/static-snapshot
            with urlopen(Request(f"{base_url}/api/export/static-snapshot")) as resp:
                self.assertEqual(resp.status, 200)
                self._assert_security_headers(resp.headers)
                snap_html = resp.read().decode("utf-8")
                self.assertIn("<!doctype html>", snap_html.lower())
                self.assertIn("<svg", snap_html)
                self.assertEqual(
                    privacy_guard.scan_text(snap_html, location="/api/export/static-snapshot"), ()
                )

    def test_post_csrf_origin_and_cooldown(self) -> None:
        store = _make_sample_store()
        fake_now = [100.0]
        refresh_calls = [0]
        sync_calls = [0]

        def on_refresh() -> ColabQuotaSnapshot:
            refresh_calls[0] += 1
            return ColabQuotaSnapshot(
                captured_at_utc="2026-04-12T16:00:00Z",
                balance_cu=82.25,
                usage_rate_cu_hr=0.0,
                active_assignments=0,
                source="colab_cli",
            )

        def on_sync() -> dict[str, str]:
            sync_calls[0] += 1
            return {"synced": "ok"}

        server = create_dashboard_server(
            store,
            host="127.0.0.1",
            port=0,
            on_refresh_colab=on_refresh,
            on_sync_sources=on_sync,
            refresh_cooldown_s=5.0,
            clock=lambda: fake_now[0],
        )
        with _RunningServerFixture(server) as srv:
            valid_origin = f"http://127.0.0.1:{srv.bound_port}"

            # Missing CSRF token -> 403
            st_no_tok, hdr_no_tok, body_no_tok = self._raw_request(
                srv.bound_port,
                "POST",
                "/api/colab/refresh",
                headers={"Origin": valid_origin},
            )
            self.assertEqual(st_no_tok, 403)
            self._assert_security_headers(hdr_no_tok)
            self.assertEqual(json.loads(body_no_tok.decode("utf-8"))["error"], "invalid_csrf_token")

            # Wrong CSRF token -> 403
            st_bad_tok, _, _ = self._raw_request(
                srv.bound_port,
                "POST",
                "/api/sync",
                headers={"Origin": valid_origin, "X-Factory-Token": "wrong-" + "value"},
            )
            self.assertEqual(st_bad_tok, 403)

            # Mismatched Origin with valid token -> 403
            st_bad_orig, hdr_bad_orig, body_bad_orig = self._raw_request(
                srv.bound_port,
                "POST",
                "/api/colab/refresh",
                headers={
                    "Origin": "https://evil.example",
                    "X-Factory-Token": srv.csrf_token,
                },
            )
            self.assertEqual(st_bad_orig, 403)
            self._assert_security_headers(hdr_bad_orig)
            self.assertEqual(json.loads(body_bad_orig.decode("utf-8"))["error"], "forbidden_origin")

            # Valid POST /api/colab/refresh -> 200
            st_ok, hdr_ok, body_ok = self._raw_request(
                srv.bound_port,
                "POST",
                "/api/colab/refresh",
                headers={"Origin": valid_origin, "X-Factory-Token": srv.csrf_token},
            )
            self.assertEqual(st_ok, 200)
            self._assert_security_headers(hdr_ok)
            self.assertAlmostEqual(json.loads(body_ok.decode("utf-8"))["quota"]["balance_cu"], 82.25)
            self.assertEqual(refresh_calls[0], 1)

            # Immediate second POST /api/colab/refresh -> 429 cooldown
            fake_now[0] = 102.0
            st_429, hdr_429, body_429 = self._raw_request(
                srv.bound_port,
                "POST",
                "/api/colab/refresh",
                headers={"Origin": valid_origin, "X-Factory-Token": srv.csrf_token},
            )
            self.assertEqual(st_429, 429)
            self._assert_security_headers(hdr_429)
            self.assertEqual(json.loads(body_429.decode("utf-8"))["error"], "rate_limited")
            self.assertEqual(refresh_calls[0], 1)

            # After cooldown passes -> 200 again
            fake_now[0] = 106.0
            st_ok2, _, _ = self._raw_request(
                srv.bound_port,
                "POST",
                "/api/colab/refresh",
                headers={"Origin": valid_origin, "X-Factory-Token": srv.csrf_token},
            )
            self.assertEqual(st_ok2, 200)
            self.assertEqual(refresh_calls[0], 2)

            # Valid POST /api/sync -> 200
            st_sync, hdr_sync, body_sync = self._raw_request(
                srv.bound_port,
                "POST",
                "/api/sync",
                headers={"Origin": valid_origin, "X-Factory-Token": srv.csrf_token},
            )
            self.assertEqual(st_sync, 200)
            self._assert_security_headers(hdr_sync)
            self.assertEqual(json.loads(body_sync.decode("utf-8"))["status"], "ok")
            self.assertEqual(sync_calls[0], 1)

    def test_post_returns_503_when_callbacks_not_configured(self) -> None:
        store = _make_sample_store()
        server = create_dashboard_server(store, host="127.0.0.1", port=0)
        with _RunningServerFixture(server) as srv:
            valid_origin = f"http://127.0.0.1:{srv.bound_port}"
            for path in ("/api/colab/refresh", "/api/sync"):
                st, hdr, _ = self._raw_request(
                    srv.bound_port,
                    "POST",
                    path,
                    headers={"Origin": valid_origin, "X-Factory-Token": srv.csrf_token},
                )
                self.assertEqual(st, 503)
                self._assert_security_headers(hdr)

    def test_zero_trace_wire_guard_blocks_synthetic_secret(self) -> None:
        leaked_secret = "".join(("sk", "-", "test", "-", "1234567890abcdef1234"))
        tainted_exp = _make_experiment(
            experiment_id="tainted-exp",
            name_ru="Заражённый тест",
            extra_summary=f"Случайный токен {leaked_secret} не должен попасть в HTTP.",
        )
        store = _StubDashboardStore(experiments=[tainted_exp])
        server = create_dashboard_server(store, host="127.0.0.1", port=0)
        with _RunningServerFixture(server) as srv:
            status, headers, raw_body = self._raw_request(srv.bound_port, "GET", "/api/experiments")
            self.assertEqual(status, 500)
            self._assert_security_headers(headers)
            decoded = raw_body.decode("utf-8")
            self.assertNotIn(leaked_secret, decoded)
            self.assertEqual(json.loads(decoded), {"error": "privacy_guard_blocked"})

            # Static snapshot endpoint also fails closed without leaking bytes
            st_snap, hdr_snap, raw_snap = self._raw_request(
                srv.bound_port, "GET", "/api/export/static-snapshot"
            )
            self.assertEqual(st_snap, 500)
            self._assert_security_headers(hdr_snap)
            self.assertNotIn(leaked_secret, raw_snap.decode("utf-8"))
            self.assertEqual(json.loads(raw_snap.decode("utf-8")), {"error": "privacy_guard_blocked"})

        with self.assertRaises(PrivacyViolationError):
            render_static_snapshot_html(store)

    def test_static_snapshot_html_self_contained_and_clean(self) -> None:
        store = _make_sample_store()
        snapshot = render_static_snapshot_html(store)
        self.assertIn("<!doctype html>", snapshot.lower())
        self.assertIn("<style>", snapshot)
        self.assertIn("<svg", snapshot)
        self.assertIn("Gate 2 v6a", snapshot)
        self.assertIn("Целевой цикл Zero-CoT", snapshot)
        self.assertIsNone(re.search(r"https?://", snapshot, re.IGNORECASE))
        privacy_guard.assert_clean_text(snapshot, location="test_static_snapshot")

    def test_zero_ast_assert_nodes_in_module_d_python_files(self) -> None:
        root = Path(__file__).resolve().parent.parent
        files = [
            root / "src" / "model_factory" / "shell" / "web_server.py",
            root / "tests" / "test_dashboard_http.py",
        ]
        for file_path in files:
            tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
            assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
            self.assertEqual(
                len(assert_nodes),
                0,
                msg=f"Found forbidden ast.Assert in {file_path}",
            )


if __name__ == "__main__":
    unittest.main()

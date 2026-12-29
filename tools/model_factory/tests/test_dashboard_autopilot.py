"""Loopback and offline dashboard contracts for closed-loop cycles and autopilot."""

from __future__ import annotations

import ast
import http.client
import json
from pathlib import Path
import re
import unittest
from unittest.mock import Mock

from model_factory.domain.types import PrivacyViolationError, ValidationError
from model_factory.shell.web_server import create_dashboard_server, render_static_snapshot_html

if __package__:
    from .test_dashboard_http import _RunningServerFixture, _make_sample_store
else:
    from test_dashboard_http import _RunningServerFixture, _make_sample_store


ACTION = "/api/autopilot/action"
CYCLES = [{
    "cycle_id": "round-17",
    "state": "recorded",
    "plan": {"target_slices": [{"slice_id": "dates"}], "backend": "colab_t4"},
    "synth_summary": {"accepted_triplets": 723},
    "actual_cu_spent": 1.45,
    "actual_usd_spent": 0.0723,
    "verdict": "HOLD",
    "produced_experiment_id": "g2-r7-hold",
    "followup_backlog_id": "next-18",
}]
SNAPSHOT = {
    "config": {"mode": "ARMED_LIVE", "min_reserve_cu": 26},
    "state": {"total_ticks": 1},
    "decision": {
        "active_window": "night", "status": "PAUSED_BUDGET", "reason_ru": "Достигнут лимит.",
        "window_cu_used": 4.5, "window_cu_cap": 4.5, "daily_cu_used": 6, "daily_cu_cap": 10,
        "window_usd_used": 0.12345, "window_usd_cap": 0.25,
        "daily_usd_used": 0.4, "daily_usd_cap": 0.5,
    },
    "recent_ticks": [{
        "timestamp_utc": "2026-12-29T23:01:00Z", "window": "night", "status": "READY",
        "decision": {"effective_dry_run": True, "selected_backlog_id": "task-17"},
        "cu_spent": 0, "usd_spent": 0, "reason_ru": "Тест завершён.",
    }],
}


def _private_marker() -> str:
    return "".join(("-" * 5, "BEGIN ", "PRIVATE ", "KEY", "-" * 5))


class TestDashboardAutopilot(unittest.TestCase):
    def start_server(self, **kwargs):
        server = create_dashboard_server(_make_sample_store(), port=0, **kwargs)
        self.server = self.enterContext(_RunningServerFixture(server))

    def request(self, path, *, body=None, headers=None, status=200):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.bound_port, timeout=5)
        request_headers = {}
        if body is not None:
            request_headers = {
                "Origin": self.server.expected_origin,
                "X-Factory-Token": self.server.csrf_token,
                "Content-Type": "application/json",
            }
            if not isinstance(body, bytes):
                body = json.dumps(body).encode()
        for key, value in (headers or {}).items():
            if value is None:
                request_headers.pop(key)
            else:
                request_headers[key] = value
        try:
            connection.request("GET" if body is None else "POST", path, body, request_headers)
            response = connection.getresponse()
            raw = response.read().decode()
            self.assertEqual(response.status, status)
            self.assertIn("script-src 'self'", response.getheader("Content-Security-Policy"))
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
            if status == 429:
                self.assertEqual(response.getheader("Retry-After"), "5")
            if response.headers.get_content_type() == "text/html":
                return raw
            self.assertEqual(response.headers.get_content_type(), "application/json")
            return json.loads(raw)
        finally:
            connection.close()

    def test_safe_defaults_and_unconfigured_action(self):
        self.start_server()
        self.assertEqual(self.request("/api/cycles"), {"configured": False, "cycles": []})
        data = self.request("/api/autopilot")
        self.assertIs(data["configured"], False)
        self.assertEqual(data["autopilot"]["config"]["mode"], "DISARMED")
        self.assertEqual(data["autopilot"]["decision"]["status"], "DISARMED")
        self.assertEqual(self.request(ACTION, body={"action": "dry_tick"}, status=503),
                         {"error": "autopilot_not_configured"})

    def test_providers_and_download(self):
        self.start_server(cycles_provider=lambda: tuple(CYCLES), autopilot_provider=lambda: SNAPSHOT)
        self.assertIn('data-actions="unavailable"', self.request("/"))
        self.assertEqual(self.request("/api/cycles"), {"cycles": CYCLES, "configured": True})
        self.assertEqual(self.request("/api/autopilot"), {"autopilot": SNAPSHOT, "configured": True})
        self.check_snapshot(self.request("/api/export/static-snapshot"))

    def test_live_panel_starts_locked_and_uses_local_assets(self):
        self.start_server(autopilot_provider=lambda: SNAPSHOT, autopilot_action_cb=Mock())
        page = self.request("/")
        self.assertIn('data-actions="available"', page)
        self.assertRegex(page, r'<fieldset id="autopilot-controls"[^>]* disabled>')
        self.assertRegex(page, r'<button [^>]*data-action="arm_live"[^>]* disabled>')
        self.assertNotRegex(page, r'<input [^>]*id="owner-approval"[^>]* checked')
        self.assertEqual(set(re.findall(r'data-action="([a-z_]+)"', page)),
                         {"arm_live", "arm_dry_run", "disarm", "reset_breaker", "dry_tick"})
        self.assertEqual(re.findall(r'<script[^>]*>', page), ['<script src="/static/app.js" defer>'])
        self.assertNotRegex(page.lower(), r'\sonclick\s*=')
        web = Path(__file__).resolve().parents[1] / "src/model_factory/web"
        script = (web / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", script)
        self.assertNotIn(chr(0x2014), page + script)

    def test_host_origin_and_token(self):
        callback = Mock()
        self.start_server(autopilot_action_cb=callback)
        for path in ("/api/cycles", "/api/autopilot", ACTION):
            with self.subTest(path=path):
                body = {"action": "dry_tick"} if path == ACTION else None
                self.request(path, body=body, headers={"Host": "127.0.0.1:1"}, status=403)
        for key, value in (("Origin", None), ("Origin", "http://127.0.0.1:1"),
                           ("X-Factory-Token", None), ("X-Factory-Token", "wrong")):
            with self.subTest(key=key, value=value):
                self.request(ACTION, body={"action": "dry_tick"}, headers={key: value}, status=403)
        callback.assert_not_called()

    def test_invalid_inputs_do_not_dispatch_or_consume_cooldown(self):
        callback = Mock(return_value={"ok": True})
        self.start_server(autopilot_action_cb=callback)
        body = b'{"action":"dry_tick"}'.ljust(8192)
        for media in (None, "text/plain", "application/jsonp"):
            self.request(ACTION, body=body, headers={"Content-Type": media}, status=415)
        self.request(ACTION, body=body + b" ", status=413)
        for invalid in (
            b"", b"{", b"\xff", b'{"action":"dry_tick","value":NaN}',
            b'{"action":"dry_tick","action":"arm_dry_run"}', [], {}, {"action": []},
            {"action": "unknown"}, {"action": "arm_live"},
            {"action": "dry_tick", "note": [_private_marker()]},
            {"action": "disarm", "note": "".join(("sample", "@", "invalid.test"))},
            {"action": "arm_dry_run", "extra": {"reasoning_content": "x"}},
        ):
            self.request(ACTION, body=invalid, status=400)
        for wrong in (False, 1, "true", None):
            self.request(ACTION, body={"action": "arm_live", "owner_approved_steps_1_2": wrong},
                         status=400)
        callback.assert_not_called()
        self.request(ACTION, body=body, headers={"Content-Type": "application/json; charset=utf-8"})
        callback.assert_called_once_with("dry_tick", {"action": "dry_tick"})

    def test_all_actions_and_shared_cooldown(self):
        callback = Mock(return_value={"status": "ok"})
        now = 0.0
        self.start_server(autopilot_action_cb=callback, clock=lambda: now,
                          on_refresh_colab=_make_sample_store().get_latest_quota)
        for action in ("arm_dry_run", "arm_live", "disarm", "reset_breaker", "dry_tick"):
            data = {"action": action}
            if action == "arm_live":
                data["owner_approved_steps_1_2"] = True
            self.assertEqual(self.request(ACTION, body=data), {"status": "ok"})
            callback.assert_called_with(action, data)
            response = self.request(ACTION, body=data, status=429)
            self.assertEqual(response, {"error": "rate_limited", "retry_after_s": 5.0})
            self.request("/api/colab/refresh", body=b"", status=429)
            now += 5.0
        self.assertEqual(callback.call_count, 5)

    def test_guard_blocks_dirty_get_export_and_action_results(self):
        dirty = {"nested": [_private_marker()]}
        self.start_server(cycles_provider=lambda: [dirty], autopilot_provider=lambda: dirty,
                          autopilot_action_cb=lambda *_: dirty)
        for path in ("/api/cycles", "/api/autopilot", "/api/export/static-snapshot", ACTION):
            with self.subTest(path=path):
                body = {"action": "dry_tick"} if path == ACTION else None
                self.assertEqual(self.request(path, body=body, status=500),
                                 {"error": "privacy_guard_blocked"})

    def test_callback_errors_do_not_disclose_details(self):
        detail = "private diagnostics " + _private_marker()
        callback = Mock(side_effect=[ValidationError(detail), RuntimeError(detail)])
        self.start_server(autopilot_action_cb=callback, refresh_cooldown_s=0)
        result = self.request(ACTION, body={"action": "arm_dry_run"}, status=400)
        self.assertEqual(result["error"], "validation_error")
        self.assertTrue(result["message"])
        self.assertNotIn("private diagnostics", result["message"])
        self.assertNotIn(_private_marker(), result["message"])
        self.assertEqual(self.request(ACTION, body={"action": "disarm"}, status=500),
                         {"error": "internal_server_error"})

    def check_snapshot(self, page):
        match = re.search(r'<template id="snapshot-data">(.*?)</template>', page, re.S)
        self.assertIsNotNone(match)
        embedded = json.loads(match.group(1))
        self.assertEqual(embedded["cycles"], CYCLES)
        self.assertEqual(embedded["autopilot"], SNAPSHOT)
        self.assertEqual(embedded["overview"]["counts"]["total_experiments"], 3)
        visible = page.replace(match.group(), "")
        for text in ("round-17", "dates", "723", "1.45", "0.0723", "next-18", "task-17",
                     "Достигнут лимит.", "0.12345", "26 CU", "Тест завершён.",
                     'href="#experiment-g2-r7-hold"', 'id="experiment-g2-r7-hold"',
                     "только для чтения", "<fieldset disabled"):
            self.assertIn(text, visible)
        self.assertEqual(visible.count("<progress"), 4)
        self.assertNotIn("<script", page.lower())
        self.assertNotIn("factory-csrf", page)

    def test_static_snapshot_escapes_html_and_guards_structured_data(self):
        store = _make_sample_store()
        self.check_snapshot(render_static_snapshot_html(store, cycles=CYCLES, autopilot_snapshot=SNAPSHOT))
        hostile = "</template><script>alert(1)</script>&"
        page = render_static_snapshot_html(store, cycles=[{"cycle_id": hostile}])
        self.assertNotIn("<script", page)
        self.assertIn("&lt;script&gt;", page)
        data = re.search(r'<template id="snapshot-data">(.*?)</template>', page, re.S)
        self.assertEqual(json.loads(data.group(1))["cycles"][0]["cycle_id"], hostile)
        with self.assertRaises(PrivacyViolationError):
            key = "".join(("proxy", "_token"))
            render_static_snapshot_html(store, autopilot_snapshot={"state": {key: "x"}})

    def test_no_optimizable_asserts(self):
        tests = Path(__file__).resolve().parent
        for path in (Path(__file__), tests.parent / "src/model_factory/shell/web_server.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            self.assertFalse(any(isinstance(node, ast.Assert) for node in ast.walk(tree)))


if __name__ == "__main__":
    unittest.main()

"""Offline contract tests. No DeepSeek credentials, shell scripts or network required."""

from __future__ import annotations

import ast
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch

from model_factory.domain.cycle_spec import build_zerocot_spec_from_deficits
from model_factory.domain.types import PrivacyViolationError, SliceDeficit, ValidationError
from model_factory.shell import zerocot_synth as synth


MONDAY = datetime(2026, 12, 28, tzinfo=UTC)
LICENSE = "CC0-1.0 / synthetic-zero-pii"
STRATUM = "zc_01_regional_clean"


def spec_for(count=7):
    return build_zerocot_spec_from_deficits(
        "trial", [SliceDeficit("regional_clean", "demo", "Тест", 1, 10, "clean_fp")],
        created_at_utc=MONDAY.isoformat(), min_triplets_per_slice=count, max_triplets_per_slice=count,
    )


def row(label="А"):
    return {
        "private_text": f"Заявитель [ИМЯ] {label}",
        "clean_text": f"Сведения о регионе {label}",
        "counterfactual_text": f"Сведения об учреждении {label}",
        "stratum_id": STRATUM,
    }


def response(*rows):
    return {
        "usage": {
            "prompt_cache_hit_tokens": 3, "prompt_cache_miss_tokens": 7,
            "prompt_tokens": 10, "completion_tokens": 9,
        },
        "choices": [{"message": {"content": json.dumps({"triplets": rows})}, "finish_reason": "stop"}],
    }


def private_samples():
    return (
        "".join(("sk", "-", "Z" * 25)),
        "".join(("-" * 5, "BEGIN RSA ", "PRIVATE KEY", "-" * 5)),
        "".join(("manager", "@", "fictional-corp", ".ru")),
        "".join(("x", "@", "fictional-corp", ".ru")),
        "".join(("+7", " (916) ", "555", "-44-33")),
        "".join(("7707", "083", "893")),
        "".join(("версия 34 ", "7707", "083", "893")),
        "".join(("ИНН ", "5001", "0073", "2259")),
        "".join(("112-", "233-", "445 ", "95")),
        "".join(("112", "233", "445", "95")),
    )


class ZeroCotTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.out = self.root / "run"
        self.spec = spec_for()
        self.transport = Mock(return_value=response(row()))

    def generate(self, **kwargs):
        options = dict(
            max_budget_usd=0.1, allowed_write_roots=[self.root],
            transport_fn=self.transport, now_fn=lambda: MONDAY,
        )
        options.update(kwargs)
        return synth.run_zerocot_synthesis(self.spec, self.out, **options)

    def ledger(self):
        return [json.loads(line) for line in (self.out / "spend_ledger.jsonl").read_text().splitlines()]

    def on_disk(self):
        return b"".join(path.read_bytes() for path in self.root.rglob("*") if path.is_file())

    def test_exact_rates_utc_boundaries_and_no_drift(self):
        usage = response()["usage"]
        for hour in range(24):
            for day in range(7):
                instant = MONDAY + timedelta(days=day, hours=hour)
                expected = day < 5 and hour in (1, 2, 3, 6, 7, 8, 9)
                self.assertEqual(synth.is_peak_utc(instant), expected)
        cost = synth.compute_call_cost_nusd(usage, peak=False)
        self.assertEqual(cost, 6459)
        self.assertEqual(synth.compute_call_cost_nusd(usage, peak=True), 12918)
        self.assertEqual(sum(cost for _ in range(1_000_000)), 6_459_000_000)
        self.assertEqual(synth.estimate_upper_bound_nusd(10, 2500), 3_003_000)
        for invalid in (-1, True, 1.1):
            with self.assertRaises(ValidationError):
                synth.compute_call_cost_nusd(dict(usage, completion_tokens=invalid), peak=True)

    def test_budget_reservation_exact_boundary_and_spec_cap(self):
        self.spec = spec_for(24)
        self.transport.side_effect = TimeoutError()
        self.generate()
        reserve = self.ledger()[0]["reserved_nusd"]
        self.transport.reset_mock(side_effect=True)
        for i, cap in enumerate((0, (reserve - 1) / 10**9, reserve / 10**9)):
            self.out = self.root / str(i)
            receipt = self.generate(max_budget_usd=cap)
            self.assertEqual(receipt.status, "budget_capped")
            self.assertEqual(receipt.calls_attempted, int(i == 2))
            self.assertEqual(receipt.committed_nusd, 6459 if i == 2 else 0)
        self.spec = replace(self.spec, hard_usd_cap=0.0)
        self.out = self.root / "spec_cap"
        self.assertEqual(self.generate().status, "budget_capped")
        self.assertEqual(self.transport.call_count, 1)

    def test_marker_before_transport_and_no_retry_after_timeout(self):
        observed = []

        def timeout(_payload):
            marker = next((self.out / "calls").glob("*.sent"))
            observed.append((marker.name, json.loads(marker.read_text())["reserved_nusd"]))
            raise TimeoutError("NEVER_PERSIST_EXCEPTION")

        self.transport.side_effect = timeout
        first = self.generate()
        resumed = self.generate()
        self.assertEqual(self.transport.call_count, 1)
        self.assertEqual(observed, [("call_00000.sent", first.committed_nusd)])
        self.assertGreater(first.committed_nusd, 0)
        self.assertEqual(len(self.ledger()), 1)
        self.assertEqual(self.ledger()[0]["error"], "transport_error")
        self.assertEqual(first.committed_nusd, self.ledger()[0]["reserved_nusd"])
        self.assertEqual(resumed.committed_nusd, first.committed_nusd)
        self.assertEqual((resumed.status, resumed.calls_failed, resumed.actual_nusd), ("failed", 1, 0))
        self.assertNotIn(b"NEVER_PERSIST_EXCEPTION", self.on_disk())

    def test_one_nusd_short_then_exact_funds_for_second_call(self):
        self.spec = spec_for(8)
        self.generate(transport_fn=Mock(side_effect=TimeoutError))
        reserve = self.ledger()[0]["reserved_nusd"]
        self.out = self.root / "threshold"
        self.transport.side_effect = [response(row()), response(row("Б"))]
        required = 6459 + reserve
        capped = self.generate(max_budget_usd=(required - 1) / 10**9)
        self.assertEqual((capped.status, capped.calls_attempted), ("budget_capped", 1))
        self.transport.assert_called_once()
        resumed = self.generate(max_budget_usd=required / 10**9)
        self.assertEqual((resumed.calls_attempted, resumed.committed_nusd), (2, 12918))
        self.assertEqual(self.transport.call_count, 2)
        self.assertNotEqual(self.ledger()[0]["request_sha256"], self.ledger()[1]["request_sha256"])

    def test_crash_with_only_marker_charges_reserve_before_next_send(self):
        self.spec = spec_for(15)
        self.transport.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.generate()
        marker = next((self.out / "calls").glob("*.sent"))
        reserve = json.loads(marker.read_text())["reserved_nusd"]
        self.transport.reset_mock(side_effect=True)
        for _ in range(2):
            result = self.generate(max_budget_usd=reserve / 10**9)
            self.assertEqual(result.status, "budget_capped")
            self.assertEqual((result.committed_nusd, result.calls_failed), (reserve, 1))
            self.assertEqual(len(self.ledger()), 1)
        self.transport.assert_not_called()

    def test_empty_marker_is_never_resent(self):
        self.generate(dry_run=True)
        (self.out / "calls" / "call_00000.sent").touch(mode=0o600)
        first = self.generate()
        self.assertEqual(first.rejected_counts, {"unsettled_marker": 1})
        self.assertEqual(first.committed_nusd, self.ledger()[0]["reserved_nusd"])
        self.assertGreater(first.committed_nusd, 0)
        self.assertEqual(first, self.generate())
        self.transport.assert_not_called()

    def test_crash_after_rows_before_settlement_never_releases_reservation(self):
        replace_file = synth.os.replace

        def interrupt_ledger(src, dest):
            if Path(dest).name == "spend_ledger.jsonl":
                raise KeyboardInterrupt
            return replace_file(src, dest)

        with patch.object(synth.os, "replace", side_effect=interrupt_ledger), self.assertRaises(KeyboardInterrupt):
            self.generate()
        self.assertTrue(list((self.out / "calls").glob("*.jsonl")))
        resumed = self.generate()
        self.assertEqual(resumed.accepted_triplets, 0)
        self.assertEqual(resumed.committed_nusd, self.ledger()[0]["reserved_nusd"])
        self.assertFalse(list(self.root.rglob("*.tmp")))
        self.transport.assert_called_once()

    def test_spend_ledger_excludes_text_and_detects_modified_rows(self):
        result = self.generate()
        self.assertNotIn(b"private_text", Path(result.spend_ledger_path).read_bytes())
        path = next((self.out / "calls").glob("*.jsonl"))
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaises(ValidationError):
            self.generate()
        self.transport.assert_called_once()

    def test_invalid_http_and_incomplete_usage_keep_full_reservation(self):
        invalid = response(row())
        invalid["usage"]["prompt_tokens"] = 999
        for idx, reply in enumerate((None, {"error": "unsafe"}, dict(response(row()), status_code=503), invalid)):
            self.out = self.root / str(idx)
            self.transport.return_value = reply
            result = self.generate()
            self.assertEqual(result.committed_nusd, self.ledger()[0]["reserved_nusd"])
            self.assertEqual(result.actual_nusd, 0)
            if idx < 3:
                self.assertEqual((result.calls_failed, result.accepted_triplets), (1, 0))
            self.generate()
            self.assertEqual(self.transport.call_count, idx + 1)

    def test_reasoning_anywhere_rejects_entire_call_without_trace(self):
        trace = "UNWRITABLE_TRACE"
        bad = {"reasoning_content": trace}
        direct = response(row())
        direct["choices"][0]["message"].update(bad)
        extra = response(row())
        extra["choices"].append({"message": bad})
        replies = [direct, extra, dict(response(row()), meta=[bad]), response(row(), dict(row("Б"), **bad))]
        for i, reply in enumerate(replies):
            self.out = self.root / str(i)
            self.transport.return_value = reply
            result = self.generate()
            self.assertGreater(result.rejected_counts["reasoning_content_non_empty"], 0)
            self.assertEqual((result.accepted_triplets, result.reasoning_tokens_stored), (0, 0))
            self.assertNotIn(trace.encode(), self.on_disk())

    def test_all_prompts_checked_before_first_send_including_dry_run(self):
        target = self.spec.targets[0]
        for leak in private_samples():
            with self.subTest(size=len(leak)):
                self.spec = replace(spec_for(), targets=(replace(target, prompt_focus_ru=leak),))
                for dry_run in (False, True):
                    with self.assertRaises(PrivacyViolationError):
                        self.generate(dry_run=dry_run)
        self.transport.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_private_fields_and_invalid_triplet_schema_are_never_persisted(self):
        bad = [dict(row(str(i)), clean_text=s) for i, s in enumerate(private_samples())]
        bad.extend([{}, None, dict(row(), stratum_id="wrong"), dict(row(), clean_text="  "),
                    dict(row(), clean_text=row()["private_text"]), dict(row(), extra="surprise"),
                    dict(row(), private_text="a" * 10000), dict(row(), clean_text="reasoning_content")])
        for i in range(0, len(bad), 8):
            self.out = self.root / str(i)
            chunk = bad[i:i + 8]
            self.transport.return_value = response(*chunk)
            result = self.generate()
            self.assertEqual(result.accepted_triplets, 0)
            self.assertGreaterEqual(result.rejected_triplets, len(chunk))
        for value in private_samples():
            self.assertNotIn(value.encode(), self.on_disk())

    def test_dedup_exclusion_resume_and_output_hash(self):
        self.spec = spec_for(8)
        valid = dict(row(), private_text="".join(("demo", "@", "example.com")))
        duplicate = dict(valid, clean_text="  СВЕДЕНИЯ   о регионе а ")
        excluded = row("Б")
        digest = synth.triplet_sha256(excluded)
        self.transport.side_effect = [response(valid, duplicate, excluded), response(valid, row("В"))]
        first = self.generate(forbidden_hashes=[digest])
        second = self.generate(known_eval_hashes=[digest])
        self.assertEqual(self.transport.call_count, 2)
        self.assertEqual(first, second)
        self.assertEqual(second.accepted_triplets, 2)
        self.assertEqual(second.rejected_counts["duplicate"], 2)
        self.assertEqual(second.rejected_counts["forbidden_hash"], 1)
        self.assertEqual(second.stratum_counts, {STRATUM: 2})
        data = Path(second.output_jsonl_path).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), second.output_jsonl_sha256)
        self.assertEqual([json.loads(line)["license"] for line in data.splitlines()], [LICENSE] * 2)
        self.assertEqual(second.licenses, (LICENSE,))
        self.assertEqual(second.actual_nusd, 2 * 6459)
        self.assertEqual(second.actual_usd, second.actual_nusd / 10**9)
        for path in self.out.rglob("*"):
            self.assertEqual(path.stat().st_mode & 0o777, 0o700 if path.is_dir() else 0o600)

    def test_payload_and_private_manifest(self):
        self.spec = replace(spec_for(1), batch_size=3, model="deepseek-chat")
        result = self.generate(now_fn=lambda: MONDAY + timedelta(hours=3))
        self.assertEqual((result.status, result.actual_nusd), ("completed", 12918))
        body = self.transport.call_args.args[0]
        self.assertEqual(body["model"], self.spec.model)
        self.assertEqual(body["thinking"], {"type": "disabled"})
        self.assertEqual(body["batch_size"], 3)
        self.assertLessEqual(body["max_tokens"], 2500)
        self.assertTrue(0 <= body["temperature"] <= 2)
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o700)
        self.assertEqual(json.loads((self.out / "synth_manifest.json").read_text()), result.to_dict())

    def test_dry_run_skips_transport_and_validates_receipt(self):
        with patch.object(synth, "load_deepseek_transport") as loader:
            self.generate(dry_run=True, transport_fn=None)
            loader.assert_not_called()
        result = self.generate(dry_run=True)
        self.transport.assert_not_called()
        self.assertFalse(list(self.out.rglob("*.sent")))
        self.assertEqual((result.status, result.calls_attempted, result.committed_nusd), ("dry_run", 0, 0))
        manifest = json.loads((self.out / "synth_manifest.json").read_text())
        self.assertEqual(synth.ZeroCotSynthReceipt.from_dict(manifest), result)
        for edit in ({"reasoning_tokens_stored": 1}, {"zero_real_pii": False}, {"committed_nusd": -1}):
            with self.assertRaises((ValidationError, PrivacyViolationError)):
                synth.ZeroCotSynthReceipt.from_dict(manifest | edit)

    def test_invalid_specs_paths_and_budget_fail_before_transport(self):
        for edit in ({"model": "other"}, {"thinking_mode": "enabled"}, {"real_pii_allowed": True},
                     {"reasoning_tokens_persisted": 1}, {"batch_size": False}, {"green_licenses": ()}):
            self.spec = replace(spec_for(), **edit)
            with self.assertRaises((ValidationError, PrivacyViolationError)):
                self.generate()
        self.spec = spec_for()
        for limit in (True, -0.1, float("nan"), float("inf")):
            with self.assertRaises(ValidationError):
                self.generate(max_budget_usd=limit)
        with self.assertRaises(PrivacyViolationError):
            self.generate(allowed_write_roots=[self.root / "other"])
        self.out.mkdir(mode=0o700)
        (self.out / "spend_ledger.jsonl").symlink_to(self.root / "untouched")
        with self.assertRaises(PrivacyViolationError):
            self.generate()
        self.transport.assert_not_called()

    def test_script_transport_stdin_only_and_no_fallback_on_ambiguous_failure(self):
        with (patch.object(Path, "home", return_value=self.root),
              patch.object(Path, "is_file", return_value=True),
              patch.object(synth.subprocess, "run") as run,
              patch.object(synth.urllib.request, "urlopen") as urlopen):
            script = self.root / "transport.sh"
            send = synth.load_deepseek_transport(script)
            run.return_value.stdout = json.dumps(response(row())).encode()
            self.assertEqual(send({"model": self.spec.model}), response(row()))
            self.assertEqual(run.call_args.args[0], ["bash", str(script)])
            self.assertEqual(json.loads(run.call_args.kwargs["input"]), {"model": self.spec.model})
            self.assertEqual(set(run.call_args.kwargs["env"]), {"HOME", "PATH"})
            self.assertIs(run.call_args.kwargs["stderr"], synth.subprocess.DEVNULL)
            run.side_effect = TimeoutError("PRIVATE_FAILURE_DETAIL")
            with self.assertRaises(RuntimeError) as caught:
                send({})
            self.assertIsNone(caught.exception.__context__)
            self.assertNotIn("PRIVATE_FAILURE_DETAIL", str(caught.exception))
            urlopen.assert_not_called()
            self.assertEqual(run.call_count, 2)

    def test_urllib_transport_keeps_key_out_of_url_errors_and_redirects(self):
        fake = "synthetic-test-value"
        endpoint = "https://api.deepseek.com/chat/completions"
        with (patch.object(Path, "home", return_value=self.root),
              patch.object(synth.subprocess, "run") as run,
              patch.object(synth.urllib.request, "urlopen") as urlopen):
            reply = MagicMock(status=200)
            reply.geturl.return_value = endpoint
            reply.read.return_value = json.dumps(response(row())).encode()
            urlopen.return_value.__enter__.return_value = reply
            send = synth.load_deepseek_transport(self.root / "missing")
            for use_env in (True, False):
                config = "".join(("export DEEPSEEK_", "API_", "KEY", "='", fake, "'\n")) if use_env else fake
                with (patch.object(Path, "is_file", return_value=use_env),
                      patch.object(Path, "read_text", autospec=True, return_value=config) as read):
                    self.assertEqual(send({}), response(row()))
                    name = "env" if use_env else "api_key"
                    self.assertEqual(read.call_args.args[0], self.root / ".config/deepseek" / name)
                request = urlopen.call_args.args[0]
                self.assertEqual(request.full_url, endpoint)
                self.assertNotIn("Authorization", request.headers)
                self.assertEqual(request.get_header("Authorization"), "Bearer " + fake)
                self.assertNotIn(fake.encode(), request.data)
            urlopen.side_effect = OSError(fake)
            with patch.object(Path, "read_text", return_value=fake), self.assertRaises(RuntimeError) as caught:
                send({})
            self.assertIsNone(caught.exception.__context__)
            self.assertNotIn(fake, str(caught.exception))
            run.assert_not_called()

    def test_raw_json_duplicate_reasoning_keys_cannot_hide_a_trace(self):
        with patch.object(Path, "home", return_value=self.root), patch.object(Path, "is_file", return_value=True):
            send = synth.load_deepseek_transport()
        with (patch.object(synth.subprocess, "run") as run,
              patch.object(synth.urllib.request, "urlopen") as urlopen):
            run.return_value.stdout = (
                b'{"reasoning_content":"HIDDEN_TRACE","reasoning_content":null,"choices":[]}'
            )
            result = self.generate(transport_fn=send)
            self.assertEqual(result.rejected_counts, {"reasoning_content_non_empty": 1})
            self.assertNotIn(b"HIDDEN_TRACE", self.on_disk())
            self.assertEqual(run.call_count, 1)
            urlopen.assert_not_called()

    def test_overrun_blocks_more_calls_even_after_resume(self):
        self.spec = spec_for(24)
        reply = response(row())
        reply["usage"]["completion_tokens"] = 10000
        self.transport.return_value = reply
        for _ in range(2):
            result = self.generate()
            self.assertEqual(result.status, "failed")
            self.assertEqual(result.committed_nusd, 6_001_059)
            self.assertEqual(result.actual_nusd, result.committed_nusd)
            self.assertEqual(result.accepted_triplets, 0)
        self.transport.assert_called_once()

    def test_concurrent_writer_excluded_and_ledger_corruption_blocks_sends(self):
        nested = Mock()
        exceptions = []

        def invoke(_payload):
            try:
                self.generate(transport_fn=nested)
            except BlockingIOError as exc:
                exceptions.append(exc)
            return response(row())

        self.transport.side_effect = invoke
        self.generate()
        self.assertEqual(len(exceptions), 1)
        nested.assert_not_called()
        path = self.out / "spend_ledger.jsonl"
        entry = self.ledger()[0] | {"committed_nusd": 0}
        path.write_text(json.dumps(entry) + "\n")
        with self.assertRaises(ValidationError):
            self.generate()
        self.transport.assert_called_once()

    def test_per_stratum_targets_and_clean_replay(self):
        self.spec = spec_for(1)
        second = replace(self.spec.targets[0], stratum_id="zc_02_other", batch_calls_b8=2)
        self.spec = replace(self.spec, targets=(*self.spec.targets, second), total_calls_b8=3,
                            total_target_accepted_triplets=2, total_raw_triplets=4)
        self.transport.side_effect = [
            response(row(), row("Б")), response(dict(row("В"), stratum_id=second.stratum_id)),
        ]
        first = self.generate()
        self.assertEqual(first.status, "completed")
        self.assertEqual(first.stratum_counts, {STRATUM: 1, second.stratum_id: 1})
        self.assertEqual(self.generate(), first)
        self.assertEqual(self.transport.call_count, 2)

    def test_zero_assert_statements(self):
        for source in (Path(synth.__file__), Path(__file__)):
            tree = ast.parse(source.read_text(encoding="utf-8"))
            self.assertFalse(any(isinstance(node, ast.Assert) for node in ast.walk(tree)))

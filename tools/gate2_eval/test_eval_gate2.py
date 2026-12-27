"""Offline boundary and scoring regressions. No provider connections."""
import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import eval_gate2 as gate


class OfflineEval(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = gate.load_and_validate_corpus(gate.DEFAULT_CORPUS)

    def setUp(self):
        self.req = dict(gate.build_request(self.cases[0]), text="аб аб", protected_handles=[])
        self.span = gate._baseline_span(0, 2, self.req["text"], "DIRECT_PII", "MASK_ENTITY")

    def verify(self, **changes):
        payload = dict(protocol=gate.PROTOCOL_ID, request_id=self.req["request_id"],
                       verdict="sensitive", spans=[self.span])
        return gate.verify_response(self.req, json.dumps(payload | changes), 0)

    def test_bad_field_types_are_rejected(self):
        self.assertTrue(self.verify().ok)
        for field, value in (("risk_class", []), ("transform", {}), ("confidence", True),
                             ("confidence", "0.9"), ("start", False), ("end", 2.0)):
            with self.subTest(field=field, value=value):
                result = self.verify(spans=[self.span | {field: value}])
                self.assertEqual(result.error_code, "MALFORMED_OUTPUT")
        for change in (dict(verdict=[]), dict(preserved_handles=[{}]), dict(spans=[None])):
            self.assertEqual(self.verify(**change).error_code, "MALFORMED_OUTPUT")
        for handles in ([""], None, "аб"):
            self.req["protected_handles"] = handles
            self.assertEqual(self.verify().error_code, "MALFORMED_OUTPUT")

    @patch.object(gate.http.client, "HTTPConnection")
    def test_provider_resolves_all_unicode_occurrences_and_checks_explicit_positions(self, conn):
        provider = gate.make_openai_compat_provider("http://localhost", "mock")
        resp = conn.return_value.getresponse.return_value
        resp.status = 200

        def call(spans):
            content = json.dumps(dict(verdict="sensitive", spans=spans))
            resp.read.return_value = json.dumps({"choices": [{"message": {"content": content}}]}).encode()
            raw, timed_out, _ = provider(self.req, {})
            return gate.verify_response(self.req, raw, 0, timed_out)

        for bad in ([None], None, [self.span | {"risk_class": []}], [self.span | {"start": None}]):
            self.assertEqual(call(bad).error_code, "MALFORMED_OUTPUT")
        sub = {k: v for k, v in self.span.items() if k not in ("start", "end")}
        self.assertEqual(call([sub | {"confidence": 1}, sub | {"confidence": True}]).error_code, "MALFORMED_OUTPUT")
        self.assertEqual(call([sub, self.span | {"start": False}]).error_code, "MALFORMED_OUTPUT")
        for spans in ([sub, sub], [sub, self.span], [self.span, sub]):
            self.assertEqual([s["start"] for s in call(spans).accepted_spans], [0, 3])
        self.assertEqual([s["start"] for s in call([self.span]).accepted_spans], [0])
        self.req["text"] = "ааа"
        self.assertEqual([s["start"] for s in call([sub | {"substring": "аа"}]).accepted_spans], [0, 1])
        self.req["text"] = "аб" * 65
        self.assertTrue(call([sub]).fail_closed)

    def test_all_unavailable_has_no_score(self):
        report = gate.evaluate(self.cases, lambda *_: (None, False, 0), "none")
        self.assertEqual(report["evaluated_cases"], 0)
        self.assertEqual(report["fail_closed_count"], len(self.cases))
        for key in ("exact_span", "relaxed_span"):
            self.assertIsNone(report[key]["f1"])
        with redirect_stdout(io.StringIO()) as output:
            gate.print_report(report)
        self.assertIn("N/A", output.getvalue())
        control = gate.evaluate(self.cases, gate.provider_mock_oracle, "oracle")
        self.assertEqual(control["evaluated_cases"], len(self.cases))
        self.assertEqual(control["exact_span"]["f1"], 1.0)

    def test_later_protected_occurrence_counts_once(self):
        case = dict(self.cases[0], text="аб аб", protected_handles=[], must_preserve=["аб"], gold_spans=[])
        def provider(req, _):
            span = dict(self.span, start=3, end=5)
            payload = dict(protocol=gate.PROTOCOL_ID, request_id=req["request_id"],
                           verdict="sensitive", spans=[span])
            return json.dumps(payload), False, 0
        report = gate.evaluate([case], provider, "second")
        self.assertEqual(report["fail_closed_count"], 0)
        self.assertEqual(report["over_redaction_rate"], 1.0)

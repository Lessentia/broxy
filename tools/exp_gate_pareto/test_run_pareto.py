import unittest

from run_pareto import run_stage0_naive, span_covered


class ParetoCoverage(unittest.TestCase):
    def test_every_byte_of_every_occurrence_is_required(self):
        self.assertFalse(span_covered("Alpha Beta Gamma", "Alpha Beta Gamma", [(6, 10)]))
        self.assertFalse(span_covered("аб аб", "аб", [(0, 4)]))
        self.assertTrue(span_covered("аб аб", "аб", [(0, 4), (5, 9)]))
        self.assertFalse(span_covered("aaa", "aa", [(0, 2)]))
        self.assertTrue(span_covered("aaa", "aa", [(0, 2), (2, 3)]))
        self.assertFalse(span_covered("abc", "abc", [(0, 1), (2, 3)]))
        self.assertFalse(span_covered("abc", "absent", [(0, 3)]))
        self.assertFalse(span_covered("abc", "", [(0, 3)]))
        with self.assertRaises(ValueError):
            span_covered("аб", "аб", [(0, 5)])

    def test_naive_offsets_refer_to_decoded_utf8_bytes(self):
        for encoding in ("utf8", "cp1251"):
            row = {"encoding": encoding, "text": "Я INN 1234567890"}
            hits, _ = run_stage0_naive(row)
            self.assertEqual(hits, [(3, 17)])
            self.assertTrue(span_covered(row["text"], "1234567890", hits))

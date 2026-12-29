"""Check CLI dispatch without preparing a batch or invoking a transport."""
import contextlib
import importlib
import io
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


class FlashArgs(unittest.TestCase):
    def test_main_commands_do_not_start_with_invalid_arguments(self):
        for series, default in [("r5", 8), ("r6", 12)]:
            with patch.object(sys, "path", sys.path.copy()), contextlib.ExitStack() as stack:
                sys.path.insert(0, str(Path(__file__).resolve().parent / series))
                script = importlib.import_module("flash_" + series)
                commands = {name: stack.enter_context(patch.object(script, "cmd_" + name))
                            for name in ("prepare", "decode", "submit")}
                for cmd in commands:
                    for flag, code in [("--help", 0), ("--typo", 2), ("extra", 2), ("0", 2)]:
                        with self.subTest(series=series, cmd=cmd, flag=flag):
                            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                                with self.assertRaises(SystemExit) as caught:
                                    script.main([cmd, flag])
                            self.assertEqual(caught.exception.code, code)
                for command in commands.values():
                    command.assert_not_called()
                script.main(["submit"])
                commands["submit"].assert_called_once_with(default)
                script.main(["submit", "3"])
                commands["submit"].assert_called_with(3)

    def test_topups_parse_before_preparing_jobs(self):
        scripts = {"r5": ("comm", "topup"), "r6": ("addr_v2", "pat_topup", "pat_v2", "topup2")}
        with patch.object(sys, "path", sys.path.copy()), patch.object(subprocess, "run", side_effect=AssertionError("transport")):
            for series, names in scripts.items():
                sys.path.insert(0, str(Path(__file__).resolve().parent / series))
                common = importlib.import_module("flash_" + series)
                for name in names:
                    script = importlib.import_module(f"flash_{series}_{name}")
                    target = (Path, "mkdir") if series == "r5" else (script, "Batch")
                    with patch.object(*target, side_effect=AssertionError("premature preparation")):
                        for flag, code in [("--help", 0), ("--typo", 2), ("--decode", 2)]:
                            with self.subTest(script=name, flag=flag), patch.object(sys, "argv", [name, flag]):
                                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                                    with self.assertRaises(SystemExit) as caught:
                                        script.main()
                                self.assertEqual(caught.exception.code, code)
                self.assertFalse(common.parse_decode_only([]))
                self.assertTrue(common.parse_decode_only(["--decode-only"]))

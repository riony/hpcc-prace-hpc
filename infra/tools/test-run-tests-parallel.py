#!/usr/bin/env python3
"""Offline unit tests for infra/tools/run-tests-parallel.py."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest

SCRIPT = Path(__file__).resolve().parent / "run-tests-parallel.py"
spec = importlib.util.spec_from_file_location("run_tests_parallel", SCRIPT)
MOD = importlib.util.module_from_spec(spec)
spec.loader.exec_module(MOD)


class ParallelRunnerTests(unittest.TestCase):
    def test_parse_command_handles_inline_env_overrides(self):
        argv, env = MOD.parse_command("FOO=bar BAZ=1 python3 tools/example.py --flag")
        self.assertEqual(argv, ["python3", "tools/example.py", "--flag"])
        self.assertEqual(env, {"FOO": "bar", "BAZ": "1"})

    def test_parse_command_rejects_empty(self):
        with self.assertRaises(ValueError):
            MOD.parse_command("FOO=bar")

    def test_parallel_execution_succeeds_and_passes_env(self):
        cmd1 = f"{sys.executable} -c 'import os, sys; assert os.environ[\"A\"] == \"1\"'"
        cmd2 = f"B=2 {sys.executable} -c 'import os, sys; assert os.environ[\"B\"] == \"2\"'"
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--workers", "2", "--env", "A=1", "--", cmd1, cmd2],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Completed 2 commands", proc.stdout)
        self.assertIn("failures=0", proc.stdout)

    def test_failure_is_reported_and_returns_nonzero(self):
        ok = f"{sys.executable} -c 'print(\"ok\")'"
        bad = f"{sys.executable} -c 'import sys; sys.stderr.write(\"boom\\n\"); sys.exit(3)'"
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--workers", "2", "--", ok, bad],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("failures=1", proc.stdout)
        self.assertIn("boom", proc.stderr)

    def test_split_unittest_runs_each_class_and_surfaces_failure(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            suite = Path(tmp) / "sample_suite.py"
            suite.write_text(
                "import unittest\n"
                "class A(unittest.TestCase):\n"
                "    def test_ok(self): self.assertEqual(1 + 1, 2)\n"
                "class B(unittest.TestCase):\n"
                "    def test_ok(self): self.assertTrue(True)\n"
                "class C(unittest.TestCase):\n"
                "    def test_bad(self): self.fail('boom-c')\n"
                "if __name__ == '__main__': unittest.main()\n"
            )
            ok_proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--workers", "2", "--split-unittest", "--",
                 sys.executable, str(suite), "A", "B"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
            self.assertIn("Completed 2 commands", ok_proc.stdout)
            fail_proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--workers", "2", "--split-unittest", "--",
                 sys.executable, str(suite), "A", "C"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(fail_proc.returncode, 1)
            self.assertIn("failures=1", fail_proc.stdout)
            self.assertIn("boom-c", fail_proc.stderr)

    def test_split_unittest_validates_inputs(self):
        with self.assertRaises(ValueError):
            MOD.expand_split_unittest(["python3", "-c", "pass"])
        with self.assertRaises(ValueError):
            MOD.expand_split_unittest(["python3", "tools/test-example.py"])

    def test_prace_split_classes_discovers_concrete_classes_and_skips_empty_base(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            suite = Path(tmp) / "multi_suite.py"
            marker = Path(tmp) / "ran.log"
            suite.write_text(
                "import unittest\n"
                "from pathlib import Path\n"
                f"LOG = Path({str(marker)!r})\n"
                "class Base(unittest.TestCase):\n"
                "    pass\n"
                "class Alpha(Base):\n"
                "    def test_1(self):\n"
                "        with LOG.open('a') as f: f.write('Alpha.test_1\\n')\n"
                "class Beta(Base):\n"
                "    def test_1(self):\n"
                "        with LOG.open('a') as f: f.write('Beta.test_1\\n')\n"
                "    def test_2(self):\n"
                "        with LOG.open('a') as f: f.write('Beta.test_2\\n')\n"
                "if __name__ == '__main__': unittest.main()\n"
            )
            spec = f"PRACE_SPLIT_CLASSES=1 {sys.executable} {suite}"
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--workers", "2", "--", spec],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("Completed 2 commands", proc.stdout)
            self.assertEqual(
                sorted(marker.read_text().splitlines()),
                ["Alpha.test_1", "Beta.test_1", "Beta.test_2"],
            )

    def test_prace_split_classes_falls_back_unsplit_for_single_class_or_custom_loader(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            single = Path(tmp) / "single_suite.py"
            single.write_text(
                "import unittest\n"
                "class OnlyOne(unittest.TestCase):\n"
                "    def test_ok(self): self.assertTrue(True)\n"
                "if __name__ == '__main__': unittest.main()\n"
            )
            spec = f"PRACE_SPLIT_CLASSES=1 {sys.executable} {single}"
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--workers", "2", "--", spec],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("running unsplit", proc.stdout)
            self.assertIn("Completed 1 commands", proc.stdout)

    def test_prace_split_shards_deals_methods_round_robin_and_respects_setupclass(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            plain = Path(tmp) / "plain_suite.py"
            marker = Path(tmp) / "plain.log"
            plain.write_text(
                "import unittest\n"
                "from pathlib import Path\n"
                f"LOG = Path({str(marker)!r})\n"
                "class Heavy(unittest.TestCase):\n"
                "    def test_1(self): LOG.open('a').write('H1\\n')\n"
                "    def test_2(self): LOG.open('a').write('H2\\n')\n"
                "    def test_3(self): LOG.open('a').write('H3\\n')\n"
                "    def test_4(self): LOG.open('a').write('H4\\n')\n"
                "class Light(unittest.TestCase):\n"
                "    def test_1(self): LOG.open('a').write('L1\\n')\n"
                "if __name__ == '__main__': unittest.main()\n"
            )
            spec = f"PRACE_SPLIT_SHARDS=3 {sys.executable} {plain}"
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--workers", "3", "--", spec],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("Completed 3 commands", proc.stdout)
            self.assertEqual(sorted(marker.read_text().splitlines()), ["H1", "H2", "H3", "H4", "L1"])

            # A class with setUpClass must stay indivisible (setUpClass runs once),
            # while hook-free classes in the same file still shard across workers.
            hooked = Path(tmp) / "hooked_suite.py"
            hook_log = Path(tmp) / "hook.log"
            hooked.write_text(
                "import unittest\n"
                "from pathlib import Path\n"
                f"LOG = Path({str(hook_log)!r})\n"
                "class A(unittest.TestCase):\n"
                "    @classmethod\n"
                "    def setUpClass(cls): LOG.open('a').write('setupA\\n')\n"
                "    def test_1(self): LOG.open('a').write('A1\\n')\n"
                "    def test_2(self): LOG.open('a').write('A2\\n')\n"
                "class B(unittest.TestCase):\n"
                "    def test_1(self): LOG.open('a').write('B1\\n')\n"
                "    def test_2(self): LOG.open('a').write('B2\\n')\n"
                "if __name__ == '__main__': unittest.main()\n"
            )
            spec2 = f"PRACE_SPLIT_SHARDS=2 {sys.executable} {hooked}"
            proc2 = subprocess.run(
                [sys.executable, str(SCRIPT), "--workers", "3", "--", spec2],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
            self.assertIn("Completed 3 commands", proc2.stdout)
            lines = hook_log.read_text().splitlines()
            self.assertEqual(lines.count("setupA"), 1)
            self.assertEqual(sorted(lines), ["A1", "A2", "B1", "B2", "setupA"])

    def test_split_unittest_with_shards_filters_classes_and_preserves_setupclass(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            suite = Path(tmp) / "filtered_suite.py"
            log = Path(tmp) / "filtered.log"
            suite.write_text(
                "import unittest\n"
                "from pathlib import Path\n"
                f"LOG = Path({str(log)!r})\n"
                "class Hooked(unittest.TestCase):\n"
                "    @classmethod\n"
                "    def setUpClass(cls): LOG.open('a').write('setupH\\n')\n"
                "    def test_1(self): LOG.open('a').write('H1\\n')\n"
                "    def test_2(self): LOG.open('a').write('H2\\n')\n"
                "class Big(unittest.TestCase):\n"
                "    def test_1(self): LOG.open('a').write('B1\\n')\n"
                "    def test_2(self): LOG.open('a').write('B2\\n')\n"
                "    def test_3(self): LOG.open('a').write('B3\\n')\n"
                "class Excluded(unittest.TestCase):\n"
                "    def test_never(self): LOG.open('a').write('EXCLUDED\\n')\n"
                "if __name__ == '__main__': unittest.main()\n"
            )
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--workers", "3", "--split-unittest", "--shards", "2", "--",
                 sys.executable, str(suite), "Hooked", "Big"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("Completed 3 commands", proc.stdout)
            lines = log.read_text().splitlines()
            self.assertEqual(lines.count("setupH"), 1)
            self.assertEqual(sorted(lines), ["B1", "B2", "B3", "H1", "H2", "setupH"])


if __name__ == "__main__":
    unittest.main()

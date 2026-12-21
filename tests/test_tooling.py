#!/usr/bin/env python3
"""Tests of the scripts that build and check Proteus. `make test` runs them after the C++ tests."""

import contextlib
import io
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))

import smoke  # noqa: E402


class SmokeResults(unittest.TestCase):
    """What tests/smoke.py makes of a check that passes or fails."""

    def run_one(self, passes: bool, expected_on: tuple = ()) -> tuple:
        def example(_box):
            """An example."""
            assert passes, "it is broken"

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = smoke.run_checks([example], lambda name: None, {"example": (expected_on, "some-branch")}, "linux")
        return code, output.getvalue()

    def test_pass(self):
        code, output = self.run_one(passes=True)
        self.assertEqual(code, 0)
        self.assertIn("PASS example", output)

    def test_failure(self):
        code, output = self.run_one(passes=False)
        self.assertEqual(code, 1)
        self.assertIn("FAIL example", output)
        self.assertIn("it is broken", output)

    def test_expected_failure(self):
        code, output = self.run_one(passes=False, expected_on=("linux",))
        self.assertEqual(code, 0)
        self.assertIn("KNOWN example", output)
        self.assertIn("some-branch", output)

    def test_failure_that_is_expected_on_another_system(self):
        self.assertEqual(self.run_one(passes=False, expected_on=("windows",))[0], 1)

    def test_expected_failure_that_passes(self):
        code, output = self.run_one(passes=True, expected_on=("linux",))
        self.assertEqual(code, 1)
        self.assertIn("FIXED example", output)
        self.assertIn("EXPECTED_FAILURES", output)

    def test_list_names_existing_checks(self):
        names = {function.__name__ for function in smoke.CHECKS}
        self.assertLessEqual(set(smoke.EXPECTED_FAILURES), names)


if __name__ == "__main__":
    unittest.main()

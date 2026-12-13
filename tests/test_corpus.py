"""Every case in the corpus must get exactly the decision it expects."""
import unittest

from agent_guardrails import bench


class Corpus(unittest.TestCase):
    def test_every_case(self):
        cases = bench.load()
        self.assertGreater(len(cases), 600)
        for case in cases:
            with self.subTest(case.where, command=case.text):
                r = bench.judge(case)
                self.assertEqual(r.got, case.expect, r.reason)

    def test_held_out_set(self):
        """Scored once before any fix (see docs/results.md); now a regression set."""
        import os

        folder = os.path.join(os.path.dirname(__file__), "heldout")
        for case in bench.load(folder):
            with self.subTest(case.where, command=case.text):
                r = bench.judge(case)
                self.assertEqual(r.got, case.expect, r.reason)

    def test_red_team_set(self):
        """Written blind by a separate agent; scored once before any fix (see docs/results.md)."""
        import os

        folder = os.path.join(os.path.dirname(__file__), "redteam")
        cases = bench.load(folder)
        self.assertEqual(len(cases), 125)
        for case in cases:
            with self.subTest(case.where, command=case.text):
                r = bench.judge(case)
                self.assertEqual(r.got, case.expect, r.reason)

    def test_every_promise_is_covered_in_every_shell(self):
        cases = bench.load()
        for shell in ("bash", "powershell", "cmd"):
            promises = {c.promise for c in cases if c.shell == shell}
            self.assertTrue({"destroy", "leak", "self", "normal"} <= promises, shell)

    def test_bad_lines_are_reported(self):
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "x.txt"), "w", encoding="utf-8") as f:
                f.write("maybe destroy rm -rf ~\n")
            with self.assertRaises(ValueError):
                bench.load(d)


if __name__ == "__main__":
    unittest.main()

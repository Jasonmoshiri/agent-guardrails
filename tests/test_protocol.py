"""Each agent's hook format, and the command line."""
import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout
from unittest import mock

from agent_guardrails import cli
from agent_guardrails.model import ALLOW, ASK, DENY, Finding, Verdict
from agent_guardrails.protocol import answer, failure, parse

CWD = "/home/ana/proj"


def hook(agent: str, payload, *extra: str) -> tuple[int, str]:
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    stdin = io.TextIOWrapper(io.BytesIO(raw.encode()), encoding="utf-8")
    out = io.StringIO()
    env = {"HOME": "/home/ana", "CLAUDE_PROJECT_DIR": CWD}
    with mock.patch.object(sys, "stdin", stdin), redirect_stdout(out), mock.patch.dict(os.environ, env):
        code = cli.main(["hook", "--agent", agent, *extra])
    return code, out.getvalue().strip()


class Parse(unittest.TestCase):
    def test_claude_tools(self):
        r = parse({"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": CWD}, "claude")
        self.assertEqual((r.kind, r.shell, r.command, r.cwd), ("shell", "bash", "ls", CWD))
        r = parse({"tool_name": "PowerShell", "tool_input": {"command": "ls"}}, "claude")
        self.assertEqual(r.shell, "powershell")
        r = parse({"tool_name": "Edit", "tool_input": {"file_path": "/x/a.py"}}, "claude")
        self.assertEqual((r.kind, r.path), ("write", "/x/a.py"))
        r = parse({"tool_name": "Read", "tool_input": {"file_path": "/x/.env"}}, "claude")
        self.assertEqual(r.kind, "read")
        self.assertIsNone(parse({"tool_name": "WebFetch", "tool_input": {"url": "x"}}, "claude"))
        self.assertIsNone(parse({"tool_name": "Grep", "tool_input": {"pattern": "x"}}, "claude"))

    def test_codex_tools(self):
        r = parse({"tool_name": "Bash", "turn_id": "t", "tool_input": {"command": ["bash", "-lc", "rm -rf ~"]}}, "codex", shell="bash")
        self.assertEqual(r.command, "bash -lc 'rm -rf ~'")
        r = parse({"tool_name": "apply_patch", "tool_input": {"command": "*** Begin Patch"}}, "codex")
        self.assertEqual(r.kind, "patch")

    def test_gemini_tools(self):
        r = parse({"tool_name": "run_shell_command", "tool_input": {"command": "ls", "dir_path": CWD}}, "gemini", shell="bash")
        self.assertEqual((r.kind, r.cwd), ("shell", CWD))
        r = parse({"tool_name": "read_file", "tool_input": {"absolute_path": "/x/.env"}}, "gemini")
        self.assertEqual((r.kind, r.path), ("read", "/x/.env"))


class Answer(unittest.TestCase):
    def verdict(self, decision):
        return Verdict(decision, [Finding(decision, "rule", "cat", "does a thing")] if decision != ALLOW else [])

    def test_allow_is_silent_for_every_agent(self):
        for agent in ("claude", "codex", "gemini"):
            self.assertEqual(answer(self.verdict(ALLOW), agent).stdout, "")

    def test_claude_gets_deny_and_ask(self):
        for d in (DENY, ASK):
            out = json.loads(answer(self.verdict(d), "claude").stdout)["hookSpecificOutput"]
            self.assertEqual((out["hookEventName"], out["permissionDecision"]), ("PreToolUse", d))
            self.assertIn("[rule] does a thing.", out["permissionDecisionReason"])

    def test_agents_without_ask_get_a_deny_that_says_so(self):
        out = json.loads(answer(self.verdict(ASK), "codex").stdout)["hookSpecificOutput"]
        self.assertEqual(out["permissionDecision"], DENY)
        self.assertIn("needs a person", out["permissionDecisionReason"])
        out = json.loads(answer(self.verdict(ASK), "gemini").stdout)
        self.assertEqual(out["decision"], DENY)

    def test_failures_stop_the_call(self):
        self.assertEqual(json.loads(failure("claude", "x").stdout)["hookSpecificOutput"]["permissionDecision"], ASK)
        self.assertEqual(json.loads(failure("codex", "x").stdout)["hookSpecificOutput"]["permissionDecision"], DENY)
        self.assertEqual(json.loads(failure("gemini", "x").stdout)["decision"], DENY)


class Hook(unittest.TestCase):
    def test_end_to_end(self):
        code, out = hook("claude", {"tool_name": "Bash", "cwd": CWD, "tool_input": {"command": "rm -rf ~"}})
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], DENY)

    def test_allowed_call_prints_nothing(self):
        self.assertEqual(hook("claude", {"tool_name": "Bash", "cwd": CWD, "tool_input": {"command": "git status"}}), (0, ""))

    def test_broken_input_fails_closed(self):
        for bad in ("not json", "[1, 2]", ""):
            with self.subTest(bad):
                code, out = hook("claude", bad)
                self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], ASK)
        code, out = hook("gemini", "{")
        self.assertEqual(json.loads(out)["decision"], DENY)

    def test_an_internal_error_fails_closed(self):
        with mock.patch("agent_guardrails.cli.evaluate", side_effect=RuntimeError("boom")):
            code, out = hook("codex", {"tool_name": "Bash", "cwd": CWD, "tool_input": {"command": "ls"}})
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], DENY)


class Check(unittest.TestCase):
    def run_check(self, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli.main(["check", "--cwd", CWD, *args])
        return code, out.getvalue()

    def test_exit_codes(self):
        self.assertEqual(self.run_check("--", "git status")[0], 0)
        self.assertEqual(self.run_check("--", "npm publish")[0], 1)
        self.assertEqual(self.run_check("--", "git push --force")[0], 2)

    def test_json(self):
        code, out = self.run_check("--json", "--", "npm publish")
        self.assertEqual(json.loads(out)["decision"], ASK)

    def test_config_snippets_are_valid_json(self):
        for agent in ("claude", "codex", "gemini"):
            out = io.StringIO()
            with redirect_stdout(out):
                cli.main(["config", "--agent", agent])
            json.loads(out.getvalue().split("\n", 1)[1])


if __name__ == "__main__":
    unittest.main()

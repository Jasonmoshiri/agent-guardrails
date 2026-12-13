"""Each agent's hook protocol: read its request, answer in its format.

Claude Code   PreToolUse hook. Input: {"tool_name", "tool_input", "cwd", ...}.
              Answer: hookSpecificOutput.permissionDecision = deny | ask.
Codex CLI     PreToolUse hook in ~/.codex/hooks.json. Same input shape plus a
              turn_id; tools "Bash" and "apply_patch". No "ask": an ask is
              sent as a deny that says a person has to run it.
Gemini CLI    BeforeTool hook. Input: {"tool_name", "tool_input", "cwd"}.
              Answer: {"decision": "deny", "reason": ...}. No "ask" either.

Allowing is always silence: the guard never approves anything on the agent's
behalf, so the agent's own permission prompts still apply.
"""
from __future__ import annotations

import json
import os
import shlex
from dataclasses import dataclass

from .guard import Request
from .model import ALLOW, ASK, DENY, Verdict

AGENTS = ("claude", "codex", "gemini")

# tool name -> (kind, field that holds the command or path)
_CLAUDE = {
    "Bash": ("shell", "command"),
    "PowerShell": ("shell", "command"),
    "Write": ("write", "file_path"),
    "Edit": ("write", "file_path"),
    "MultiEdit": ("write", "file_path"),
    "NotebookEdit": ("write", "notebook_path"),
    "Read": ("read", "file_path"),
    "Grep": ("read", "path"),
}
_CODEX = {
    "Bash": ("shell", "command"),
    "shell": ("shell", "command"),
    "local_shell": ("shell", "command"),
    "apply_patch": ("patch", "command"),
}
_GEMINI = {
    "run_shell_command": ("shell", "command"),
    "write_file": ("write", "file_path"),
    "replace": ("write", "file_path"),
    "read_file": ("read", "absolute_path"),
}


@dataclass
class Answer:
    stdout: str = ""
    stderr: str = ""
    exit_code: int = 0


def default_shell(agent: str) -> str:
    """Which shell an agent's command tool runs, when the request doesn't say."""
    if agent == "claude":
        return "bash"  # Claude Code's Bash tool is Git Bash on Windows; PowerShell is its own tool
    return "powershell" if os.name == "nt" else "bash"


def parse(payload: dict, agent: str, shell: str | None = None) -> Request | None:
    """Turn an agent's hook input into a Request, or None if the tool is none of our business."""
    tool = str(payload.get("tool_name", ""))
    args = payload.get("tool_input") or {}
    if not isinstance(args, dict):
        args = {}
    table = {"claude": _CLAUDE, "codex": _CODEX, "gemini": _GEMINI}[agent]
    entry = table.get(tool)
    if entry is None:
        return None
    kind, field = entry
    cwd = payload.get("cwd") or args.get("dir_path") or args.get("directory") or args.get("workdir") or None
    if kind == "shell":
        command = args.get(field, "")
        if isinstance(command, list):  # an argv list, e.g. ["bash", "-lc", "..."]
            command = shlex.join(str(x) for x in command)
        sh = "powershell" if tool == "PowerShell" else (shell or default_shell(agent))
        return Request("shell", command=str(command), shell=sh, cwd=cwd, tool=tool)
    if kind == "patch":
        text = args.get(field) or args.get("patch") or args.get("input") or ""
        if isinstance(text, list):
            text = "\n".join(str(x) for x in text)
        return Request("patch", command=str(text), cwd=cwd, tool=tool)
    path = args.get(field) or args.get("file_path") or args.get("path") or ""
    if not path:
        return None  # e.g. Grep with no path searches the working folder
    return Request(kind, path=str(path), cwd=cwd, tool=tool)


def answer(verdict: Verdict, agent: str) -> Answer:
    """Write the verdict in the agent's own format. Allow is silence."""
    if verdict.decision == ALLOW:
        return Answer()
    reason = "agent-guardrails: " + verdict.reason
    if agent == "claude":
        out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": verdict.decision, "permissionDecisionReason": reason}}
        return Answer(stdout=json.dumps(out))
    if verdict.decision == ASK:
        reason += " This needs a person: ask the user to run it themselves if they want it."
    if agent == "codex":
        out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": DENY, "permissionDecisionReason": reason}}
        return Answer(stdout=json.dumps(out))
    return Answer(stdout=json.dumps({"decision": DENY, "reason": reason}))


def failure(agent: str, error: str) -> Answer:
    """Something went wrong inside the guard. Fail closed: never let an unjudged call through."""
    reason = f"agent-guardrails could not check this call ({error}), so it was stopped."
    if agent == "claude":
        out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": ASK, "permissionDecisionReason": reason}}
        return Answer(stdout=json.dumps(out))
    if agent == "codex":
        out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": DENY, "permissionDecisionReason": reason}}
        return Answer(stdout=json.dumps(out))
    return Answer(stdout=json.dumps({"decision": DENY, "reason": reason}))

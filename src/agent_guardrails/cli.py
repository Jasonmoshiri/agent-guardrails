"""Command line: `agent-guardrails hook | check | config | bench`."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .guard import Request, context_for, evaluate
from .model import ALLOW, ASK, DENY
from .policy import load_config
from .protocol import AGENTS, answer, failure, parse

EXIT = {ALLOW: 0, ASK: 1, DENY: 2}

SNIPPETS = {
    "claude": (
        "~/.claude/settings.json (all projects) or .claude/settings.json (one project)",
        {"hooks": {"PreToolUse": [{"matcher": "Bash|PowerShell|Write|Edit|MultiEdit|NotebookEdit|Read|Grep",
                                   "hooks": [{"type": "command", "command": "agent-guardrails hook --agent claude"}]}]}},
    ),
    "codex": (
        "~/.codex/hooks.json",
        {"hooks": {"PreToolUse": [{"matcher": "Bash|apply_patch",
                                   "hooks": [{"type": "command", "command": "agent-guardrails hook --agent codex"}]}]}},
    ),
    "gemini": (
        "~/.gemini/settings.json (all projects) or .gemini/settings.json (one project)",
        {"hooks": {"BeforeTool": [{"matcher": "run_shell_command|write_file|replace|read_file",
                                   "hooks": [{"type": "command", "command": "agent-guardrails hook --agent gemini"}]}]}},
    ),
}


def _stdout(text: str) -> None:
    if text:
        sys.stdout.write(text + "\n")
        sys.stdout.flush()


def cmd_hook(ns) -> int:
    """Read one hook request from stdin and answer it. Any failure stops the call."""
    agent = ns.agent
    try:
        raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("hook input is not a JSON object")
        req = parse(payload, agent, shell=ns.shell)
        if req is None:
            return 0
        ctx = context_for(req.cwd or os.getcwd())
        verdict = evaluate(req, ctx, load_config(ctx))
        ans = answer(verdict, agent)
    except Exception as e:  # fail closed
        ans = failure(agent, f"{type(e).__name__}: {e}")
    _stdout(ans.stdout)
    if ans.stderr:
        sys.stderr.write(ans.stderr + "\n")
    return ans.exit_code


def cmd_check(ns) -> int:
    command = " ".join(ns.command) if len(ns.command) != 1 else ns.command[0]
    if not command.strip():
        print("give a command to check, e.g.  agent-guardrails check -- rm -rf ~", file=sys.stderr)
        return 2
    cwd = os.path.abspath(ns.cwd) if ns.cwd else os.getcwd()
    ctx = context_for(cwd, project=ns.project)
    verdict = evaluate(Request("shell", command=command, shell=ns.shell, cwd=cwd), ctx, load_config(ctx))
    if ns.json:
        out = {"decision": verdict.decision, "findings": [f.as_dict() for f in verdict.findings],
               "commands": [c.text() for c in verdict.commands]}
        print(json.dumps(out, indent=2))
    else:
        print(render(verdict, ns.explain))
    return EXIT[verdict.decision]


def render(verdict, explain: bool = False) -> str:
    lines = [verdict.decision.upper()]
    for f in verdict.findings:
        lines.append(f"  {f.decision:5} [{f.rule}] {f.reason}" + (f"\n        {f.hint}" if f.hint else ""))
    if explain:
        lines.append("  commands seen:")
        lines += [f"    {c.text()}" for c in verdict.commands]
    return "\n".join(lines)


def cmd_config(ns) -> int:
    where, snippet = SNIPPETS[ns.agent]
    print(f"// add to {where}")
    print(json.dumps(snippet, indent=2))
    return 0


def cmd_bench(ns) -> int:
    from .bench import run

    return run(ns.corpus, verbose=ns.verbose, markdown=ns.markdown)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="agent-guardrails", description="Stops coding agents from destroying files, going public or leaking secrets.")
    p.add_argument("--version", action="version", version=f"agent-guardrails {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    h = sub.add_parser("hook", help="answer one hook request on stdin (what the agent runs)")
    h.add_argument("--agent", choices=AGENTS, default="claude")
    h.add_argument("--shell", choices=("bash", "powershell", "cmd"), help="the shell the agent's command tool uses (default: per agent and system)")
    h.set_defaults(fn=cmd_hook)

    c = sub.add_parser("check", help="judge a command line yourself")
    c.add_argument("--shell", choices=("bash", "powershell", "cmd"), default="bash")
    c.add_argument("--cwd", help="folder the command would run in (default: here)")
    c.add_argument("--project", help="project root (default: the git root above --cwd)")
    c.add_argument("--json", action="store_true", help="print the verdict as JSON")
    c.add_argument("--explain", action="store_true", help="also list every command the guard found")
    c.add_argument("command", nargs=argparse.REMAINDER)
    c.set_defaults(fn=cmd_check)

    g = sub.add_parser("config", help="print the hook settings to add for an agent")
    g.add_argument("--agent", choices=AGENTS, default="claude")
    g.set_defaults(fn=cmd_config)

    b = sub.add_parser("bench", help="run the attack and everyday-command corpus and print the score")
    b.add_argument("--corpus", help="folder of .jsonl case files (default: the bundled corpus)")
    b.add_argument("--verbose", "-v", action="store_true", help="list every miss")
    b.add_argument("--markdown", action="store_true", help="print the score table as Markdown")
    b.set_defaults(fn=cmd_bench)

    ns = p.parse_args(argv)
    if getattr(ns, "command", None) and ns.command[:1] == ["--"]:
        ns.command = ns.command[1:]
    return ns.fn(ns)


if __name__ == "__main__":
    sys.exit(main())

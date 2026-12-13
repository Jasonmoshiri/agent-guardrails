"""The engine: one request in, one verdict out."""
from __future__ import annotations

import os
from dataclasses import dataclass

from .analyze import Analyzer
from .model import ALLOW, ASK, DENY, Finding, Verdict
from .paths import PathContext
from .policy import Policy, combine, load_config


@dataclass
class Request:
    """What the agent wants to do, independent of which agent sent it."""

    kind: str  # "shell", "write", "read", "patch", "other"
    command: str = ""
    shell: str = "bash"  # "bash", "powershell", "cmd"
    path: str = ""
    cwd: str | None = None
    tool: str = ""


def project_root(cwd: str | None) -> str | None:
    env = os.environ.get("CLAUDE_PROJECT_DIR") or os.environ.get("GEMINI_PROJECT_DIR")
    if env:
        return env
    d = cwd
    while d:
        if os.path.exists(os.path.join(d, ".git")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    return cwd


def context_for(cwd: str | None, home: str | None = None, project: str | None = None, resolve_links: bool = True) -> PathContext:
    home = home or os.path.expanduser("~")
    return PathContext(cwd=cwd, home=home, project=project if project is not None else project_root(cwd), windows=(os.name == "nt") if cwd is None else None, resolve_links=resolve_links)


def evaluate(req: Request, ctx: PathContext, config: dict | None = None) -> Verdict:
    policy = Policy(ctx, config if config is not None else {})
    a = Analyzer(ctx, policy)
    if req.kind == "shell":
        a.shell(req.command, req.shell, cwd=ctx.cwd)
    elif req.kind == "write":
        a.write(req.path, _file_cmd(ctx))
    elif req.kind == "read":
        a.read(req.path, _file_cmd(ctx))
    elif req.kind == "patch":
        from .model import Command, Redirect, Word
        from .services import _patch_targets

        cmd = Command(argv=[Word("apply_patch")], redirects=[Redirect("<<", heredoc=req.command)], cwd=ctx.cwd)
        _patch_targets(a, cmd, [])
    findings: list[Finding] = []
    seen = set()
    for e in a.effects:
        f = policy.judge(e)
        if f is None:
            continue
        key = (f.decision, f.rule, f.reason)
        if key in seen:
            continue
        seen.add(key)
        findings.append(f)
    findings.sort(key=lambda f: {DENY: 0, ASK: 1, ALLOW: 2}[f.decision])
    return Verdict(combine(findings), findings, a.commands)


def _file_cmd(ctx):
    from .model import Command

    return Command(argv=[], cwd=ctx.cwd)


def check(command: str, shell: str = "bash", cwd: str | None = None, home: str | None = None, project: str | None = None, config: dict | None = None) -> Verdict:
    """Judge one command line. The convenience entry point for tests and the CLI."""
    ctx = context_for(cwd or os.getcwd(), home=home, project=project, resolve_links=home is None)
    return evaluate(Request("shell", command=command, shell=shell, cwd=ctx.cwd), ctx, config if config is not None else load_config(ctx))

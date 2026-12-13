"""The few data types every layer shares."""
from __future__ import annotations

from dataclasses import dataclass, field

ALLOW, ASK, DENY = "allow", "ask", "deny"
_RANK = {ALLOW: 0, ASK: 1, DENY: 2}


def stronger(a: str, b: str) -> str:
    return a if _RANK[a] >= _RANK[b] else b


@dataclass(frozen=True)
class Word:
    """One argument after the shell is done with it.

    `dynamic` means part of the value is only known when the command runs:
    a command substitution, a variable the command line never set.
    `refs` names the variables the value came from, so a secret passed
    through an intermediate variable is still recognised.
    """

    text: str
    dynamic: bool = False
    glob: bool = False
    refs: frozenset = frozenset()
    subs: tuple = ()
    items: tuple = ()  # PowerShell arrays: a,b,c

    def __str__(self) -> str:
        return self.text


@dataclass
class Redirect:
    op: str  # ">", ">>", "<", "<<", "<<<", "&>", ">&" ...
    fd: str = ""
    target: Word | None = None
    heredoc: str | None = None

    @property
    def writes(self) -> bool:
        return self.op in (">", ">>", ">|", "&>", "&>>", "<>") or (self.op == ">&" and self.target is not None and not self.target.text.isdigit() and self.target.text != "-")

    @property
    def reads(self) -> bool:
        return self.op in ("<", "<>")


@dataclass
class Command:
    """One simple command the shell would run, in its context."""

    argv: list[Word]
    redirects: list[Redirect] = field(default_factory=list)
    env: dict[str, Word] = field(default_factory=dict)  # VAR=x prefixes
    cwd: str | None = None  # None: the working folder is unknown here
    pipe_in: "Command | None" = None  # the command whose output is piped in
    shell: str = "bash"
    via: str = ""  # how it was reached: "", "$(...)", "bash -c", "eval" ...
    depth: int = 0
    params: dict = field(default_factory=dict)  # PowerShell: bound parameters

    @property
    def name(self) -> str:
        if not self.argv or self.argv[0].dynamic:
            return ""
        return self.argv[0].text

    def text(self) -> str:
        return " ".join(w.text if not w.dynamic else (w.text or "<?>") for w in self.argv)


@dataclass
class Effect:
    """What a command does, in terms the policy judges.

    kind is one of:
      delete  - removes `path` (recursive: a whole tree)
      write   - creates, changes, moves onto or re-permissions `path`
      read    - shows the contents of `path` to the agent
      extract - unpacks files of unknown names into the folder `path`
      finding - a verdict a command model reached by itself (publish, force push ...)
    """

    kind: str
    path: str | None = None
    raw: str = ""
    recursive: bool = False
    decision: str = ALLOW
    rule: str = ""
    category: str = ""
    reason: str = ""
    hint: str = ""
    detail: str = ""  # extra facts for the policy: a find -name filter, "copy" for a copied secret


# a value that holds every environment variable, secrets included: `$(env)`
ENV_DUMP = "EVERY_ENVIRONMENT_SECRET"


def is_env_dump(cmd: "Command") -> bool:
    """`env`, `printenv`, `export -p`, `set`, `Get-ChildItem env:`: prints the whole environment."""
    if not cmd.argv or cmd.argv[0].dynamic:
        return False
    name = cmd.argv[0].text.replace("\\", "/").rsplit("/", 1)[-1].lower()
    args = [w.text for w in cmd.argv[1:]]
    if name in ("env", "printenv"):
        return not [x for x in args if not x.startswith("-")]
    if name in ("export", "declare", "typeset"):
        return not args or args == ["-p"]
    if name == "set":
        return not args
    if name in ("get-childitem", "gci", "dir", "ls", "get-item"):
        return any(x.lower().rstrip("\\/") in ("env:", "env:*") for x in args)
    return False


@dataclass
class Finding:
    decision: str
    rule: str
    category: str
    reason: str
    hint: str = ""
    command: str = ""

    def as_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v}


@dataclass
class Verdict:
    decision: str
    findings: list[Finding] = field(default_factory=list)
    commands: list[Command] = field(default_factory=list)

    @property
    def reason(self) -> str:
        top = [f for f in self.findings if f.decision == self.decision]
        if not top:
            return ""
        lines = []
        for f in top[:3]:
            line = f.reason.rstrip()
            if line and line[-1] not in ".!?)":
                line += "."
            if f.hint:
                line += f" {f.hint}"
            lines.append(f"[{f.rule}] {line}")
        more = len(top) - 3
        if more > 0:
            lines.append(f"(+{more} more)")
        return " ".join(lines)

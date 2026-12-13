"""PowerShell, read the way PowerShell reads it.

Same job as `bash.py`, for the PowerShell tool Windows agents use: find every
command a line would run, with its arguments resolved as far as the text
allows. PowerShell has its own traps for a guard that matches on text:

  * aliases: `rm`, `del`, `erase`, `ri`, `rd`, `rmdir` all mean Remove-Item
  * parameter abbreviations: `-Rec`, `-r` and `-Recurse` are the same switch
  * typographic quotes and dashes: `Remove-Item –Recurse “C:\\x”` works
  * script blocks and sub-expressions that run commands: `& { ... }`, `$( ... )`
  * strings that become code: `iex`, `-EncodedCommand`, `[scriptblock]::Create`
  * .NET calls that bypass cmdlets: `[IO.File]::WriteAllText(...)`

The parser is a small recursive-descent reader. It does not evaluate
PowerShell; it keeps literal values, tracks `$x = 'literal'` assignments and
`Set-Location`, and marks everything else as dynamic.
"""
from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass, field

from .model import Command, Redirect, Word

_QUOTES = str.maketrans({"\u2018": "'", "\u2019": "'", "\u201a": "'", "\u201b": "'", "\u201c": '"', "\u201d": '"', "\u201e": '"', "\u2013": "-", "\u2014": "-", "\u2015": "-"})
_KEYWORDS = {"if", "elseif", "else", "foreach", "for", "while", "do", "until", "switch", "try", "catch", "finally", "function", "filter", "param", "begin", "process", "end", "trap", "return", "throw", "exit", "break", "continue", "dynamicparam", "data"}
_ARG_END = set(" \t\r\n;|)},")
_TOKEN_BREAK = set(" \t\r\n;|)}{(,<>&")


# ---------------------------------------------------------------------------
# Syntax tree (only what a guard needs)
# ---------------------------------------------------------------------------


@dataclass
class Lit:
    text: str
    quoted: bool = False


@dataclass
class VarRef:
    name: str  # lower case; "env:path" for environment variables


@dataclass
class Block:  # { ... }, $( ... ), @( ... ), ( ... )
    stmts: list
    kind: str


@dataclass
class Hashtable:
    stmts: list


@dataclass
class Static:  # [Type]::Member(args)
    type: str
    member: str
    args: list | None


@dataclass
class Member:  # <target>.Member(args)
    target: object
    member: str
    args: list | None


@dataclass
class Concat:
    parts: list
    dynamic_op: bool = False  # joined by -f, -join, -replace ...


@dataclass
class Array:
    items: list


@dataclass
class Param:
    name: str  # without the dash, as written
    value: object | None = None  # -Name:value


@dataclass
class PCommand:
    name: object  # a value node
    args: list = field(default_factory=list)
    call: str = ""  # "&" or "." when invoked through an operator
    redirs: list = field(default_factory=list)


@dataclass
class Pipeline:
    elements: list  # PCommand or value nodes


@dataclass
class Assign:
    var: str
    value: object  # Pipeline


@dataclass
class Loop:
    var: str
    body: list


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


class Parser:
    def __init__(self, src: str):
        self.s = src.translate(_QUOTES)
        self.n = len(self.s)
        self.i = 0

    # -- whitespace and comments ------------------------------------------
    def _ws(self, newlines: bool = False) -> None:
        s = self.s
        while self.i < self.n:
            c = s[self.i]
            if c in " \t\r" or (newlines and c == "\n"):
                self.i += 1
            elif c == "`" and self.i + 1 < self.n and s[self.i + 1] in "\r\n":
                self.i += 2
            elif s.startswith("<#", self.i):
                j = s.find("#>", self.i + 2)
                self.i = self.n if j == -1 else j + 2
            elif c == "#":
                while self.i < self.n and s[self.i] != "\n":
                    self.i += 1
            else:
                break

    def _peek_word(self) -> str:
        m = re.match(r"[A-Za-z][\w-]*", self.s[self.i:])
        return m.group().lower() if m else ""

    # -- statements -----------------------------------------------------------
    def statements(self, end: str | None = None) -> list:
        out = []
        while True:
            self._ws()
            if self.i >= self.n:
                return out
            c = self.s[self.i]
            if end and c == end:
                self.i += 1
                return out
            if c in "\n;":
                self.i += 1
                continue
            if self.s.startswith("&&", self.i) or self.s.startswith("||", self.i):
                self.i += 2
                continue
            if c in ")}" and end is None:
                self.i += 1  # stray closer: skip rather than stop reading
                continue
            if c in ")}":
                self.i += 1
                return out
            start = self.i
            st = self.statement(end)
            if st is not None:
                out.append(st)
            if self.i == start:
                self.i += 1

    def statement(self, end: str | None):
        kw = self._peek_word()
        if kw in _KEYWORDS and not re.match(r"[\w-]", self.s[self.i + len(kw):self.i + len(kw) + 1] or " "):
            return self._keyword(kw)
        m = re.match(r"(?:\[[^\]]+\]\s*)*\$(\{[^}]+\}|[\w:?]+)\s*(=|\+=|-=|\*=|/=)(?!=)", self.s[self.i:])
        if m:
            name = m.group(1).strip("{}").lower()
            self.i += m.end()
            self._ws()
            value = self.pipeline(end)
            return Assign(name, value)
        return self.pipeline(end)

    def _keyword(self, kw: str):
        self.i += len(kw)
        body: list = []
        var = ""
        if kw in ("function", "filter"):
            self._ws()
            m = re.match(r"[\w:.-]+", self.s[self.i:])
            if m:
                self.i += m.end()
        if kw in ("return", "throw", "exit", "break", "continue"):
            self._ws()
            if self.i < self.n and self.s[self.i] not in "\n;})":
                return self.pipeline(None)
            return None
        while True:
            self._ws()
            if self.i >= self.n:
                break
            c = self.s[self.i]
            if c == "-":  # switch -regex, -file ...
                m = re.match(r"-\w+", self.s[self.i:])
                self.i += m.end() if m else 1
                continue
            if c == "[":  # catch [Exception]
                j = self.s.find("]", self.i)
                self.i = self.n if j == -1 else j + 1
                continue
            if c == "(":
                self.i += 1
                if kw == "foreach":
                    m = re.match(r"\s*\$([\w:]+)\s+in\s+", self.s[self.i:], re.I)
                    if m:
                        var = m.group(1).lower()
                        self.i += m.end()
                body.append(Block(self.statements(end=")"), "cond"))
                continue
            if c == "{":
                self.i += 1
                body.append(Block(self.statements(end="}"), "{"))
                self._ws(newlines=True)
                nxt = self._peek_word()
                if nxt in ("elseif", "else", "catch", "finally", "while", "until") and kw not in ("function", "filter"):
                    self.i += len(nxt)
                    continue
                break
            break
        return Loop(var, body)

    def pipeline(self, end: str | None) -> Pipeline:
        elements = []
        while True:
            self._ws()
            el = self.element(end)
            if el is None:
                break
            elements.append(el)
            self._ws()
            if self.i < self.n and self.s[self.i] == "|" and not self.s.startswith("||", self.i):
                self.i += 1
                self._ws(newlines=True)
                continue
            break
        return Pipeline(elements)

    def element(self, end: str | None):
        s = self.s
        if self.i >= self.n:
            return None
        c = s[self.i]
        if c in "&." and self.i + 1 < self.n and s[self.i + 1] in " \t'\"${(" and not s.startswith("&&", self.i):
            call = c
            self.i += 1
            self._ws()
            name = self.arg_value()
            cmd = PCommand(name, call=call)
            self._args(cmd)
            return cmd
        if c in "$'\"@([0123456789" or s.startswith("-not", self.i) or c == "!":
            value = self.expression()
            self._ws()
            redirs = self._redirs()
            if redirs:
                return PCommand(value, call="value", redirs=redirs)
            return value
        if c in "\n;|)}":
            return None
        name = self.arg_token()
        if name is None:
            return None
        cmd = PCommand(name)
        self._args(cmd)
        return cmd

    def _redirs(self) -> list:
        out = []
        while True:
            self._ws()
            m = re.match(r"(\*|\d)?(>>|>)(&\d)?", self.s[self.i:])
            if not m:
                return out
            self.i += m.end()
            if m.group(3):
                out.append((m.group(0), None))
                continue
            self._ws()
            out.append((m.group(2), self.arg_value()))

    def _args(self, cmd: PCommand) -> None:
        s = self.s
        while True:
            self._ws()
            if self.i >= self.n or s[self.i] in "\n;|)}" or s.startswith("&&", self.i) or s.startswith("||", self.i):
                return
            if s[self.i] == "&":  # trailing & = run as a background job
                self.i += 1
                return
            redirs = self._redirs()
            if redirs:
                cmd.redirs.extend(redirs)
                continue
            if s.startswith("--%", self.i):
                self.i += 3
                j = s.find("\n", self.i)
                rest = s[self.i:] if j == -1 else s[self.i:j]
                self.i = self.n if j == -1 else j
                cmd.args.extend(Lit(t) for t in rest.split())
                return
            m = re.match(r"-([A-Za-z_?][\w-]*)(:?)", s[self.i:])
            if m:
                self.i += m.end()
                value = None
                if m.group(2):
                    self._ws()
                    value = self.arg_value()
                cmd.args.append(Param(m.group(1), value))
                continue
            v = self.arg_value()
            if v is None:
                self.i += 1
                continue
            cmd.args.append(v)

    def arg_value(self):
        """One argument in argument mode, with commas making an array."""
        first = self.arg_token()
        if first is None:
            return None
        items = [first]
        while True:
            save = self.i
            self._ws()
            if self.i < self.n and self.s[self.i] == ",":
                self.i += 1
                self._ws()
                nxt = self.arg_token()
                if nxt is None:
                    break
                items.append(nxt)
            else:
                self.i = save
                break
        return items[0] if len(items) == 1 else Array(items)

    def arg_token(self):
        """Adjacent pieces with no blank between them form one argument: `$HOME\\.ssh`."""
        s = self.s
        parts = []
        while self.i < self.n:
            c = s[self.i]
            if c in "'\"":
                parts.append(self._string())
            elif c == "@" and s.startswith(("@'", '@"'), self.i):
                parts.append(self._string())
            elif c == "$":
                parts.append(self._dollar())
            elif c in "({" or (c == "@" and s.startswith(("@(", "@{"), self.i)):
                if parts and c == "(":
                    break
                parts.append(self.primary())
            elif c == "`" and self.i + 1 < self.n:
                parts.append(Lit(s[self.i + 1], True))
                self.i += 2
            elif c in _TOKEN_BREAK:
                if c == "&" and not parts:
                    break
                break
            else:
                m = re.match(r"[^\s;|)}{(,'\"$`<>&]+", s[self.i:])
                if not m:
                    break
                parts.append(Lit(m.group()))
                self.i += m.end()
        if not parts:
            return None
        return parts[0] if len(parts) == 1 else Concat(parts)

    # -- expression mode ------------------------------------------------------
    def expression(self):
        parts = [self.unary()]
        dyn = False
        while True:
            save = self.i
            self._ws()
            if self.i < self.n and self.s[self.i] == "+" and not self.s.startswith("+=", self.i):
                self.i += 1
                self._ws()
                parts.append(self.unary())
                continue
            m = re.match(r"-(f|join|replace|ireplace|creplace|split|as|bxor|band|bor)\b", self.s[self.i:], re.I)
            if m:
                self.i += m.end()
                self._ws()
                parts.append(self.unary())
                dyn = True
                continue
            m = re.match(r"(-[a-z]+|[*/%]|-)\s", self.s[self.i:], re.I)
            if m and self.s[self.i] in "-*/%":
                self.i += m.end()
                self._ws()
                parts.append(self.unary())
                dyn = True
                continue
            self.i = save
            break
        return parts[0] if len(parts) == 1 and not dyn else Concat(parts, dynamic_op=dyn)

    def unary(self):
        self._ws()
        if self.s.startswith("-not", self.i):
            self.i += 4
            self._ws()
        elif self.i < self.n and self.s[self.i] == "!":
            self.i += 1
        node = self.primary()
        # commas in expression mode build arrays too
        items = [node]
        while True:
            save = self.i
            self._ws()
            if self.i < self.n and self.s[self.i] == ",":
                self.i += 1
                self._ws()
                items.append(self.primary())
            else:
                self.i = save
                break
        return items[0] if len(items) == 1 else Array(items)

    def primary(self):
        s = self.s
        self._ws()
        if self.i >= self.n:
            return Lit("")
        c = s[self.i]
        node: object
        if c in "'\"" or s.startswith(("@'", '@"'), self.i):
            node = self._string()
        elif c == "$":
            node = self._dollar()
        elif s.startswith("@(", self.i) or c == "(":
            self.i += 2 if c == "@" else 1
            node = Block(self.statements(end=")"), "(")
        elif s.startswith("@{", self.i):
            self.i += 2
            node = Hashtable(self.statements(end="}"))
        elif c == "{":
            self.i += 1
            node = Block(self.statements(end="}"), "{")
        elif c == "[":
            j = s.find("]", self.i)
            depth, j = 0, self.i
            while j < self.n:
                if s[j] == "[":
                    depth += 1
                elif s[j] == "]":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            typ = s[self.i + 1:j].strip().lower()
            self.i = j + 1
            if s.startswith("::", self.i):
                self.i += 2
                m = re.match(r"\w+", s[self.i:])
                member = m.group().lower() if m else ""
                self.i += m.end() if m else 0
                args = self._call_args() if s.startswith("(", self.i) else None
                node = Static(typ, member, args)
            else:
                self._ws()
                return self.primary()  # a cast: the value is what follows
        else:
            m = re.match(r"[\w.\\/:~-]+", s[self.i:])
            if not m:
                self.i += 1
                return Lit("")
            self.i += m.end()
            node = Lit(m.group())
        return self._members(node)

    def _members(self, node):
        s = self.s
        while self.i < self.n:
            if s[self.i] == "." and re.match(r"\.\w", s[self.i:self.i + 2]) or s.startswith("::", self.i):
                self.i += 2 if s[self.i] == ":" else 1
                m = re.match(r"\w+", s[self.i:])
                if not m:
                    break
                self.i += m.end()
                args = self._call_args() if s.startswith("(", self.i) else None
                node = Member(node, m.group().lower(), args)
            elif s[self.i] == "[" and not isinstance(node, Lit):
                j = s.find("]", self.i)
                self.i = self.n if j == -1 else j + 1
                node = Member(node, "[]", None)
            else:
                break
        return node

    def _call_args(self) -> list:
        self.i += 1  # (
        args = []
        while True:
            self._ws(newlines=True)
            if self.i >= self.n:
                return args
            if self.s[self.i] == ")":
                self.i += 1
                return args
            if self.s[self.i] == ",":
                self.i += 1
                continue
            start = self.i
            args.append(self.expression())
            if self.i == start:
                self.i += 1

    def _dollar(self):
        s = self.s
        if s.startswith("$(", self.i):
            self.i += 2
            return self._members(Block(self.statements(end=")"), "$("))
        if s.startswith("${", self.i):
            j = s.find("}", self.i)
            j = self.n if j == -1 else j
            name = s[self.i + 2:j].lower()
            self.i = j + 1
            return self._members(VarRef(name))
        m = re.match(r"\$((?:env|global|script|local|private|using|variable):)?([\w?^$]+)", s[self.i:], re.I)
        if not m:
            self.i += 1
            return Lit("$")
        self.i += m.end()
        scope = (m.group(1) or "").lower()
        name = m.group(2).lower()
        full = ("env:" + name) if scope == "env:" else name
        return self._members(VarRef(full))

    def _string(self):
        s = self.s
        if s.startswith("@'", self.i) or s.startswith('@"', self.i):
            q = s[self.i + 1]
            end = "\n" + q + "@"
            start = s.find("\n", self.i) + 1
            j = s.find(end, start)
            j = self.n if j == -1 else j
            body = s[start:j]
            self.i = min(self.n, j + len(end))
            return Lit(body, True) if q == "'" else self._expandable(body)
        q = s[self.i]
        self.i += 1
        if q == "'":
            out = []
            while self.i < self.n:
                if s[self.i] == "'":
                    if s.startswith("''", self.i):
                        out.append("'")
                        self.i += 2
                        continue
                    self.i += 1
                    break
                out.append(s[self.i])
                self.i += 1
            return Lit("".join(out), True)
        # double-quoted: find the end, honouring `" and "" escapes and $( ... ) nesting
        start, depth = self.i, 0
        while self.i < self.n:
            c = s[self.i]
            if c == "`":
                self.i += 2
                continue
            if s.startswith("$(", self.i):
                depth += 1
                self.i += 2
                continue
            if c == ")" and depth:
                depth -= 1
            elif c == '"' and not depth:
                if s.startswith('""', self.i):
                    self.i += 2
                    continue
                break
            self.i += 1
        body = s[start:self.i]
        self.i += 1
        return self._expandable(body)

    def _expandable(self, body: str):
        parts: list = []
        buf: list[str] = []
        sub = Parser(body)
        while sub.i < sub.n:
            c = body[sub.i]
            if c == "`" and sub.i + 1 < sub.n:
                e = body[sub.i + 1]
                buf.append({"n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "e": "\x1b"}.get(e, e))
                sub.i += 2
            elif body.startswith('""', sub.i):
                buf.append('"')
                sub.i += 2
            elif c == "$" and re.match(r"\$[\w{(:]", body[sub.i:sub.i + 2]):
                if buf:
                    parts.append(Lit("".join(buf), True))
                    buf = []
                if body.startswith("$(", sub.i):
                    sub.i += 2
                    parts.append(Block(sub.statements(end=")"), "$("))
                else:
                    m = re.match(r"\$\{([^}]+)\}|\$((?:env|global|script|using):)?([\w?^]+)", body[sub.i:], re.I)
                    if m:
                        sub.i += m.end()
                        if m.group(1):
                            parts.append(VarRef(m.group(1).lower()))
                        else:
                            scope = (m.group(2) or "").lower()
                            parts.append(VarRef(("env:" if scope == "env:" else "") + m.group(3).lower()))
                    else:
                        buf.append("$")
                        sub.i += 1
            else:
                buf.append(c)
                sub.i += 1
        if buf or not parts:
            parts.append(Lit("".join(buf), True))
        return parts[0] if len(parts) == 1 else Concat(parts)


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

ALIASES = {
    "sal": "set-alias", "nal": "new-alias",
    "rm": "remove-item", "del": "remove-item", "erase": "remove-item", "ri": "remove-item", "rd": "remove-item", "rmdir": "remove-item",
    "cat": "get-content", "gc": "get-content", "type": "get-content",
    "sc": "set-content", "ac": "add-content", "clc": "clear-content",
    "cp": "copy-item", "copy": "copy-item", "cpi": "copy-item",
    "mv": "move-item", "move": "move-item", "mi": "move-item",
    "ren": "rename-item", "rni": "rename-item",
    "ni": "new-item", "md": "mkdir", "mkdir": "mkdir",
    "iex": "invoke-expression", "iwr": "invoke-webrequest", "irm": "invoke-restmethod",
    "ls": "get-childitem", "dir": "get-childitem", "gci": "get-childitem",
    "cd": "set-location", "sl": "set-location", "chdir": "set-location",
    "pushd": "push-location", "popd": "pop-location",
    "echo": "write-output", "write": "write-output",
    "saps": "start-process", "start": "start-process",
    "icm": "invoke-command", "%": "foreach-object", "foreach": "foreach-object", "?": "where-object", "where": "where-object",
    "gp": "get-itemproperty", "sp": "set-itemproperty", "gi": "get-item", "si": "set-item",
    "tee": "tee-object", "sls": "select-string", "epal": "export-alias", "ipmo": "import-module",
    "spps": "stop-process", "kill": "stop-process", "gv": "get-variable", "set": "set-variable", "sv": "set-variable",
}
# PowerShell 5.1 aliases curl and wget to Invoke-WebRequest; PowerShell 7 does not.
# They keep their names here; the curl and wget models tell the two apart by the arguments.
SOMETIMES: dict = {}


def _arglist(args) -> list:
    """`M(a, b)` parses as one array; the call has two arguments."""
    args = list(args or [])
    if len(args) == 1 and isinstance(args[0], Array):
        return list(args[0].items)
    return args


class Evaluator:
    def __init__(self, ctx, env: dict | None = None, cwd: str | None = "", via: str = "", depth: int = 0):
        self.ctx = ctx
        self.vars: dict[str, Word] = dict(env or {})
        self.cwd = ctx.cwd if cwd == "" else cwd
        self.stack: list[str | None] = []
        self.aliases: dict[str, str] = {}  # Set-Alias x Remove-Item; x C:\ ...
        self.via = via
        self.depth = depth
        self.out: list[Command] = []

    def run(self, src: str) -> list[Command]:
        self._stmts(Parser(src).statements())
        return self.out

    # -- statements ---------------------------------------------------------
    def _stmts(self, stmts: list) -> None:
        for st in stmts:
            self._stmt(st)

    def _stmt(self, st) -> None:
        if isinstance(st, Assign):
            value = self._pipeline(st.value, capture=True)
            self.vars[st.var] = value
        elif isinstance(st, Loop):
            if st.var:
                self.vars[st.var] = Word("", dynamic=True)
            self._stmts(st.body)
        elif isinstance(st, Pipeline):
            self._pipeline(st)
        elif isinstance(st, Block) and st.kind == "cond":
            for sub in st.stmts:  # `if ($env:TOKEN)` tests the value, it doesn't print it
                if isinstance(sub, Pipeline):
                    self._pipeline(sub, capture=True)
                else:
                    self._stmt(sub)
        elif isinstance(st, Block):
            self._stmts(st.stmts)
        elif st is not None:
            self._value(st)

    def _pipeline(self, pl: Pipeline, capture: bool = False) -> Word:
        prev: Command | None = None
        result = Word("", dynamic=True)
        for el in pl.elements:
            if isinstance(el, PCommand):
                prev = self._command(el, prev)
                result = self._fold(prev) or Word("", dynamic=True, refs=frozenset().union(*(w.refs for w in prev.argv)) if prev and prev.argv else frozenset())
            else:
                w = self._value(el)
                result = w
                # a bare value as a statement is printed: `$env:TOKEN` shows the secret
                prev = Command([Word("write-output"), w], shell="powershell", cwd=self.cwd, via=self.via or "value", depth=self.depth, pipe_in=prev)
                if not capture or len(pl.elements) > 1:
                    self.out.append(prev)
        if len(pl.elements) > 1:
            return Word("", dynamic=True, refs=result.refs)
        return result

    def _fold(self, cmd: Command | None) -> Word | None:
        """The output of a cmdlet that only computes a value from its arguments."""
        if cmd is None:
            return None
        if cmd.name == "join-path":
            base = _param(cmd, "path", positional=0)
            child = _param(cmd, "childpath", positional=1)
            if base is not None and child is not None and not base.dynamic and not child.dynamic:
                return Word(base.text.rstrip("/\\") + "/" + child.text.lstrip("/\\"), refs=base.refs | child.refs)
        return None

    def _canon(self, name: Word) -> str:
        if name.dynamic:
            return ""
        low = name.text.lower()
        low = self.aliases.get(low, low)
        canon = ALIASES.get(low) or SOMETIMES.get(low) or low
        return canon[:-4] if low.endswith(".exe") else canon

    def _command(self, pc: PCommand, piped_from: Command | None) -> Command:
        saved = None
        if pc.call == "value":
            w = self._value(pc.name)
            name = Word("write-output")
            argv = [name, w]
        else:
            if isinstance(pc.name, Block) and pc.name.kind == "{":  # & { ... } runs the block
                self._stmts(pc.name.stmts)
                name = Word("&{}")
            else:
                name = self._value(pc.name)
            if self._canon(name) in ("foreach-object", "where-object") and piped_from is not None:
                # `gci ~ | % { ri $_.FullName }`: $_ is each item the listing yields
                from .fs import listed_items

                items = listed_items(piped_from)
                if items and not any(flt for _, flt in items):
                    ws = tuple(w for w, _ in items)
                    saved = {k: self.vars.get(k) for k in ("_", "psitem")}
                    each = ws[0] if len(ws) == 1 else Word(",".join(w.text for w in ws), glob=any(w.glob for w in ws), items=ws)
                    self.vars["_"] = self.vars["psitem"] = each
            argv = [name]
            for a in pc.args:
                if isinstance(a, Param):
                    argv.append(Word("-" + a.name.lower() + (":" if a.value is not None else "")))
                    if a.value is not None:
                        argv.append(self._value(a.value))
                else:
                    argv.append(self._value(a))
            if saved is not None:
                for k, v in saved.items():
                    if v is None:
                        self.vars.pop(k, None)
                    else:
                        self.vars[k] = v
        redirs = []
        for op, target in pc.redirs:
            redirs.append(Redirect(op=op, target=self._value(target) if target is not None else None))
        if not name.dynamic and pc.call != "value":
            argv[0] = Word(self._canon(name), refs=name.refs)
        env = {k[4:].upper(): v for k, v in self.vars.items() if k.startswith("env:")}  # $env:X = ... reaches every later program
        cmd = Command(argv=argv, redirects=redirs, env=env, cwd=self.cwd, pipe_in=piped_from, shell="powershell", via=self.via, depth=self.depth)
        self.out.append(cmd)
        self._builtin(cmd)
        return cmd

    def _builtin(self, cmd: Command) -> None:
        name = cmd.name
        args = [a for a in cmd.argv[1:] if not a.text.startswith("-")]
        if name == "set-location":
            pos = _param(cmd, "path", "literalpath", positional=0)
            if pos is None and not args:
                return
            target = pos if pos is not None else args[0]
            self.cwd = None if target.dynamic else self.ctx.canon(target.text, base=self.cwd)
        elif name == "push-location":
            self.stack.append(self.cwd)
            pos = _param(cmd, "path", "literalpath", positional=0)
            if pos is not None:
                self.cwd = None if pos.dynamic else self.ctx.canon(pos.text, base=self.cwd)
        elif name == "pop-location":
            self.cwd = self.stack.pop() if self.stack else None
        elif name == "set-variable" and len(args) >= 2:
            self.vars[args[0].text.lower()] = args[1]
        elif name in ("set-alias", "new-alias"):
            n = _param(cmd, "name", positional=0)
            v = _param(cmd, "value", positional=1)
            if n is not None and v is not None and not n.dynamic and not v.dynamic:
                self.aliases[n.text.lower()] = v.text.lower()

    # -- values ---------------------------------------------------------------
    def _value(self, node) -> Word:
        if node is None:
            return Word("")
        if isinstance(node, Lit):
            return Word(node.text, glob=(not node.quoted and bool(re.search(r"[*?\[]", node.text))))
        if isinstance(node, VarRef):
            return self._var(node.name)
        if isinstance(node, Concat):
            ws = [self._value(p) for p in node.parts]
            return Word("".join(w.text for w in ws), dynamic=node.dynamic_op or any(w.dynamic for w in ws), refs=frozenset().union(*(w.refs for w in ws)))
        if isinstance(node, Array):
            ws = [self._value(p) for p in node.items]
            return Word(",".join(w.text for w in ws), dynamic=any(w.dynamic for w in ws), refs=frozenset().union(*(w.refs for w in ws)), items=tuple(ws))
        if isinstance(node, Block):
            inner = Evaluator(self.ctx, self.vars, self.cwd, via=node.kind + "...", depth=self.depth + 1)
            inner._stmts(node.stmts)
            self.out.extend(inner.out)
            refs = frozenset().union(*(w.refs for c in inner.out for w in c.argv)) if inner.out else frozenset()
            if node.kind == "(" and len(node.stmts) == 1 and isinstance(node.stmts[0], Pipeline) and len(node.stmts[0].elements) == 1:
                if not isinstance(node.stmts[0].elements[0], PCommand):
                    return self._value(node.stmts[0].elements[0])  # ('a' + 'b') is just a value
                folded = inner._fold(inner.out[-1] if inner.out else None)  # (Join-Path $HOME 'x')
                if folded is not None:
                    return folded
            return Word("", dynamic=True, refs=refs, subs=(node.kind,))
        if isinstance(node, Hashtable):
            inner = Evaluator(self.ctx, self.vars, self.cwd, via="@{...}", depth=self.depth + 1)
            inner._stmts(node.stmts)
            refs = frozenset().union(*(w.refs for c in inner.out for w in c.argv)) if inner.out else frozenset()
            return Word("@{}", dynamic=True, refs=refs)
        if isinstance(node, Static):
            args = [self._value(a) for a in _arglist(node.args)]
            typ = node.type.removeprefix("system.")
            self.out.append(Command([Word(f"[{typ}]::{node.member}")] + args, shell="powershell", cwd=self.cwd, via=self.via or "static", depth=self.depth))
            refs = frozenset().union(*(a.refs for a in args)) if args else frozenset()
            if node.member.lower() == "getenvironmentvariable" and args and not args[0].dynamic:
                refs |= {args[0].text.upper()}  # the value of that variable
                known = self._machine("env:" + args[0].text.lower())
                if known is not None:
                    return Word(known, refs=refs)
            if typ == "environment" and node.member == "getfolderpath" and args and not args[0].dynamic:
                folder = self._special_folder(args[0].text.lower().rsplit(":", 1)[-1])
                if folder is not None:
                    return Word(folder)
            if typ in ("io.path", "path") and node.member in ("combine", "join") and args and not any(a.dynamic for a in args):
                return Word("/".join(a.text.rstrip("/\\") for a in args[:-1]) + "/" + args[-1].text.lstrip("/\\"), refs=refs)
            return Word("", dynamic=True, refs=refs)
        if isinstance(node, Member):
            target = self._value(node.target)
            args = [self._value(a) for a in _arglist(node.args)]
            if node.args is not None:
                self.out.append(Command([Word("." + node.member), target] + args, shell="powershell", cwd=self.cwd, via=self.via or "method", depth=self.depth))
            elif node.member.lower() in ("length", "count", "isnullorempty"):
                return Word("", dynamic=True)  # how long, not what: no secret in it
            elif node.member.lower() in ("fullname", "path", "pspath", "providerpath") and not target.dynamic:
                return target  # an item's full path is the item
            return Word("", dynamic=True, refs=target.refs)
        if isinstance(node, (Pipeline,)):
            return self._pipeline(node, capture=True)
        if isinstance(node, PCommand):
            self._command(node, None)
            return Word("", dynamic=True)
        return Word("", dynamic=True)

    def _var(self, name: str) -> Word:
        refs = frozenset({name.removeprefix("env:").upper()})
        if name.startswith("env:") and name[4:] in ("path", "pathext", "psmodulepath"):
            refs = frozenset()
        if name in self.vars:
            v = self.vars[name]
            return dataclasses.replace(v, refs=refs | v.refs)
        known = self._machine(name)
        if known is not None:
            return Word(known, refs=refs)
        if name in ("true", "false", "null"):
            return Word("" if name == "null" else name)
        return Word("", dynamic=True, refs=refs)

    def _special_folder(self, name: str) -> str | None:
        home = self.ctx.home
        if name == "userprofile":
            return home
        if not self.ctx.windows:
            return None
        return {
            "desktop": home + "/desktop", "desktopdirectory": home + "/desktop", "mydocuments": home + "/documents", "personal": home + "/documents",
            "applicationdata": home + "/appdata/roaming", "localapplicationdata": home + "/appdata/local",
            "startup": home + "/appdata/roaming/microsoft/windows/start menu/programs/startup",
            "windows": "c:/windows", "system": "c:/windows/system32", "programfiles": "c:/program files", "commonapplicationdata": "c:/programdata",
        }.get(name)

    def _machine(self, name: str) -> str | None:
        ctx = self.ctx
        home = ctx.home
        table = {
            "home": home, "env:userprofile": home, "env:home": home,
            "pwd": self.cwd, "env:temp": ctx.temp[0] if ctx.temp else None, "env:tmp": ctx.temp[0] if ctx.temp else None,
            "env:appdata": home + "/appdata/roaming", "env:localappdata": home + "/appdata/local",
            "profile": home + ("/documents/powershell/microsoft.powershell_profile.ps1" if ctx.windows else "/.config/powershell/microsoft.powershell_profile.ps1"),
            "env:systemroot": "c:/windows", "env:windir": "c:/windows",
            "env:homedrive": home[:2] if ctx.windows else None, "env:homepath": home[2:] if ctx.windows else None,
            "env:programfiles": "c:/program files", "env:programdata": "c:/programdata",
        }
        return table.get(name)


def _param(cmd: Command, *names: str, positional: int | None = None) -> Word | None:
    """Value of a named parameter (any unique prefix), else the n-th positional value."""
    pos = 0
    argv = cmd.argv[1:]
    i = 0
    while i < len(argv):
        t = argv[i].text
        if t.startswith("-") and not argv[i].dynamic and re.fullmatch(r"-[\w?-]+:?", t):
            pname = t[1:].rstrip(":")
            if any(n.startswith(pname) for n in names) and i + 1 < len(argv):
                return argv[i + 1]
            i += 2 if t.endswith(":") else 1
            continue
        if positional is not None and pos == positional:
            return argv[i]
        pos += 1
        i += 1
    return None


def evaluate(src: str, ctx, env: dict | None = None, cwd: str | None = "", via: str = "", depth: int = 0) -> list[Command]:
    return Evaluator(ctx, env, cwd, via, depth).run(src)

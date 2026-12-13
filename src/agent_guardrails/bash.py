"""Bash, read the way bash reads it.

The guard never runs anything. It reads the command line and works out the
simple commands bash would run, in the order it would run them, with quotes
removed and every expansion it can settle from the command line alone:

    D=.claude; cd "$D" && echo x > 'hoo'ks/guard.sh

becomes one command, `echo x`, run in `<cwd>/.claude`, writing to
`<cwd>/.claude/hooks/guard.sh`. What can't be settled (`$(curl ...)`, a
variable set elsewhere) is kept and marked *dynamic*, so the policy can ask a
person instead of guessing.

Three steps:
  1. `Lexer` turns text into words, operators and redirections. Words keep
     their parts (literal text, `$VAR`, `$(...)`, `~`) unresolved.
  2. `_group` cuts the token stream into simple commands and subshell marks.
  3. `Evaluator` walks the commands in order, keeps variables and the working
     folder up to date, and resolves each word. `$(...)` inside a word is
     evaluated too: what it runs is also something the guard has to judge.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .model import ENV_DUMP, Command, Redirect, Word, is_env_dump

# ---------------------------------------------------------------------------
# 1. Lexer
# ---------------------------------------------------------------------------


@dataclass
class Lit:
    text: str
    quoted: bool


@dataclass
class Var:
    name: str
    op: str = ""
    arg: str = ""
    quoted: bool = False


@dataclass
class Sub:
    tokens: list
    kind: str  # "$(", "`", "<(", ">("
    quoted: bool


@dataclass
class Tilde:
    user: str


@dataclass
class Arith:
    text: str


@dataclass
class RawWord:
    parts: list
    raw: str


@dataclass
class RawRedir:
    op: str
    fd: str
    target: RawWord | None
    heredoc: str | None = None
    heredoc_quoted: bool = False


_REDIR = re.compile(r"(\d+|\{[A-Za-z_]\w*\})?(&>>|&>|>>|>\||>&|<<<|<<-|<<|<>|<&|>|<)")
_OPS = ("&&", "||", ";;&", ";;", ";&", "|&", "|", "&", ";", "(", ")")
_META = set(" \t\n;&|()<>")
_ANSI = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b", "E": "\x1b", "\\": "\\", "'": "'", '"': '"', "?": "?"}


class Lexer:
    def __init__(self, src: str):
        self.s = src
        self.n = len(src)
        self.i = 0
        self.heredocs: list[RawRedir] = []
        self.backticks = 0  # inside `...`, a backtick ends the word

    # tokens: ("word", RawWord) | ("op", str) | ("redir", RawRedir)
    def tokens(self, until: str | None = None) -> list:
        out: list = []
        s = self.s
        depth = 0  # subshells opened inside this $( ... )
        while self.i < self.n:
            c = s[self.i]
            if c in " \t":
                self.i += 1
                continue
            if c == "\\" and s.startswith("\\\n", self.i):
                self.i += 2
                continue
            if c == "\n":
                self.i += 1
                out.append(("op", "\n"))
                self._read_heredocs()
                continue
            if c == "#":
                while self.i < self.n and s[self.i] != "\n":
                    self.i += 1
                continue
            if until == ")" and c == ")" and depth == 0:
                self.i += 1
                return out
            if until == "`" and c == "`":
                self.i += 1
                self.backticks -= 1
                return out
            if c in "<>" and s.startswith("(", self.i + 1):
                out.append(("word", self._word()))
                continue
            m = _REDIR.match(s, self.i)
            if m and (m.group(1) is None or m.start() == self.i):
                self.i = m.end()
                out.append(("redir", self._redir(m.group(2), m.group(1) or "")))
                continue
            for op in _OPS:
                if s.startswith(op, self.i):
                    self.i += len(op)
                    out.append(("op", op))
                    if op == "(":
                        depth += 1
                    elif op == ")":
                        depth = max(0, depth - 1)
                    break
            else:
                out.append(("word", self._word()))
        return out

    def _skip_blanks(self) -> None:
        while self.i < self.n and self.s[self.i] in " \t":
            self.i += 1

    def _redir(self, op: str, fd: str) -> RawRedir:
        self._skip_blanks()
        if op in ("<<", "<<-"):
            start = self.i
            word = self._word()
            quoted = any(isinstance(p, Lit) and p.quoted for p in word.parts)
            delim = "".join(p.text for p in word.parts if isinstance(p, Lit))
            r = RawRedir(op, fd, word, heredoc="", heredoc_quoted=quoted)
            r._delim = delim or self.s[start:self.i]  # type: ignore[attr-defined]
            self.heredocs.append(r)
            return r
        if self.i >= self.n or self.s[self.i] in "\n;&|()":
            return RawRedir(op, fd, None)
        return RawRedir(op, fd, self._word())

    def _read_heredocs(self) -> None:
        for r in self.heredocs:
            delim = r._delim  # type: ignore[attr-defined]
            lines = []
            while self.i <= self.n:
                j = self.s.find("\n", self.i)
                line = self.s[self.i:] if j == -1 else self.s[self.i:j]
                self.i = self.n if j == -1 else j + 1
                check = line.lstrip("\t") if r.op == "<<-" else line
                if check == delim:
                    break
                lines.append(line)
                if j == -1:
                    break
            r.heredoc = "\n".join(lines)
        self.heredocs = []

    def _word(self) -> RawWord:
        s, start = self.s, self.i
        parts: list = []
        buf: list[str] = []

        def flush(quoted: bool = False) -> None:
            if buf:
                parts.append(Lit("".join(buf), quoted))
                buf.clear()

        first = True
        while self.i < self.n:
            c = s[self.i]
            if c in "<>" and s.startswith("(", self.i + 1):
                flush()
                kind = c + "("
                self.i += 2
                parts.append(Sub(self.tokens(until=")"), kind, False))
                first = False
                continue
            if c == "`" and self.backticks:
                break
            if c in _META:
                if c == "(" and re.fullmatch(r"[A-Za-z_]\w*\+?=", "".join(buf)):
                    # array assignment: name=(a b c); keep it as one literal word
                    depth, j = 0, self.i
                    while j < self.n:
                        if s[j] == "(":
                            depth += 1
                        elif s[j] == ")":
                            depth -= 1
                            if depth == 0:
                                break
                        j += 1
                    buf.append(s[self.i:j + 1])
                    self.i = j + 1
                    continue
                break
            if c == "\\":
                if self.i + 1 < self.n:
                    nxt = s[self.i + 1]
                    if nxt == "\n":
                        self.i += 2
                        continue
                    flush()
                    parts.append(Lit(nxt, True))
                    self.i += 2
                else:
                    self.i += 1
                first = False
                continue
            if c == "'":
                flush()
                j = s.find("'", self.i + 1)
                j = self.n if j == -1 else j
                parts.append(Lit(s[self.i + 1:j], True))
                self.i = j + 1
                first = False
                continue
            if c == "$" and s.startswith("$'", self.i):
                flush()
                self.i += 2
                parts.append(Lit(self._ansi_c(), True))
                first = False
                continue
            if c == '"' or (c == "$" and s.startswith('$"', self.i)):
                flush()
                self.i += 2 if c == "$" else 1
                parts.extend(self._double())
                first = False
                continue
            if c == "$":
                flush()
                parts.append(self._dollar(quoted=False))
                first = False
                continue
            if c == "`":
                flush()
                self.i += 1
                self.backticks += 1
                parts.append(Sub(self.tokens(until="`"), "`", False))
                first = False
                continue
            if c == "~" and first:
                j = self.i + 1
                while j < self.n and (s[j].isalnum() or s[j] in "_-."):
                    j += 1
                if j >= self.n or s[j] == "/" or s[j] in _META:
                    parts.append(Tilde(s[self.i + 1:j]))
                    self.i = j
                    first = False
                    continue
            buf.append(c)
            self.i += 1
            first = False
        flush()
        return RawWord(parts, s[start:self.i])

    def _ansi_c(self) -> str:
        s, out = self.s, []
        while self.i < self.n and s[self.i] != "'":
            c = s[self.i]
            if c == "\\" and self.i + 1 < self.n:
                e = s[self.i + 1]
                if e in _ANSI:
                    out.append(_ANSI[e])
                    self.i += 2
                elif e == "x":
                    m = re.match(r"[0-9a-fA-F]{1,2}", s[self.i + 2:])
                    out.append(chr(int(m.group(), 16)) if m else "x")
                    self.i += 2 + (len(m.group()) if m else 0)
                elif e in "uU":
                    m = re.match(r"[0-9a-fA-F]{1,8}" if e == "U" else r"[0-9a-fA-F]{1,4}", s[self.i + 2:])
                    out.append(chr(int(m.group(), 16)) if m else e)
                    self.i += 2 + (len(m.group()) if m else 0)
                elif e in "01234567":
                    m = re.match(r"[0-7]{1,3}", s[self.i + 1:])
                    out.append(chr(int(m.group(), 8)))
                    self.i += 1 + len(m.group())
                elif e == "c" and self.i + 2 < self.n:
                    out.append(chr(ord(s[self.i + 2]) & 0x1F))
                    self.i += 3
                else:
                    out.append("\\" + e)
                    self.i += 2
                continue
            out.append(c)
            self.i += 1
        self.i += 1
        return "".join(out)

    def _double(self) -> list:
        s, parts, buf = self.s, [], []

        def flush() -> None:
            if buf:
                parts.append(Lit("".join(buf), True))
                buf.clear()

        while self.i < self.n:
            c = s[self.i]
            if c == '"':
                self.i += 1
                break
            if c == "\\" and self.i + 1 < self.n and s[self.i + 1] in '$`"\\\n':
                if s[self.i + 1] != "\n":
                    buf.append(s[self.i + 1])
                self.i += 2
                continue
            if c == "$":
                flush()
                parts.append(self._dollar(quoted=True))
                continue
            if c == "`":
                if self.backticks:
                    break  # the closing backtick of an enclosing `...`
                flush()
                self.i += 1
                self.backticks += 1
                parts.append(Sub(self.tokens(until="`"), "`", True))
                continue
            buf.append(c)
            self.i += 1
        flush()
        if not parts:
            parts.append(Lit("", True))
        return parts

    def _dollar(self, quoted: bool):
        s = self.s
        self.i += 1  # past $
        if s.startswith("((", self.i):
            depth, j = 0, self.i
            while j < self.n:
                if s[j] == "(":
                    depth += 1
                elif s[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            text = s[self.i + 2:j - 1]
            self.i = j + 1
            return Arith(text)
        if s.startswith("(", self.i):
            self.i += 1
            return Sub(self.tokens(until=")"), "$(", quoted)
        if s.startswith("{", self.i):
            depth, j = 0, self.i
            while j < self.n:
                if s[j] == "{":
                    depth += 1
                elif s[j] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            inner = s[self.i + 1:j]
            self.i = j + 1
            m = re.match(r"([!#]?)([A-Za-z_]\w*|\d+|[@*#?$!-])(.*)\Z", inner, re.S)
            if not m:
                return Var("?", "complex", inner, quoted)
            prefix, name, rest = m.groups()
            if prefix:
                return Var(name, "complex", inner, quoted)
            om = re.match(r"(:?[-=+?]|%%|%|##|#)(.*)\Z", rest, re.S)
            if om:
                return Var(name, om.group(1), om.group(2), quoted)
            return Var(name, "complex" if rest else "", rest, quoted)
        m = re.match(r"[A-Za-z_]\w*|\d|[@*#?$!-]", s[self.i:])
        if not m:
            return Lit("$", quoted)
        self.i += len(m.group())
        return Var(m.group(), "", "", quoted)


# ---------------------------------------------------------------------------
# 2. Grouping into simple commands
# ---------------------------------------------------------------------------

_RESERVED_LEAD = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "fi", "done", "esac", "time", "coproc"}


@dataclass
class RawCommand:
    words: list = field(default_factory=list)
    redirs: list = field(default_factory=list)
    pipe_in: bool = False
    background: bool = False


def _group(tokens: list) -> list:
    """Simple commands in order, with "push"/"pop" marks around subshells."""
    items: list = []
    cur = RawCommand()
    pipe_next = False
    depth = 0

    def finish(background: bool = False) -> None:
        nonlocal cur
        if cur.words or cur.redirs:
            cur.background = background
            items.append(cur)
        cur = RawCommand()

    for kind, val in tokens:
        if kind == "word":
            if not cur.words and not cur.redirs:
                cur.pipe_in = pipe_next
                pipe_next = False
            cur.words.append(val)
        elif kind == "redir":
            cur.redirs.append(val)
        elif val in ("|", "|&"):
            finish()
            pipe_next = True
        elif val == "(":
            if cur.words:  # function definition: name() { ... }
                cur.words.append(RawWord([Lit("()", False)], "()"))
                continue
            finish()
            items.append("push")
            depth += 1
        elif val == ")":
            if cur.words and cur.words[-1].raw == "()":
                finish()  # `name()`: the body that follows is its own command list
                continue
            finish()
            if depth:
                items.append("pop")
                depth -= 1
        else:
            finish(background=(val == "&"))
            pipe_next = False
    finish()
    items.extend(["pop"] * depth)
    return items


def parse(src: str) -> list:
    """Raw simple commands of a script (for callers that only need structure)."""
    lx = Lexer(src)
    toks = lx.tokens()
    if lx.heredocs:
        lx._read_heredocs()
    return _group(toks)


# ---------------------------------------------------------------------------
# 3. Evaluation
# ---------------------------------------------------------------------------

_ASSIGN = re.compile(r"([A-Za-z_]\w*)(\+?)=")
_SPECIAL_DYNAMIC = set("@*#?$!-0123456789")


class Evaluator:
    """Walks raw commands in order, tracking variables and the working folder.

    `env` holds variables known from the command line itself (and HOME-like
    values from the machine). Unknown variables resolve to dynamic words.
    """

    def __init__(self, ctx, env: dict[str, Word] | None = None, cwd: str | None = "", via: str = "", depth: int = 0):
        self.ctx = ctx
        self.env: dict[str, Word] = dict(env or {})
        self.cwd = ctx.cwd if cwd == "" else cwd
        self.oldpwd: str | None = None
        self.dirstack: list[str | None] = []
        self.via = via
        self.depth = depth
        self.out: list[Command] = []
        self.exported: dict[str, Word] = {}  # variables later commands see in their environment
        self.aliases: dict[str, str] = {}

    # -- public ----------------------------------------------------------
    def run(self, src: str) -> list[Command]:
        lx = Lexer(src)
        toks = lx.tokens()
        if lx.heredocs:
            lx._read_heredocs()
        self._run_items(_group(toks))
        return self.out

    def run_tokens(self, toks: list) -> list[Command]:
        self._run_items(_group(toks))
        return self.out

    # -- walking ------------------------------------------------------------
    def _run_items(self, items: list) -> None:
        stack: list[tuple] = []
        prev: Command | None = None
        for it in items:
            if it == "push":
                stack.append((dict(self.env), self.cwd, self.oldpwd, list(self.dirstack), dict(self.exported)))
                prev = None
                continue
            if it == "pop":
                if stack:
                    self.env, self.cwd, self.oldpwd, self.dirstack, self.exported = stack.pop()
                prev = None
                continue
            cmd = self._run_one(it, prev if it.pipe_in else None)
            prev = cmd

    def _run_one(self, rc: RawCommand, piped_from: Command | None) -> Command | None:
        words = list(rc.words)
        while words and self._lit(words[0]) in _RESERVED_LEAD:
            words.pop(0)
        if words and self._lit(words[0]) in ("function",):
            words = words[2:]
        if words and self._lit(words[0]) == "for":
            if len(words) > 1:
                name = self._lit(words[1]) or "_"
                items: list[Word] = []
                if len(words) > 3 and self._lit(words[2]) == "in":
                    for w in words[3:]:
                        items.extend(self._resolve_split(w))
                if items and len(items) <= 16 and not any(i.dynamic for i in items):
                    # the loop body runs once per value: judge it with all of them
                    self.env[name] = Word(items[0].text, items=tuple(items))
                else:
                    self.env[name] = Word("", dynamic=True)
            return None
        if words and self._lit(words[0]) in ("case", "select", "in", ";;"):
            return None
        if words and words[-1].raw == "()":
            return None  # a function definition line: `name()`; its body is read as it comes
        head = self._lit(words[0]) if words else None
        if head in self.aliases and self.depth < 8:
            inner = Evaluator(self.ctx, self.env, self.cwd, via="alias " + head, depth=self.depth + 1)
            inner.exported = dict(self.exported)
            inner.run(self.aliases[head] + "".join(" " + w.raw for w in words[1:]))
            self.out.extend(inner.out)
            return inner.out[-1] if inner.out else None

        # leading NAME=value words
        assigns: list[tuple[str, Word]] = []
        while words:
            m = self._assign_match(words[0])
            if not m:
                break
            name, value = m
            assigns.append((name, value))
            words.pop(0)

        redirs = [self._redir(r) for r in rc.redirs]
        argv: list[Word] = []
        for w in words:
            argv.extend(self._resolve_split(w))

        if not argv:
            for name, value in assigns:
                self.env[name] = value
            if not redirs:
                return None
        cmd = Command(
            argv=argv,
            redirects=redirs,
            env={**self.exported, **{k: v for k, v in assigns}},
            cwd=self.cwd,
            pipe_in=piped_from,
            shell="bash",
            via=self.via,
            depth=self.depth,
        )
        self.out.append(cmd)
        self._builtin_effects(cmd)
        return cmd

    def _builtin_effects(self, cmd: Command) -> None:
        """Builtins that change the shell's own state: cd, pushd, export ..."""
        if not cmd.argv or cmd.argv[0].dynamic:
            return
        name = cmd.argv[0].text
        args = cmd.argv[1:]
        if name in ("cd", "chdir"):
            args = [a for a in args if a.text not in ("-L", "-P", "-e", "-@", "--")]
            if not args:
                target = self.ctx.home
            elif args[0].text == "-":
                target = self.oldpwd
            else:
                target = None if args[0].dynamic else self.ctx.canon(args[0].text, base=self.cwd)
            self.oldpwd, self.cwd = self.cwd, target
        elif name == "pushd":
            args = [a for a in args if not a.text.startswith("-") and not a.text.startswith("+")]
            target = None
            if args:
                target = None if args[0].dynamic else self.ctx.canon(args[0].text, base=self.cwd)
            self.dirstack.append(self.cwd)
            self.oldpwd, self.cwd = self.cwd, target
        elif name == "popd":
            target = self.dirstack.pop() if self.dirstack else None
            self.oldpwd, self.cwd = self.cwd, target
        elif name in ("export", "declare", "typeset", "local", "readonly"):
            for a in args:
                if a.text.startswith("-"):
                    continue
                m = re.match(r"([A-Za-z_]\w*)=(.*)\Z", a.text, re.S)
                if m:
                    self.env[m.group(1)] = Word(m.group(2), dynamic=a.dynamic, refs=a.refs)
                    if name == "export" or "-x" in [x.text for x in args]:
                        self.exported[m.group(1)] = self.env[m.group(1)]
                elif name == "export" and re.fullmatch(r"[A-Za-z_]\w*", a.text) and a.text in self.env:
                    self.exported[a.text] = self.env[a.text]
        elif name == "unset":
            for a in args:
                self.env.pop(a.text, None)
                self.exported.pop(a.text, None)
        elif name == "alias":
            for a in args:
                m = re.match(r"([^=\s]+)=(.*)\Z", a.text, re.S)
                if m and not a.dynamic:
                    self.aliases[m.group(1)] = m.group(2)
        elif name in ("read", "mapfile", "readarray", "getopts"):
            for a in args:
                if re.fullmatch(r"[A-Za-z_]\w*", a.text):
                    self.env[a.text] = Word("", dynamic=True)

    # -- words ----------------------------------------------------------------
    @staticmethod
    def _lit(w: RawWord) -> str | None:
        if all(isinstance(p, Lit) for p in w.parts):
            return "".join(p.text for p in w.parts)
        return None

    def _assign_match(self, w: RawWord):
        if not w.parts or not isinstance(w.parts[0], Lit) or w.parts[0].quoted:
            return None
        m = _ASSIGN.match(w.parts[0].text)
        if not m:
            return None
        first = w.parts[0].text[m.end():]
        rest = [Lit(first, False)] + w.parts[1:]
        if re.match(r"~(?=/|$)", first):  # `D=~` and `D=~/x` expand like a word start
            rest = [Tilde(""), Lit(first[1:], False)] + w.parts[1:]
        value = self._resolve_parts(rest, tilde_ok=True)
        if m.group(2) == "+" and m.group(1) in self.env:
            old = self.env[m.group(1)]
            value = Word(old.text + value.text, dynamic=old.dynamic or value.dynamic, refs=old.refs | value.refs)
        return m.group(1), value

    def _redir(self, r: RawRedir) -> Redirect:
        target = None
        if r.target is not None and r.op not in ("<<", "<<-"):
            target = self._resolve(r.target)
        return Redirect(op=r.op, fd=r.fd, target=target, heredoc=r.heredoc if r.op in ("<<", "<<-") else None)

    def _resolve_split(self, w: RawWord) -> list[Word]:
        loop = next((p for p in w.parts if isinstance(p, Var) and p.op == "" and self.env.get(p.name) is not None and self.env[p.name].items), None)
        if loop is not None:
            out: list[Word] = []
            for item in self.env[loop.name].items:
                parts = [Lit(item.text, quoted=not item.glob) if (isinstance(x, Var) and x.name == loop.name and x.op == "") else x for x in w.parts]
                out.extend(self._resolve_split(RawWord(parts, w.raw)))
            return out
        variants = _expand_braces(w.parts)
        out: list[Word] = []
        for parts in variants:
            word = self._resolve_parts(parts)
            # an unquoted lone $VAR or $(...) splits on blanks
            if len(parts) == 1 and isinstance(parts[0], (Var, Sub)) and not parts[0].quoted and not word.dynamic and self._ifs_split(word.text) != [word.text]:
                out.extend(Word(t, refs=word.refs) for t in self._ifs_split(word.text))
            else:
                out.append(word)
        return out

    def _ifs_split(self, text: str) -> list[str]:
        ifs = self.env.get("IFS")
        if ifs is None or ifs.dynamic:
            return text.split()
        if not ifs.text:
            return [text]
        return [t for t in re.split("[" + re.escape(ifs.text) + "]+", text) if t]

    def _resolve(self, w: RawWord) -> Word:
        return self._resolve_parts(w.parts)

    def _resolve_parts(self, parts: list, tilde_ok: bool = True) -> Word:
        text: list[str] = []
        dynamic = glob = False
        refs: set[str] = set()
        subs: list[str] = []
        for p in parts:
            if isinstance(p, Lit):
                text.append(p.text)
                if not p.quoted and re.search(r"[*?\[]", p.text):
                    glob = True
            elif isinstance(p, Tilde):
                if p.user:
                    dynamic = True
                    text.append("~" + p.user)
                else:
                    text.append(self.ctx.home)
            elif isinstance(p, Var):
                v = self._var(p)
                text.append(v.text)
                dynamic |= v.dynamic
                refs |= v.refs
            elif isinstance(p, Sub):
                inner = Evaluator(self.ctx, self.env, self.cwd, via=p.kind.strip("(") + "(...)", depth=self.depth + 1)
                inner.run_tokens(p.tokens)
                self.out.extend(inner.out)
                folded = self._fold(inner.out) if p.kind in ("$(", "`") else None
                if folded is not None:
                    text.append(folded)  # $(echo ~), $(printf rm), $(pwd): plain text
                else:
                    subs.append(p.kind)
                    dynamic = True
                    if any(is_env_dump(c) for c in inner.out):
                        refs.add(ENV_DUMP)  # $(env): every secret in the environment
            elif isinstance(p, Arith):
                text.append("0")
                dynamic = True
        return Word("".join(text), dynamic=dynamic, glob=glob, refs=frozenset(refs), subs=tuple(subs))

    def _fold(self, cmds: list[Command]) -> str | None:
        """The output of a command substitution, when it is plain text."""
        if len(cmds) != 1:
            return None
        c = cmds[0]
        if c.redirects or c.pipe_in is not None or not c.argv or any(w.dynamic for w in c.argv):
            return None
        name, args = c.argv[0].text, [w.text for w in c.argv[1:]]
        if name == "echo":
            while args and args[0] in ("-n", "-e", "-E"):
                args = args[1:]
            return " ".join(args)
        if name == "printf" and args:
            fmt, rest = args[0], args[1:]
            if "%" not in fmt.replace("%%", ""):
                return fmt.replace("%%", "%").replace("\\n", "\n").replace("\\t", "\t").rstrip("\n")
            if fmt in ("%s", "%s\\n", "%s "):
                sep = {"%s": "", "%s\\n": "\n", "%s ": " "}[fmt]
                return sep.join(rest).rstrip("\n")
            return None
        if name == "pwd" and not args and self.cwd:
            return self.cwd
        if name in ("dirname", "basename") and len(args) == 1:
            t = args[0].rstrip("/") or "/"
            if name == "basename":
                return t.rsplit("/", 1)[-1]
            return t.rsplit("/", 1)[0] or "/" if "/" in t else "."
        return None

    def _var(self, v: Var) -> Word:
        name = v.name
        refs = frozenset({name}) if name not in _SPECIAL_DYNAMIC else frozenset()
        known = self.env.get(name)
        if known is not None and known.items:  # a loop variable outside a plain word
            return Word(known.text, dynamic=True, refs=refs)
        if v.op == "complex" and re.fullmatch(r"![A-Za-z_]\w*", v.arg or ""):
            if known is not None and not known.dynamic and re.fullmatch(r"[A-Za-z_]\w*", known.text):
                target = self._var(Var(known.text))
                return Word(target.text, dynamic=target.dynamic, refs=refs | target.refs | frozenset({known.text}))
            return Word("", dynamic=True, refs=refs)
        if known is None:
            known = self._machine_var(name)
        if v.op == "" or v.op in (":?", "?"):
            if known is None:
                return Word("", dynamic=True, refs=refs)
            return Word(known.text, dynamic=known.dynamic, refs=refs | known.refs)
        if v.op in ("%", "%%", "#", "##"):
            if known is None or known.dynamic or not v.arg or re.search(r"[$`]", v.arg):
                return Word("", dynamic=True, refs=refs)
            return Word(_trim(known.text, v.op, v.arg), refs=refs | known.refs)
        if v.op in (":-", "-", ":=", "="):
            if known is not None and not known.dynamic and (known.text or v.op in ("-", "=")):
                return Word(known.text, refs=refs | known.refs)
            default = self._resolve_parts(Lexer(v.arg)._word().parts) if v.arg else Word("")
            if known is not None and not known.dynamic:
                return Word(default.text, dynamic=default.dynamic, refs=refs | default.refs)
            # set or not set is only known at run time: keep the default as the
            # likely value, but mark the word as unknown
            if v.op in (":=", "="):
                self.env[name] = Word(default.text, dynamic=True, refs=default.refs)
            return Word(default.text, dynamic=True, refs=refs | default.refs)
        return Word("", dynamic=True, refs=refs | (known.refs if known else frozenset()))

    def _machine_var(self, name: str) -> Word | None:
        ctx = self.ctx
        if name == "HOME":
            return Word(ctx.home)
        if name == "PWD":
            return Word(self.cwd) if self.cwd else None
        if name == "OLDPWD":
            return Word(self.oldpwd) if self.oldpwd else None
        if name in ("TMPDIR", "TEMP", "TMP") and ctx.temp:
            return Word(ctx.temp[0])
        if name == "USERPROFILE" and ctx.windows:
            return Word(ctx.home)
        return None


def _trim(value: str, op: str, pattern: str) -> str:
    """${v%pat} ${v%%pat} ${v#pat} ${v##pat}: drop the shortest or longest match."""
    import fnmatch

    rx = re.compile(fnmatch.translate(pattern))
    n = len(value)
    if op in ("%", "%%"):
        cuts = [i for i in range(n + 1) if rx.match(value[i:])]
        return value[:(max(cuts) if op == "%" else min(cuts))] if cuts else value
    cuts = [i for i in range(n + 1) if rx.match(value[:i])]
    return value[(min(cuts) if op == "#" else max(cuts)):] if cuts else value


def _expand_braces(parts: list, limit: int = 64) -> list[list]:
    """`/{etc,usr}` becomes `/etc` and `/usr`. Only unquoted literal text expands."""
    for idx, p in enumerate(parts):
        if isinstance(p, Lit) and not p.quoted:
            m = re.search(r"\{([^{}]*,[^{}]*)\}", p.text)
            if m:
                out = []
                for alt in m.group(1).split(","):
                    np = parts[:idx] + [Lit(p.text[:m.start()] + alt + p.text[m.end():], False)] + parts[idx + 1:]
                    out.extend(_expand_braces(np, limit))
                    if len(out) >= limit:
                        return out[:limit]
                return out
    return [parts]


def evaluate(src: str, ctx, env: dict[str, Word] | None = None, cwd: str | None = "", via: str = "", depth: int = 0) -> list[Command]:
    """All simple commands `src` would run, resolved as far as the text allows."""
    return Evaluator(ctx, env, cwd, via, depth).run(src)

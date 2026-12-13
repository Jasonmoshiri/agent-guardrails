"""From commands to effects.

`Analyzer` takes what the agent wants to run, has the right shell reader turn
it into simple commands, and asks a *model* of each program what it would do:
which paths it deletes, writes or shows, and whether it does something a
person should decide on (publishing, force-pushing, deleting cloud resources).

Commands that run other commands (`sudo`, `env`, `xargs`, `find -exec`,
`bash -c`, `eval`, `powershell -EncodedCommand`, `python -c "os.system(...)"`)
are unwrapped and analyzed in turn. When the guard can't see what will run
(a command name that is only known at run time, code piped in from the
internet), it says so with an `ask`: a person decides.
"""
from __future__ import annotations

import base64
import re

from . import bash, cmdshell, powershell
from .model import ASK, DENY, ENV_DUMP, Command, Effect, Word

MAX_DEPTH = 8

SECRET_NAME = re.compile(
    r"(?:^|_)(?:TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|PWD_?HASH|API_?KEY|ACCESS_?KEY|SECRET_?KEY|PRIVATE_?KEY|"
    r"CLIENT_?SECRET|CREDENTIALS?|AUTH_?TOKEN|SESSION_?TOKEN|COOKIE|PAT|DSN|DATABASE_URL|CONN(?:ECTION)?_?STR(?:ING)?)(?:_|$)"
    r"|^(?:GH_TOKEN|GITHUB_TOKEN|NPM_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)$",
    re.I,
)
SECRET_LITERAL = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9-_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY)")


def is_secret_name(name: str) -> bool:
    return bool(SECRET_NAME.search(name))


def secret_refs(words) -> list[str]:
    names = set()
    for w in words:
        names |= {r for r in w.refs if is_secret_name(r)}
    return sorted(names)


_SUMMARIZERS = {"wc", "sha256sum", "sha1sum", "sha512sum", "sha224sum", "sha384sum", "md5sum", "md5", "shasum", "b2sum", "cksum", "sum", "measure-object"}


def is_summarizer(cmd: Command) -> bool:
    """A command whose output says how much or whether, never what: `wc`, `sha256sum`, `grep -c`."""
    if not cmd.argv or cmd.argv[0].dynamic:
        return False
    name = basename(cmd.argv[0].text).lower()
    if name in _SUMMARIZERS:
        return True
    flags = {w.text for w in cmd.argv[1:]}
    return name in ("grep", "egrep", "fgrep", "rg") and bool(flags & {"-c", "-q", "--count", "--quiet", "--silent", "-s"}) and not flags & {"-o", "--only-matching"}


def basename(text: str) -> str:
    t = text.replace("\\", "/").rstrip("/")
    b = t.rsplit("/", 1)[-1]
    if b.lower().endswith(".exe"):
        b = b[:-4]
    return b


class Analyzer:
    def __init__(self, ctx, policy):
        self.ctx = ctx
        self.policy = policy  # for paths: which are secret / protected
        self.written: set[str] = set()  # files written earlier in the same request
        self.effects: list[Effect] = []
        self.commands: list[Command] = []
        self.find_filter = ""
        self.links: dict[str, tuple] = {}  # link path -> (target path, as written)
        self.sinks: dict[int, Command] = {}  # id(command) -> the command its output is piped into
        from . import fs, run, services  # noqa: F401  (registers models)
        from .registry import MODELS

        self.models = MODELS

    # ------------------------------------------------------------------
    # entry points
    # ------------------------------------------------------------------
    def shell(self, src: str, shell: str, cwd: str | None = "", env: dict | None = None, via: str = "", depth: int = 0) -> None:
        if depth > MAX_DEPTH:
            self.ask("nesting", "unverifiable", "the command nests shells inside shells too deeply to follow")
            return
        reader = {"bash": bash, "powershell": powershell, "cmd": cmdshell}[shell]
        try:
            cmds = reader.evaluate(src, self.ctx, env=env, cwd=cwd, via=via, depth=depth)
        except RecursionError:
            self.ask("unparseable", "unverifiable", "the command is too deeply nested to read")
            return
        for c in cmds:
            if c.pipe_in is not None:
                self.sinks[id(c.pipe_in)] = c
        for c in cmds:
            self.command(c)

    def command(self, cmd: Command) -> None:
        self.commands.append(cmd)
        for r in cmd.redirects:
            self._redirect(r, cmd)
        if not cmd.argv:
            return
        head = cmd.argv[0]
        if head.dynamic:
            what = "a command substitution" if head.subs else "a variable set outside this command"
            self.ask("dynamic-command", "unverifiable", f"the program to run comes from {what}, so the guard can't see what will run", hint="Write the command name out literally.")
            return
        name = basename(head.text) if cmd.shell != "powershell" else head.text.lower()
        if cmd.shell == "cmd":
            name = name.lower()
        if name.startswith("\\"):
            name = name[1:]
        model = self.models.get((cmd.shell, name)) or self.models.get(("*", name))
        if model is None and cmd.shell != "bash":
            model = self.models.get(("*", name.lower()))
        if model is None and cmd.shell == "powershell":
            from .services import dotnet_model

            model = dotnet_model(head.text)
        if model is not None:
            model(self, cmd)
        elif self._is_local_script(head.text):
            self._run_file(head, cmd)

    # ------------------------------------------------------------------
    # helpers the models use
    # ------------------------------------------------------------------
    def path(self, w: Word | str | None, cmd: Command) -> str | None:
        if w is None:
            return None
        if isinstance(w, Word):
            if w.dynamic:
                return None
            text = w.text
        else:
            text = w
        if cmd.cwd is None and not _absolute(text):
            return None
        return self.ctx.canon(text, base=cmd.cwd)

    def add(self, e: Effect) -> None:
        self.effects.append(e)

    def delete(self, w: Word, cmd: Command, recursive: bool = False, partial: bool = False) -> None:
        if w.text in ("/dev/null",):
            return
        self.add(Effect("delete", self.path(w, cmd), raw=w.text, recursive=recursive, rule="partial" if partial else "", detail=self.find_filter if partial else ""))

    def add_send(self, hosts: list[str], names: list[str], via: str) -> None:
        """Secret values (by variable name) leave the machine for `hosts`."""
        names = ["every environment variable" if n == ENV_DUMP else n for n in names]
        for h in hosts:
            self.add(Effect("secret-out", raw=", ".join(names), detail=h, reason=via))

    def write(self, w: Word | str, cmd: Command, partial: bool = False) -> None:
        text = w.text if isinstance(w, Word) else w
        if text in ("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "-", "nul", "NUL", "$null"):
            return
        p = self.path(w, cmd)
        if p:
            self.written.add(p)
        self.add(Effect("write", p, raw=text, rule="partial" if partial else ""))
        if p in self.links:  # written through a link made earlier in this command
            target, raw = self.links[p]
            self.add(Effect("write", target, raw=f"{raw} (through the link {text})"))

    def note_link(self, link: Word | str, target: Word | str, cmd: Command) -> None:
        lp = self.path(link, cmd)
        tp = self.path(target, cmd)
        if lp:
            self.links[lp] = (tp, target.text if isinstance(target, Word) else target)

    def output_hidden(self, cmd: Command) -> bool:
        """The output only feeds a counter or a checksum (`cat .env | wc -l`), so none of it is shown."""
        sink = self.sinks.get(id(cmd))
        return sink is not None and is_summarizer(sink)

    def read(self, w: Word | str, cmd: Command) -> None:
        text = w.text if isinstance(w, Word) else w
        if text in ("-", "/dev/stdin") or self.output_hidden(cmd) or is_summarizer(cmd):
            return
        self.add(Effect("read", self.path(w, cmd), raw=text))

    def extract(self, folder: Word | str | None, cmd: Command) -> None:
        p = self.path(folder, cmd) if folder is not None else cmd.cwd
        self.add(Effect("extract", p, raw=(folder.text if isinstance(folder, Word) else folder or ".")))

    def finding(self, decision: str, rule: str, category: str, reason: str, hint: str = "") -> None:
        self.add(Effect("finding", decision=decision, rule=rule, category=category, reason=reason, hint=hint))

    def ask(self, rule: str, category: str, reason: str, hint: str = "") -> None:
        self.finding(ASK, rule, category, reason, hint)

    def deny(self, rule: str, category: str, reason: str, hint: str = "") -> None:
        self.finding(DENY, rule, category, reason, hint)

    def run_argv(self, argv: list[Word], cmd: Command, via: str, env: dict | None = None) -> None:
        """Analyze `argv` as a command of its own (after sudo, env, xargs ...)."""
        if not argv:
            return
        if cmd.depth > MAX_DEPTH:
            self.ask("nesting", "unverifiable", "the command nests wrappers too deeply to follow")
            return
        sub = Command(argv=list(argv), env={**cmd.env, **(env or {})}, cwd=cmd.cwd, pipe_in=cmd.pipe_in, shell=cmd.shell if cmd.shell != "powershell" else "native", via=via, depth=cmd.depth + 1)
        if sub.shell == "native":
            sub.shell = "bash"
        self.command(sub)

    def run_code(self, text: Word | str, cmd: Command, shell: str, via: str, env: dict | None = None) -> None:
        """A string that will be run as code by `shell`."""
        if isinstance(text, Word):
            if text.dynamic:
                self.ask("dynamic-code", "unverifiable", f"{via} runs a string that is only known at run time", hint="Run the commands directly instead of building them as a string.")
                return
            text = text.text
        self.shell(text, shell, cwd=cmd.cwd, env=env, via=via, depth=cmd.depth + 1)

    def stdin_code(self, cmd: Command, interpreter: str, shell: str | None) -> None:
        """An interpreter reading its program from stdin: a heredoc, a here-string or a pipe."""
        for r in cmd.redirects:
            if r.op in ("<<", "<<-") and r.heredoc is not None:
                self._code(r.heredoc, cmd, interpreter, shell)
                return
            if r.op == "<<<" and r.target is not None:
                self._code(r.target, cmd, interpreter, shell)
                return
            if r.op == "<" and r.target is not None:
                self._run_file(r.target, cmd)
                return
        src = cmd.pipe_in
        if src is None:
            return
        self.piped_program(src, cmd, interpreter, shell)

    def piped_program(self, src: Command, cmd: Command, interpreter: str, shell: str | None) -> None:
        sname = basename(src.name).lower() if src.name else ""
        if sname in ("curl", "wget", "invoke-webrequest", "invoke-restmethod", "fetch", "http", "https", "aria2c", "lwp-request", "gh"):
            self.ask("remote-code", "unverifiable", f"pipes code downloaded from the internet into {interpreter}", hint="Download it to a file, read it, then run the file.")
        elif sname in ("base64", "base32", "xxd", "openssl", "gzip", "gunzip", "zcat", "bzcat", "xzcat", "rev", "tr", "uudecode", "certutil"):
            self.ask("decoded-code", "unverifiable", f"pipes decoded or transformed text into {interpreter}, so the code that runs isn't visible")
        elif sname in ("echo", "printf", "write-output") and src.argv[1:] and not any(w.dynamic for w in src.argv[1:]):
            text = " ".join(w.text for w in src.argv[1:] if not (sname == "echo" and w.text in ("-e", "-n", "-E")))
            if sname == "printf":
                text = src.argv[1].text.replace("\\n", "\n")
            self._code(text, cmd, interpreter, shell)
        elif sname in ("cat", "get-content", "type") and src.argv[1:]:
            for w in src.argv[1:]:
                if not w.text.startswith("-"):
                    self._run_file(w, src)
        else:
            self.ask("piped-code", "unverifiable", f"pipes the output of `{src.text()[:60]}` into {interpreter}, so the code that runs isn't visible")

    def _code(self, text: Word | str, cmd: Command, interpreter: str, shell: str | None) -> None:
        if shell:
            self.run_code(text, cmd, shell, via=interpreter)
        else:
            from .code import scan

            scan(self, text, cmd, interpreter)

    def _redirect(self, r, cmd: Command) -> None:
        if r.target is None:
            return
        sock = re.match(r"/dev/(tcp|udp)/([^/]*)/(\w*)", r.target.text)
        if sock:
            where = f"{sock.group(2) or 'a host'}:{sock.group(3) or '?'}"
            if cmd.argv and not cmd.argv[0].dynamic and basename(cmd.argv[0].text) in ("bash", "sh", "zsh", "dash", "ksh", "mksh", "busybox"):
                self.ask("reverse-shell", "expose", f"wires a shell to {where} through /dev/{sock.group(1)}: whoever is at the other end can run commands here")
            else:
                self.ask("raw-socket", "expose", f"opens a raw network connection to {where} through /dev/{sock.group(1)}")
            return
        if r.writes:
            self.write(r.target, cmd)
        elif r.reads:
            self.read(r.target, cmd)

    def _is_local_script(self, text: str) -> bool:
        t = text.replace("\\", "/")
        return t.startswith(("./", "../", "/", "~/")) or bool(re.match(r"[A-Za-z]:/", t)) or t.endswith((".sh", ".ps1", ".bat", ".cmd", ".py"))

    def _run_file(self, w: Word, cmd: Command) -> None:
        p = self.path(w, cmd)
        if w.dynamic and w.subs:
            self.ask("dynamic-script", "unverifiable", "runs a script whose contents come from another command at run time")
        elif p and p in self.written:
            self.ask("write-then-run", "unverifiable", f"runs {w.text}, a file this same command writes first, so the guard can't see what it does", hint="Write the file in one step, let it be reviewed, then run it.")


def _absolute(text: str) -> bool:
    t = text.replace("\\", "/")
    return t.startswith(("/", "~")) or bool(re.match(r"[A-Za-z]:/", t))


def decode_ps_encoded(b64: str) -> str | None:
    try:
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=False)
        return raw.decode("utf-16-le")
    except Exception:
        return None

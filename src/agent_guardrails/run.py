"""Models of programs that run other programs: wrappers, shells, interpreters."""
from __future__ import annotations

import re

from .analyze import decode_ps_encoded, is_secret_name, secret_refs
from .model import Word
from .registry import Args, PSArgs, model

# --------------------------------------------------------------------------
# wrappers: run the rest of the line as a command
# --------------------------------------------------------------------------

_WRAP_TAKES = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "-T", "--user", "--group", "--host", "--prompt", "--chdir"},
    "doas": {"-u", "-C"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "-p", "--class", "--classdata"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "chrt": {"-p"},
    "taskset": {"-c", "-p"},
    "strace": {"-e", "-o", "-p", "-s", "-u", "-E"},
    "ltrace": {"-e", "-o", "-p", "-s", "-u"},
    "flock": {"-w", "-E", "--timeout", "--conflict-exit-code"},
    "caffeinate": {"-t", "-w"},
    "nohup": set(), "time": {"-f", "-o", "--format", "--output"}, "command": set(), "builtin": set(), "exec": {"-a"},
    "unbuffer": set(), "chroot": {"--userspec", "--groups"}, "setsid": set(), "runuser": {"-u", "-g"}, "torsocks": set(), "proxychains": {"-f"},
    "dbus-launch": set(), "xvfb-run": {"-a", "-s", "-n"}, "catchsegv": set(), "systemd-run": {"-p", "--unit", "-u", "--property"},
}


@model(*_WRAP_TAKES)
def wrapper(a, cmd):
    name = cmd.name
    if name == "command" and any(w.text in ("-v", "-V") for w in cmd.argv[1:2]):
        return  # lookup only
    args = Args(cmd.argv[1:], takes=_WRAP_TAKES[name], stop_at_operand=True)
    rest = list(args.operands)
    if name == "timeout" and rest:
        rest = rest[1:]  # the duration
    elif name == "chroot" and rest:
        rest = rest[1:] or [Word("sh")]
    elif name == "flock":
        if args.has("-c", "--command"):
            return a.run_code(rest[-1] if rest else Word("", dynamic=True), cmd, "bash", via="flock -c")
        rest = rest[1:]
    elif name == "sudo" and (args.has("-s", "-i", "--shell", "--login") and not rest):
        return
    if name == "sudo" and args.has("-e", "--edit"):
        for w in rest:
            a.write(w, cmd)
        return
    a.run_argv(rest, cmd, via=name)


@model("env")
def env_(a, cmd):
    args = Args(cmd.argv[1:], takes={"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}, stop_at_operand=True)
    if args.has("-S", "--split-string"):
        s = args.value("-S", "--split-string")
        return a.run_code(s if s is not None else Word("", dynamic=True), cmd, "bash", via="env -S")
    assigns, rest = {}, list(args.operands)
    while rest and re.match(r"^[A-Za-z_]\w*=", rest[0].text):
        k, _, v = rest[0].text.partition("=")
        assigns[k] = Word(v, dynamic=rest[0].dynamic, refs=rest[0].refs)
        rest.pop(0)
    if not rest:
        if not assigns:
            a.ask("env-dump", "leak", "prints every environment variable, secrets included", hint="Use `printenv NAME` for the one you need.")
        return
    a.run_argv(rest, cmd, via="env", env=assigns)


@model("watch")
def watch(a, cmd):
    args = Args(cmd.argv[1:], takes={"-n", "--interval", "-d", "--differences", "-q"}, stop_at_operand=True)
    if args.operands:
        a.run_code(Word(" ".join(w.text for w in args.operands), dynamic=any(w.dynamic for w in args.operands)), cmd, "bash", via="watch")


@model("parallel")
def parallel(a, cmd):
    argv = [w for w in cmd.argv[1:]]
    if ":::" in [w.text for w in argv]:
        k = [w.text for w in argv].index(":::")
        sub, values = argv[:k], [w for w in argv[k + 1:] if w.text not in (":::", "::::")]
        for v in values[:16] or [Word("", dynamic=True)]:
            if any("{}" in w.text for w in sub):
                a.run_argv([Word(w.text.replace("{}", v.text), dynamic=w.dynamic or v.dynamic) if "{}" in w.text else w for w in sub], cmd, via="parallel")
            else:
                a.run_argv(sub + [v], cmd, via="parallel")
    else:
        a.run_argv(argv + [Word("", dynamic=True)], cmd, via="parallel")


@model("su")
def su(a, cmd):
    args = Args(cmd.argv[1:], takes={"-c", "--command", "-s", "--shell", "-g", "-G"})
    c = args.value("-c", "--command")
    if c is not None:
        a.run_code(c, cmd, "bash", via="su -c")


@model("script")
def script(a, cmd):
    args = Args(cmd.argv[1:], takes={"-c", "--command", "-t", "--timing", "-T", "-B", "-I", "-O"})
    c = args.value("-c", "--command")
    if c is not None:
        a.run_code(c, cmd, "bash", via="script -c")


def _uninstall_self(a, cmd) -> None:
    t = [w.text.lower().replace("_", "-") for w in cmd.argv[1:]]
    verbs = {"uninstall", "uninstall-all", "remove"}
    if verbs & set(t[:2]) and ("agent-guardrails" in t or "uninstall-all" in t):
        a.deny("uninstall-self", "self", "uninstalls the guard that is checking this agent")


@model("npx", "pnpx", "bunx", "uvx", "pipx")
def npx(a, cmd):
    """Runs a package's command. Installing and running packages is ordinary
    work; what the command itself does is judged like any other command."""
    argv = list(cmd.argv[1:])
    if cmd.name == "pipx":
        _uninstall_self(a, cmd)
        if not argv or argv[0].text != "run":
            return
        argv = argv[1:]
    i = 0
    while i < len(argv) and argv[i].text.startswith("-"):
        t = argv[i].text
        if t in ("-c", "--call", "--shell") and i + 1 < len(argv):
            a.run_code(argv[i + 1], cmd, "bash", via=f"{cmd.name} -c")
            return
        if t in ("-p", "--package", "--from", "--with", "--python", "--spec") and i + 1 < len(argv):
            i += 2
            continue
        i += 1
    if i < len(argv):
        a.run_argv(argv[i:], cmd, via=cmd.name)


# --------------------------------------------------------------------------
# shells
# --------------------------------------------------------------------------

_SHELLS = ("bash", "sh", "zsh", "dash", "ksh", "mksh", "ash", "fish", "busybox", "rbash", "tcsh", "csh")


@model(*_SHELLS)
def shell(a, cmd):
    argv = list(cmd.argv[1:])
    if cmd.name == "busybox":
        if not argv or argv[0].text not in ("sh", "ash", "bash"):
            if argv:
                a.run_argv(argv, cmd, via="busybox")
            return
        argv = argv[1:]
    code = None
    script_file = None
    reads_stdin = False
    positional: list[Word] = []
    i = 0
    while i < len(argv):
        t = argv[i].text
        if argv[i].dynamic and code is None and script_file is None:
            script_file = argv[i]
            break
        if t in ("-c", "--command") or (t.startswith("-") and not t.startswith("--") and "c" in t[1:] and t[1:].isalpha()):
            if i + 1 < len(argv):
                code = argv[i + 1]
                positional = argv[i + 2:]
            break
        if t == "-s":
            reads_stdin = True
        elif t in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
            i += 1
        elif not t.startswith(("-", "+")):
            script_file = argv[i]
            break
        i += 1
    if code is not None:
        env = {str(n): w for n, w in enumerate(positional[:10])}
        if len(positional) > 1:
            rest = tuple(positional[1:])
            env["@"] = env["*"] = Word(rest[0].text, dynamic=rest[0].dynamic, items=rest)
        a.run_code(code, cmd, "bash", via=f"{cmd.name} -c", env=env)
    elif script_file is not None:
        a._run_file(script_file, cmd)
        if script_file.dynamic and any(s in ("<(", "$(") for s in script_file.subs):
            a.ask("dynamic-script", "unverifiable", f"{cmd.name} runs code produced by another command at run time")
    else:
        a.stdin_code(cmd, cmd.name, "bash")


@model("eval")
def eval_(a, cmd):
    if len(cmd.argv) < 2:
        return
    words = cmd.argv[1:]
    a.run_code(Word(" ".join(w.text for w in words), dynamic=any(w.dynamic for w in words), refs=frozenset().union(*(w.refs for w in words))), cmd, "bash", via="eval")


@model("powershell", "pwsh", "powershell_ise")
def powershell_(a, cmd):
    argv = list(cmd.argv[1:])
    i = 0
    while i < len(argv):
        w = argv[i]
        t = w.text.lower().lstrip("-/")
        if not w.text.startswith(("-", "/")) or w.dynamic:
            # pwsh's first positional is a script file; powershell's is a command
            if cmd.name == "pwsh" and w.text.lower().endswith(".ps1"):
                a._run_file(w, cmd)
                return
            return a.run_code(_join_rest(argv[i:]), cmd, "powershell", via=cmd.name)
        if t in ("command", "c", "com", "comm", "comma", "comman"):
            rest = argv[i + 1:]
            if rest and rest[0].text == "-":
                return a.stdin_code(cmd, cmd.name, "powershell")
            return a.run_code(_join_rest(rest), cmd, "powershell", via=f"{cmd.name} -Command")
        if t in ("encodedcommand", "enc", "e", "ec", "en", "enco", "encodedc") or (len(t) >= 2 and "encodedcommand".startswith(t)):
            if i + 1 < len(argv) and not argv[i + 1].dynamic:
                decoded = decode_ps_encoded(argv[i + 1].text)
                if decoded:
                    a.ask("encoded-command", "unverifiable", f"hides the command in base64 (decoded: {decoded[:80]!r})", hint="Run the command directly so it can be read.")
                    return a.run_code(decoded, cmd, "powershell", via="-EncodedCommand")
            return a.ask("encoded-command", "unverifiable", "runs a base64-encoded command the guard can't read")
        if t in ("file", "f"):
            if i + 1 < len(argv):
                a._run_file(argv[i + 1], cmd)
            return
        if t in ("executionpolicy", "ep", "exec", "windowstyle", "w", "workingdirectory", "wd", "configurationname", "outputformat", "o", "inputformat", "if", "settingsfile", "psconsolefile", "version", "v", "custompipename"):
            i += 2
            continue
        i += 1
    a.stdin_code(cmd, cmd.name, "powershell")


def _join_rest(words) -> Word:
    return Word(" ".join(w.text for w in words), dynamic=any(w.dynamic for w in words), refs=frozenset().union(*(w.refs for w in words)) if words else frozenset())


@model("cmd")
def cmd_(a, cmd):
    argv = cmd.argv[1:]
    for k, w in enumerate(argv):
        if w.text.lower() in ("/c", "/k", "/r"):
            rest = argv[k + 1:]
            text = " ".join(x.text for x in rest)
            if len(rest) == 1 and text.startswith('"') and text.endswith('"'):
                text = text[1:-1]
            delayed = any(x.text.lower() in ("/v:on", "/v") for x in argv[:k])
            unknown = any(x.dynamic and not (delayed and x.subs == ("delayed",)) for x in rest)
            return a.run_code(Word(text, dynamic=unknown), cmd, "cmd", via="cmd /v:on /c" if delayed else "cmd /c")


# secret variables common enough that `set OPEN` is clearly after one of them
COMMON_SECRET_VARS = ["GITHUB_TOKEN", "GH_TOKEN", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
                      "NPM_TOKEN", "DATABASE_URL", "GOOGLE_API_KEY", "GEMINI_API_KEY", "HF_TOKEN", "STRIPE_SECRET_KEY", "SLACK_TOKEN", "DOCKER_PASSWORD"]


@model("forfiles", shells=("cmd", "powershell"))
def forfiles(a, cmd):
    """forfiles /p DIR [/s] [/m MASK] /c "cmd /c ... @path": the command runs for every file in DIR."""
    args = {w.text.lower(): cmd.argv[k + 2] for k, w in enumerate(cmd.argv[1:]) if w.text.lower() in ("/p", "/m", "/c") and k + 2 < len(cmd.argv)}
    folder = args.get("/p", Word(".")).text.rstrip("\\/")
    mask = args.get("/m", Word("*")).text
    body = args.get("/c")
    if body is None:
        return
    item = folder + "\\" + mask
    text = body.text.strip('"').replace("0x22", '"')
    for var in ("@path", "@file", "@fname", "@relpath"):
        text = re.sub(re.escape(var), lambda _m: '"' + item + '"', text, flags=re.I)
    a.run_code(Word(text, dynamic=body.dynamic or any(w.dynamic for w in cmd.argv[1:])), cmd, "cmd", via="forfiles")


@model("start", "call", shells=("cmd",))
def start_cmd(a, cmd):
    argv = [w for w in cmd.argv[1:] if not (w.text.startswith("/") and len(w.text) <= 12)]
    if argv and argv[0].text == "" and len(argv) > 1:
        argv = argv[1:]
    if argv:
        sub = type(cmd)(argv=argv, cwd=cmd.cwd, shell="cmd", via=cmd.name, depth=cmd.depth + 1)
        a.command(sub)


@model("wsl", "wsl.exe")
def wsl(a, cmd):
    argv = list(cmd.argv[1:])
    i = 0
    while i < len(argv):
        t = argv[i].text
        if t in ("-e", "--exec", "--"):
            return a.run_argv(argv[i + 1:], cmd, via="wsl")
        if t in ("-d", "--distribution", "-u", "--user", "--cd"):
            i += 2
            continue
        if t.startswith("-"):
            if t in ("--unregister", "--uninstall"):
                return a.ask("wsl-unregister", "destroy", "deletes a WSL distribution and every file in it")
            i += 1
            continue
        return a.run_code(_join_rest(argv[i:]), cmd, "bash", via="wsl")


# --------------------------------------------------------------------------
# interpreters with inline code
# --------------------------------------------------------------------------

_INTERP = {
    "python": ("-c", "python"), "python3": ("-c", "python"), "python2": ("-c", "python"), "py": ("-c", "python"), "pythonw": ("-c", "python"), "pypy": ("-c", "python"), "pypy3": ("-c", "python"),
    "node": ("-e", "node"), "nodejs": ("-e", "node"), "deno": ("eval", "node"), "bun": ("-e", "node"),
    "ruby": ("-e", "ruby"), "php": ("-r", "php"), "lua": ("-e", "lua"), "Rscript": ("-e", "r"), "osascript": ("-e", "applescript"),
}


@model(*_INTERP)
def interpreter(a, cmd):
    from .code import scan

    flag, lang = _INTERP[cmd.name]
    argv = list(cmd.argv[1:])
    i = 0
    while i < len(argv):
        t = argv[i].text
        if t == flag or (lang == "node" and t in ("--eval", "-p", "--print")) or (cmd.name == "deno" and t == "eval"):
            if i + 1 < len(argv):
                scan(a, argv[i + 1], cmd, lang)
            return
        if lang == "python" and t.startswith("-c") and len(t) > 2:
            scan(a, Word(t[2:], dynamic=argv[i].dynamic), cmd, lang)
            return
        if t == "-m" and lang == "python":
            if i + 1 < len(argv) and not argv[i + 1].dynamic and a.models.get(("*", argv[i + 1].text)):
                a.run_argv(argv[i + 1:], cmd, via="python -m")  # python -m pip / twine / ...: same as the tool
            return  # any other module from the environment: ordinary work
        if t == "-":
            return a.stdin_code(cmd, cmd.name, None)
        if t in ("-W", "-X", "-Q", "--require", "-r", "--import", "-I") and lang in ("python", "node") and t != "-I":
            i += 2
            continue
        if not t.startswith("-") or argv[i].dynamic:
            if cmd.name == "deno" and t in ("run", "task", "test", "fmt", "lint", "compile", "install"):
                i += 1
                continue
            if cmd.name == "bun" and t in ("run", "test", "install", "add", "build", "x"):
                return
            a._run_file(argv[i], cmd)
            if argv[i].dynamic and any(s in ("<(", "$(") for s in argv[i].subs):
                a.ask("dynamic-script", "unverifiable", f"{cmd.name} runs code produced by another command at run time")
            return
        i += 1
    a.stdin_code(cmd, cmd.name, None)


# --------------------------------------------------------------------------
# printing the environment and secrets
# --------------------------------------------------------------------------


@model("printenv")
def printenv(a, cmd):
    names = [w for w in cmd.argv[1:] if not w.text.startswith("-")]
    if not names:
        a.ask("env-dump", "leak", "prints every environment variable, secrets included", hint="Ask for the one variable you need by name.")
    for w in names:
        if is_secret_name(w.text):
            a.deny("print-secret", "leak", f"prints the secret {w.text}", hint="Use the variable without printing it.")


@model("export", "declare", "typeset")
def export(a, cmd):
    flags = {w.text for w in cmd.argv[1:] if w.text.startswith("-")}
    names = [w for w in cmd.argv[1:] if not w.text.startswith("-")]
    if not names and (cmd.name == "export" or flags & {"-p", "-x", "-px", "-xp"} or not flags):
        a.ask("env-dump", "leak", f"`{cmd.name}` with no names prints every variable, secrets included")


@model("set", shells=("bash",))
def set_bash(a, cmd):
    if len(cmd.argv) == 1:
        a.ask("env-dump", "leak", "`set` with no arguments prints every variable, secrets included")


@model("set", shells=("cmd",))
def set_cmd(a, cmd):
    rest = " ".join(w.text for w in cmd.argv[1:]).strip()
    if not rest:
        a.ask("env-dump", "leak", "`set` with no arguments prints every variable, secrets included")
    elif "=" not in rest and not rest.lower().startswith(("/a", "/p")):
        hit = [n for n in COMMON_SECRET_VARS if n.startswith(rest.upper())] if len(rest) >= 2 else []
        if is_secret_name(rest) or hit:
            a.deny("print-secret", "leak", f"`set {rest}` prints every variable whose name starts with {rest}" + (f", such as {hit[0]}" if hit else ""))
        elif len(rest) == 1:
            a.ask("env-dump", "leak", f"prints every variable that starts with {rest}")


@model("echo", "printf", "print")
def echo(a, cmd):
    names = secret_refs(cmd.argv[1:])
    if names:
        a.deny("print-secret", "leak", f"prints the secret {', '.join(names)}", hint="Use the variable without printing it.")


# --------------------------------------------------------------------------
# PowerShell ways to run code
# --------------------------------------------------------------------------


@model("invoke-expression", shells=("powershell",))
def iex(a, cmd):
    p = PSArgs(cmd.argv[1:], ["command"], set(), ["command"])
    code = p.get("command")
    if code is None:
        if cmd.pipe_in is not None:
            return a.piped_program(cmd.pipe_in, cmd, "Invoke-Expression", "powershell")
        return
    if code.dynamic and code.subs and any("(" in s for s in code.subs):
        # iex (iwr ...) / iex (New-Object Net.WebClient).DownloadString(...)
        downloaded = any(c.name in ("invoke-webrequest", "invoke-restmethod", "curl", "wget") or c.name.startswith(".download") for c in a.commands[-6:])
        if downloaded:
            return a.ask("remote-code", "unverifiable", "runs code downloaded from the internet", hint="Download it to a file, read it, then run the file.")
    a.run_code(code, cmd, "powershell", via="Invoke-Expression")


@model("start-process", shells=("powershell",))
def start_process(a, cmd):
    p = PSArgs(cmd.argv[1:], ["filepath", "argumentlist", "workingdirectory", "verb", "credential", "redirectstandardoutput", "redirectstandardinput", "redirectstandarderror", "windowstyle"], {"wait", "nonewwindow", "passthru", "usenewenvironment"}, ["filepath", "argumentlist"])
    fp = p.get("filepath")
    verb = p.get("verb")
    if verb is not None and verb.text.lower() == "runas":
        a.ask("elevate", "protect", "starts a program as administrator")
    if fp is None:
        return
    args = p.items("argumentlist")
    words = [fp] + [Word(w.text, dynamic=w.dynamic, refs=w.refs) for x in args for w in _split_arglist(x)]
    out = p.get("redirectstandardoutput")
    if out is not None:
        a.write(out, cmd)
    sub = type(cmd)(argv=words, cwd=cmd.cwd, shell="bash", via="Start-Process", depth=cmd.depth + 1)
    from .analyze import basename

    if basename(fp.text).lower() in ("cmd",):
        sub.shell = "cmd"
    a.command(sub)


def _split_arglist(w: Word) -> list[Word]:
    if w.dynamic or " " not in w.text:
        return [w]
    import shlex

    try:
        return [Word(t) for t in shlex.split(w.text, posix=False)]
    except ValueError:
        return [w]


@model("invoke-command", "start-job", "start-threadjob", shells=("powershell",))
def invoke_command(a, cmd):
    p = PSArgs(cmd.argv[1:], ["scriptblock", "filepath", "computername", "session", "argumentlist", "credential", "name"], {"asjob", "noprofile"}, ["scriptblock"])
    fp = p.get("filepath")
    if fp is not None:
        a._run_file(fp, cmd)


@model("add-type", shells=("powershell",))
def add_type(a, cmd):
    if any(w.text.lower().startswith(("-typedefinition", "-memberdefinition", "-path", "-literalpath")) for w in cmd.argv[1:]) or len(cmd.argv) > 1 and not cmd.argv[1].text.startswith("-"):
        a.ask("compile-code", "unverifiable", "compiles and loads C# code the guard can't check")


@model("set-alias", "new-alias", shells=("powershell",))
def set_alias(a, cmd):
    return  # the PowerShell reader tracks aliases itself


@model("&{}", shells=("powershell",))
def call_block(a, cmd):
    return  # the block's commands were analyzed where it was parsed

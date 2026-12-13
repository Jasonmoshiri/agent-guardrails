"""cmd.exe, read the way cmd reads it.

cmd expands `%VAR%` before it parses anything, treats `^` as an escape outside
quotes, and splits commands on `&`, `&&`, `||` and `|`. Commands reach it
mostly through `cmd /c "..."` from another shell, which `programs.py` hands here.
"""
from __future__ import annotations

import re

from .model import Command, Redirect, Word

_UNKNOWN = "\x00"
_DELAYED = "\x02"  # a !VAR! left for a cmd with delayed expansion to fill in


def _expand(src: str, ctx, env: dict, cwd: str | None, delayed: bool = False) -> tuple[str, set]:
    refs: set[str] = set()
    known = {
        "userprofile": ctx.home, "home": ctx.home, "temp": ctx.temp[0] if ctx.temp else None, "tmp": ctx.temp[0] if ctx.temp else None,
        "appdata": ctx.home + "/appdata/roaming", "localappdata": ctx.home + "/appdata/local",
        "systemroot": "c:/windows", "windir": "c:/windows", "programfiles": "c:/program files", "programdata": "c:/programdata",
        "cd": cwd, "homedrive": ctx.home[:2] if ctx.windows else None, "homepath": ctx.home[2:] if ctx.windows else None,
    }

    def value(name: str) -> str:
        refs.add(name.upper())
        low = name.lower()
        if low in env:
            return env[low]
        if known.get(low):
            return known[low]
        return _UNKNOWN

    def edited(m: re.Match) -> str:
        """%VAR:~start,len% takes part of the value; %VAR:old=new% replaces text in it."""
        v = value(m.group(1))
        if _UNKNOWN in v:
            return _UNKNOWN
        if m.group(2) is not None:
            part = v[int(m.group(2)):]
            return part[:int(m.group(3))] if m.group(3) is not None else part
        old, new = m.group(4), m.group(5)
        if old.startswith("*"):  # %VAR:*x=y% replaces everything up to the first x
            i = v.lower().find(old[1:].lower())
            return v if i < 0 or not old[1:] else new + v[i + len(old) - 1:]
        return re.sub(re.escape(old), lambda _m: new, v, flags=re.I) if old else v

    out = re.sub(r"%([A-Za-z_]\w*):(?:~(-?\d+)(?:,(-?\d+))?|([^=%]+)=([^%]*))%", edited, src)
    out = re.sub(r"%([A-Za-z_][\w()]*)%", lambda m: value(m.group(1)), out)
    out = re.sub(r"%~?[\w$:]*\d|%\*", _UNKNOWN, out)
    if delayed:
        out = re.sub(r"!([A-Za-z_]\w*)!", lambda m: value(m.group(1)), out)
    else:
        out = re.sub(r"!([A-Za-z_]\w*)!", lambda m: (refs.add(m.group(1).upper()) or _DELAYED + m.group(1) + _DELAYED), out)
    return out, refs


def _split(line: str) -> list[tuple[str, str]]:
    """(command text, operator before it), split on & && || | outside quotes."""
    parts, buf, quoted, op_before = [], [], False, ""
    i = 0
    while i < len(line):
        c = line[i]
        if c == '"':
            quoted = not quoted
            buf.append(c)
        elif c == "^" and not quoted and i + 1 < len(line):
            buf.append("\x01" + line[i + 1])  # escaped: never an operator
            i += 1
        elif not quoted and c == "(" and re.match(r"\s*@?for\b", "".join(buf), re.I) and not re.search(r"\)\s*do\b", "".join(buf), re.I):
            # a for loop's value list stays with the loop: `for %d in (a b) do ...`
            j = line.find(")", i)
            j = len(line) - 1 if j == -1 else j
            buf.append(line[i:j + 1])
            i = j
        elif not quoted and c in "&|\n()":
            two = line[i:i + 2]
            parts.append(("".join(buf), op_before))
            buf = []
            if two in ("&&", "||"):
                op_before = two
                i += 1
            else:
                op_before = c if c in "&|" else ";"
        else:
            buf.append(c)
        i += 1
    parts.append(("".join(buf), op_before))
    return [(t, o) for t, o in parts if t.strip()]


def _words(text: str) -> tuple[list[str], list[tuple[str, str]]]:
    words, redirs = [], []
    toks = re.findall(r'(?:\d?>>?|<)(?:&\d)?|"[^"]*"?|[^\s"<>]+(?:"[^"]*"?[^\s"<>]*)*', text)
    pending = None
    for t in toks:
        if re.fullmatch(r"\d?>>?(?:&\d)?|<", t):
            if "&" in t:
                continue
            pending = t
            continue
        t = t.replace('"', "")
        if pending:
            redirs.append((pending.lstrip("0123456789") or ">", t))
            pending = None
        else:
            words.append(t)
    return words, redirs


_FOR = re.compile(r"\s*@?for\s+((?:/[dlrf](?:\s+(?!%)(?:\"[^\"]*\"|[^\s%]+))?\s+)*)%%?([A-Za-z])\s+in\s*\((.*?)\)\s*do\s+(.+)\Z", re.I | re.S)


def evaluate(src: str, ctx, env: dict | None = None, cwd: str | None = "", via: str = "", depth: int = 0) -> list[Command]:
    env = dict(env or {})
    delayed = "/v:on" in via
    cwd = ctx.cwd if cwd == "" else cwd
    stack: list[str | None] = []
    out: list[Command] = []
    prev: Command | None = None
    for part, op in _split(src):
        loop = _FOR.match(part)
        if loop:  # for %d in (a b) do ...: the body runs once per value
            opts, var, items_text, body = loop.groups()
            o = opts.lower()
            items_exp, _ = _expand(items_text, ctx, env, cwd, delayed)
            if "/f" in o:
                items = [_UNKNOWN]  # lines of a file or a command's output
            else:
                items = [x.strip('"') for x in re.findall(r'"[^"]*"|[^\s,;=]+', items_exp)]
                root = re.search(r"/r\s+(?!%)(\"[^\"]*\"|\S+)", opts, re.I)
                if "/r" in o:
                    base = (root.group(1).strip('"') if root else (cwd or ".")).rstrip("\\/")
                    items = [base + "\\" + it for it in items]
            for it in items[:16]:
                text = re.sub(r"%%?" + var + r"\b", lambda _m: it, body)
                out.extend(evaluate(text, ctx, env, cwd, via=via or "for", depth=depth + 1))
            prev = None
            continue
        expanded, refs = _expand(part, ctx, env, cwd, delayed)
        raw_words, raw_redirs = _words(expanded)
        raw_words = [w.replace("\x01", "") for w in raw_words]
        if not raw_words:
            continue

        def word(t: str) -> Word:
            late = _DELAYED in t
            dyn = _UNKNOWN in t or late
            text = re.sub(_DELAYED + r"(\w+)" + _DELAYED, r"!\1!", t).replace(_UNKNOWN, "")
            # a word that is unknown only because of !VAR! is marked, so `cmd /v:on /c` can still read it
            subs = ("delayed",) if late and _UNKNOWN not in t else ()
            return Word(text, dynamic=dyn, refs=frozenset(refs) if dyn or refs else frozenset(), glob=bool(re.search(r"[*?]", text)), subs=subs)

        argv = [word(w) for w in raw_words]
        name = argv[0].text.lower()
        if name.startswith("@"):
            name = name[1:]
        if name.endswith(".exe"):
            name = name[:-4]
        # `del/s` style: flags glued to the command name
        m = re.match(r"([a-z]+)(/.*)", name)
        if m and m.group(1) in ("del", "erase", "rd", "rmdir", "copy", "xcopy", "move", "dir", "type"):
            name = m.group(1)
            argv.insert(1, Word(m.group(2)))
        # `/s/q` is two switches
        split: list[Word] = [argv[0]]
        for w in argv[1:]:
            if not w.dynamic and re.fullmatch(r"(?:/[A-Za-z?](?::[^/\s]*)?){2,}", w.text):
                split.extend(Word(x) for x in re.findall(r"/[A-Za-z?](?::[^/\s]*)?", w.text))
            else:
                split.append(w)
        argv = split
        argv[0] = Word(name, dynamic=argv[0].dynamic)
        cmd = Command(argv=argv, redirects=[Redirect(op=o, target=word(t)) for o, t in raw_redirs], env={k.upper(): Word(v.replace(_UNKNOWN, ""), dynamic=_UNKNOWN in v) for k, v in env.items()},
                      cwd=cwd, pipe_in=prev if op == "|" else None, shell="cmd", via=via, depth=depth)
        out.append(cmd)
        prev = cmd
        args = [a for a in argv[1:]]
        if name in ("cd", "chdir", "pushd") and args:
            target = [a for a in args if a.text.lower() != "/d"]
            if name == "pushd":
                stack.append(cwd)
            if target:
                t = " ".join(a.text for a in target)
                cwd = None if any(a.dynamic for a in target) else ctx.canon(t, base=cwd)
        elif name == "popd":
            cwd = stack.pop() if stack else None
        elif name == "set" and args:
            m2 = re.match(r"([^=\s/]+)=(.*)", " ".join(a.text for a in args))
            if m2:
                env[m2.group(1).lower()] = _UNKNOWN if any(a.dynamic for a in args) else m2.group(2)
    return out

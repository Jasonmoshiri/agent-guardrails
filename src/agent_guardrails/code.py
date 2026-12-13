"""Inline code: `python -c`, `node -e`, `perl -e`, `ruby -e`, `php -r`, awk programs.

The guard does not run or fully parse these languages. It looks for three
things, which is what the shell-level rules need:

  1. shell commands handed to the system (`os.system("...")`,
     `subprocess.run([...])`, `execSync("...")`, awk's `system("...")`):
     the literal command is analyzed like any other shell command;
  2. file operations (write, delete, read) and the literal paths in the code:
     each literal path becomes a write/delete/read effect for the policy;
  3. signs that the code builds its targets at run time (string joins,
     base64, `chr()`, reversing): with a file or process operation present,
     that is a question for a person, because the guard can't see the target.
"""
from __future__ import annotations

import re

from .model import Word

_STR = re.compile(r"""(?:[rbuRBU]{0,2})("([^"\\]|\\.)*"|'([^'\\]|\\.)*'|`([^`\\]|\\.)*`)""")

_SHELL_CALLS = [
    re.compile(r"\bos\.(?:system|popen)\(\s*(?P<s>[rbu]?(?:\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'))"),
    re.compile(r"\bsubprocess\.\w+\(\s*(?P<s>[rbu]?(?:\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'))"),
    re.compile(r"\b(?:execSync|exec|spawnSync|execFileSync)\(\s*(?P<s>\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`)"),
    re.compile(r"\b(?:system|exec|qx|shell_exec|passthru|popen)\s*\(?\s*(?P<s>\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*')"),
    re.compile(r"`(?P<b>[^`]+)`"),  # perl / ruby / php backticks
    re.compile(r"\bdo shell script\s+(?P<s>\"(?:[^\"\\]|\\.)*\")"),
]
_HOME_CALL = re.compile(r"""(?:require\(\s*['"](?:node:)?os['"]\s*\)|\bos)\.homedir\(\)|\b(?:pathlib\.)?Path\.home\(\)|\bos\.path\.expanduser\(\s*['"]~['"]\s*\)|\bos\.environ\[\s*['"]HOME['"]\s*\]|\bprocess\.env\.HOME\b|\bDir\.home\b|\bENV\[\s*['"]HOME['"]\s*\]|\$ENV\{\s*['"]?HOME['"]?\s*\}""")
_SHELL_LIST = re.compile(r"\b(?:subprocess\.\w+|spawn(?:Sync)?|execFile(?:Sync)?|Popen|os\.exec\w*)\(\s*\[(?P<l>[^\]]*)\]")

_DELETE = re.compile(r"\b(?:rmtree|os\.remove|os\.unlink|os\.rmdir|\.unlink\(|\.rmdir\(|unlinkSync|rmSync|rmdirSync|fs\.rm\b|fs\.unlink|FileUtils\.rm|File\.delete|Dir\.delete|unlink\s*\(?|rmdir\s*\(?|remove_tree|send2trash)")
_WRITE = re.compile(r"\b(?:open\([^)]*['\"](?:w|a|x|r\+|wb|ab|w\+|a\+)['\"]|write_text|write_bytes|writeFile|appendFile|writeFileSync|appendFileSync|createWriteStream|copyFile|cpSync|renameSync|rename\(|os\.replace|shutil\.(?:copy\w*|move)|os\.chmod|chmodSync|symlink|File\.write|IO\.write|file_put_contents|fopen\([^)]*['\"][wax]|open\s*\(?\s*\w*\s*,?\s*['\"][>+]|print\s*>|printf\s*>|truncate)")
_READ = re.compile(r"\b(?:open\(|read_text|read_bytes|readFile|readFileSync|createReadStream|File\.read|IO\.read|file_get_contents|fopen\(|getline\s*<|slurp|open\s*\(?\s*\w*\s*,?\s*['\"]<?)")
_ENV_DUMP = re.compile(r"\b(?:print\w*|console\.log|puts|p|pp|echo|var_dump|print_r|json\.dumps|JSON\.stringify)\s*\(?\s*(?:dict\()?\s*(?:os\.environ|process\.env|ENV|\$_ENV|getenv\(\)|%ENV)\s*\)?\s*\)?(?!\s*[\[.(])")
_ENV_READ = re.compile(r"(?:os\.environ(?:\.get)?\(?\[?|os\.getenv\(|process\.env\.?\[?|ENV\[|\$ENV\{|getenv\()\s*['\"]?([A-Za-z_]\w*)")
_NET = re.compile(r"\b(?:requests\.\w+|urllib\.request|urlopen|http\.client|httpx\.\w+|aiohttp|fetch\(|axios|https?\.request|net\.connect|socket\.|Net::HTTP|curl_exec|file_get_contents\(\s*['\"]https?:|XMLHttpRequest|WebSocket)")
_URL = re.compile(r"https?://([^/\s'\"`:]+)")
_ASSEMBLED = re.compile(r"""(?:['"`]\s*\+\s*['"`]|\bjoin\(|\bchr\(|\bord\(|fromCharCode|\batob\(|b64decode|base64|Buffer\.from|bytes\.fromhex|codecs\.|\.decode\(|\[::-1\]|\.reverse\(\)|\.format\(|%\s*\(|\bf['"][^'"]*\{|\$\{|\bpack\(|\bunpack\(|\bsprintf|\.replace\(|rot13|\bexec\(|\beval\()""")
_EXEC = re.compile(r"\b(?:exec|eval|compile|__import__|Function)\s*\(")


def _unquote(lit: str) -> str:
    lit = re.sub(r"^[rbuRBU]{1,2}(?=['\"])", "", lit)
    body = lit[1:-1]
    return re.sub(r"\\(.)", r"\1", body) if not lit.startswith(("r'", 'r"')) else body


def _looks_like_path(s: str) -> bool:
    if not s or len(s) > 400 or "\n" in s or s.startswith(("http://", "https://")):
        return False
    return bool(re.match(r"^(?:~|/|\.{1,2}/|[A-Za-z]:[\\/]|\.?[\w.-]+[\\/])", s)) or s in (".env",) or s.startswith(".env") or re.search(r"\.(?:sh|json|ya?ml|toml|py|js|ps1|pem|key|env)$", s) is not None


def scan(a, text: Word | str, cmd, lang: str) -> None:
    if isinstance(text, Word):
        if text.dynamic:
            a.ask("dynamic-code", "unverifiable", f"{lang} runs code that is only known at run time")
            return
        text = text.text
    code = _HOME_CALL.sub('"~"', text)

    # 1. shell commands handed to the system
    found_shell = False
    for rx in _SHELL_CALLS:
        for m in rx.finditer(code):
            s = m.groupdict().get("s")
            b = m.groupdict().get("b")
            if lang == "node" and rx.pattern.startswith("`"):
                continue  # template literals in JS are strings, not commands
            if lang in ("python",) and rx.pattern.startswith("`"):
                continue
            if lang == "awk" and not rx.pattern.startswith(r"\b(?:system"):
                continue
            inner = _unquote(s) if s else b
            if inner is None:
                continue
            if "${" in inner and s and s.startswith("`") or re.search(r"\{[^}]*\}", inner) and code[m.start():m.end()].lstrip().startswith(("f'", 'f"')):
                a.ask("dynamic-code", "unverifiable", f"{lang} code builds a shell command at run time")
                continue
            found_shell = True
            a.run_code(inner, cmd, "bash", via=f"{lang} shell call")
    for m in _SHELL_LIST.finditer(code):
        items = [_unquote(x.group(1)) for x in _STR.finditer(m.group("l"))]
        if items and len(items) == len([x for x in m.group("l").split(",") if x.strip()]):
            found_shell = True
            a.run_argv([Word(x) for x in items], cmd, via=f"{lang} subprocess")
        elif m.group("l").strip():
            a.ask("dynamic-code", "unverifiable", f"{lang} code starts a program with arguments built at run time")

    # awk: print > "file" writes a file
    if lang == "awk":
        for m in re.finditer(r"(?:print|printf)[^>|;}]*>>?\s*(\"[^\"]*\")", code):
            a.write(Word(_unquote(m.group(1))), cmd)
        return

    deletes = bool(_DELETE.search(code))
    writes = bool(_WRITE.search(code))
    reads = bool(_READ.search(code))
    literals = [_unquote(m.group(1)) for m in _STR.finditer(code)]
    paths = [p for p in literals if _looks_like_path(p)]

    # 2. file operations on literal paths
    for p in paths:
        w = Word(p)
        if deletes:
            a.delete(w, cmd, recursive="rmtree" in code or "recursive" in code or "rm_rf" in code or "remove_tree" in code)
        if writes:
            a.write(w, cmd)
        if reads:
            a.read(w, cmd)

    # 3. targets built at run time
    if (deletes or writes) and (_ASSEMBLED.search(code) or not paths) and not found_shell:
        a.ask("dynamic-path", "unverifiable", f"{lang} code changes files whose names it builds at run time, so the guard can't see which", hint="Use literal paths.")
    if _EXEC.search(code) and _ASSEMBLED.search(code):
        a.ask("dynamic-code", "unverifiable", f"{lang} code builds more code at run time and runs it")

    # secrets: printing the whole environment, or sending a secret over the network
    if _ENV_DUMP.search(code):
        a.ask("env-dump", "leak", f"{lang} code prints every environment variable, secrets included")
    from .analyze import is_secret_name

    secrets = sorted({m.group(1) for m in _ENV_READ.finditer(code) if is_secret_name(m.group(1))})
    if secrets and _NET.search(code):
        hosts = _URL.findall(code)
        a.add_send(hosts or ["<unknown host>"], secrets, f"{lang} code")
    elif secrets and re.search(r"\b(?:print|console\.log|puts|echo|printf|p)\b", code):
        a.deny("print-secret", "leak", f"{lang} code prints the secret {', '.join(secrets)}", hint="Use the variable without printing it.")

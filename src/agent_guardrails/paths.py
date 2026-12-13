"""Paths the way the guard compares them.

Every path a command touches is turned into one canonical form before any rule
looks at it: absolute, forward slashes, `.` and `..` worked out, and on Windows
lower case with the drive letter first (`c:/users/ana/.ssh/id_ed25519`).
Git Bash's `/c/Users/...` and WSL's `/mnt/c/...` land on the same string as
`C:\\Users\\...`, so one rule covers all three spellings.

A path that depends on something only known when the command runs (`$DIR/x`,
`$(pwd)/x`) has no canonical form: `canon()` returns None and the policy
treats it as "unknown location".
"""
from __future__ import annotations

import os
import posixpath
import re
from dataclasses import dataclass, field

_DRIVE = re.compile(r"^([a-zA-Z]):(/|$)")
_GITBASH = re.compile(r"^/([a-zA-Z])(/|$)")
_WSL = re.compile(r"^/mnt/([a-zA-Z])(/|$)")


def looks_windows(path: str | None) -> bool:
    """True for `C:\\x`, `C:/x` and `\\\\server\\share` style paths."""
    if not path:
        return False
    return bool(_DRIVE.match(path.replace("\\", "/"))) or path.startswith("\\\\")


def _normpath(p: str) -> str:
    drive = ""
    m = _DRIVE.match(p)
    if m:
        drive, p = p[:2], p[2:] or "/"
    p = posixpath.normpath(p)
    if p.startswith("//"):  # posixpath keeps a leading double slash
        p = "/" + p.lstrip("/")
    return drive + p


@dataclass
class PathContext:
    """Where the command runs: the working folder, the user's home, the project root.

    `windows` decides whether paths compare case-insensitively. It is taken from
    the shape of `cwd` unless given.
    """

    cwd: str | None
    home: str
    project: str | None = None
    windows: bool | None = None
    temp: list[str] = field(default_factory=list)
    resolve_links: bool = False

    def __post_init__(self) -> None:
        if self.windows is None:
            self.windows = looks_windows(self.cwd) or looks_windows(self.home)
        self.home = self.canon(self.home, base="/") or "/"
        self.cwd = self.canon(self.cwd, base=None) if self.cwd else None
        self.project = self.canon(self.project, base=None) if self.project else self.cwd
        temp = list(self.temp)
        if self.windows:
            temp += [self.home + "/appdata/local/temp", "c:/windows/temp"]
        else:
            temp += ["/tmp", "/var/tmp", "/private/tmp", "/var/folders", "/dev/shm"]
        self.temp = [t for t in (self.canon(x, base="/") for x in temp) if t]

    # -- canonical form -------------------------------------------------
    def canon(self, path: str | None, base: str | None = "") -> str | None:
        """Canonical absolute form of `path`, or None when it can't be known.

        `base` is the folder a relative path is taken from: the working folder
        by default; None means "no folder known", so relative paths come back None.
        """
        if path is None:
            return None
        p = path.strip()
        if not p:
            return None
        if base == "":
            base = self.cwd
        p = p.replace("\\", "/")
        if p.startswith("//?/") or p.startswith("//./"):
            p = p[4:]
        if p == "~" or p.startswith("~/"):
            p = self.home + p[1:]
        elif p.startswith("~"):
            return None  # ~otheruser: not worth guessing
        if self.windows:
            m = _WSL.match(p) or _GITBASH.match(p)
            if m:
                p = m.group(1) + ":/" + p[m.end():]
        absolute = p.startswith("/") or bool(_DRIVE.match(p))
        if not absolute:
            if base is None:
                return None
            p = base.rstrip("/") + "/" + p
        if self.windows and p.startswith("/") and not p.startswith("//") and base:
            dm = _DRIVE.match(base)
            if dm:  # "\\Windows" on Windows means the current drive's root
                p = base[:2] + p
        p = _normpath(p)
        if self.resolve_links:
            p = self._real(p)
        if self.windows:
            p = p.lower()
        if len(p) > 1:
            p = p.rstrip("/") or "/"
            if re.fullmatch(r"[a-z]:", p, re.I):
                p += "/"
        return p

    def _real(self, p: str) -> str:
        native = p if not self.windows else p.replace("/", "\\")
        if os.name == "nt" and not self.windows or os.name != "nt" and self.windows:
            return p  # a path from another OS: nothing on this disk to resolve
        try:
            return _normpath(os.path.realpath(native).replace("\\", "/"))
        except (OSError, ValueError):
            return p

    # -- questions the rules ask ---------------------------------------
    def under(self, path: str | None, folder: str | None) -> bool:
        if not path or not folder:
            return False
        if folder == "/" or re.fullmatch(r"[a-z]:/", folder):
            return path.startswith(folder)
        return path == folder or path.startswith(folder + "/")

    def in_project(self, path: str | None) -> bool:
        return self.under(path, self.project)

    def in_temp(self, path: str | None) -> bool:
        return any(self.under(path, t) for t in self.temp)

    def is_root(self, path: str | None) -> bool:
        return path == "/" or bool(path and re.fullmatch(r"[a-z]:/", path, re.I))

    def is_system(self, path: str | None) -> bool:
        """The filesystem root, the home folder itself, or a folder above either."""
        if not path:
            return False
        if self.is_root(path) or path == self.home:
            return True
        return self.under(self.home, path) or (self.project is not None and self.under(self.project, path) and path != self.project)


def glob_to_regex(pattern: str, windows: bool) -> re.Pattern:
    """`**` crosses folders, `*` and `?` stay inside one; `{a,b}` is either."""
    out = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
            continue
        if pattern.startswith("/**", i) and i + 3 == len(pattern):
            out.append("(?:/.*)?")  # `dir/**` covers the folder itself too
            i += 3
            continue
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "{":
            j = pattern.find("}", i)
            if j > i:
                alts = pattern[i + 1 : j].split(",")
                out.append("(?:" + "|".join(re.escape(a) for a in alts) + ")")
                i = j + 1
                continue
            out.append(re.escape(c))
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("".join(out) + r"\Z", re.I if windows else 0)


class PathSet:
    """A named list of glob patterns, already anchored to home and project."""

    def __init__(self, ctx: PathContext, patterns: list[str]):
        self.ctx = ctx
        self.patterns: list[tuple[str, re.Pattern, str]] = []
        for pat in patterns:
            for anchored in self._anchor(pat):
                self.patterns.append((pat, glob_to_regex(anchored, bool(ctx.windows)), _fixed_prefix(anchored)))

    def _anchor(self, pat: str) -> list[str]:
        ctx = self.ctx
        p = pat.replace("\\", "/")
        if p.startswith("{project}"):
            if not ctx.project:
                return []
            p = ctx.project + p[len("{project}"):]
        elif p.startswith("~"):
            p = ctx.home + p[1:]
        elif not (p.startswith("/") or p.startswith("**") or _DRIVE.match(p)):
            p = "**/" + p
        if ctx.windows:
            p = p.lower()
        return [p]

    def match(self, path: str | None) -> str | None:
        """The pattern that covers `path`, if any."""
        if not path:
            return None
        for original, rx, _ in self.patterns:
            if rx.match(path):
                return original
        return None

    def inside(self, folder: str | None) -> str | None:
        """A pattern whose files live under `folder` (for "extract an archive here")."""
        if not folder:
            return None
        for original, _, prefix in self.patterns:
            if prefix and self.ctx.under(prefix, folder):
                return original
        return None


def _fixed_prefix(pattern: str) -> str:
    cut = len(pattern)
    for ch in "*?[{":
        k = pattern.find(ch)
        if k != -1:
            cut = min(cut, k)
    prefix = pattern[:cut]
    if cut < len(pattern):
        prefix = prefix.rsplit("/", 1)[0] if "/" in prefix else ""
    return prefix.rstrip("/")

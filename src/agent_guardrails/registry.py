"""The table of program models, and the argument helpers they share."""
from __future__ import annotations

import re

from .model import Word

MODELS: dict = {}


def model(*names: str, shells: tuple = ("*",)):
    """Register a function as the model for `names` in the given shells.

    "*" covers bash and cmd, and native programs started from PowerShell.
    PowerShell cmdlets register under shells=("powershell",).
    """

    def deco(fn):
        for n in names:
            for sh in shells:
                MODELS[(sh, n)] = fn
        return fn

    return deco


class Args:
    """POSIX-style arguments: flags, their values, and operands.

    `takes` lists the options that consume a value (`-o FILE`, `--output FILE`,
    `--output=FILE`, `-oFILE`). Short flags can be bundled (`-rf`).
    """

    def __init__(self, words: list[Word], takes: set[str] = frozenset(), stop_at_operand: bool = False):
        self.flags: set[str] = set()
        self.values: dict[str, list[Word]] = {}
        self.operands: list[Word] = []
        i = 0
        ended = False
        while i < len(words):
            w = words[i]
            t = w.text
            if ended or w.dynamic or not t.startswith("-") or t == "-":
                self.operands.append(w)
                if stop_at_operand:
                    self.operands.extend(words[i + 1:])
                    return
                i += 1
                continue
            if t == "--":
                ended = True
                i += 1
                continue
            if t.startswith("--"):
                name, eq, val = t.partition("=")
                self.flags.add(name)
                if eq:
                    self.values.setdefault(name, []).append(Word(val, dynamic=w.dynamic, refs=w.refs))
                elif name in takes and i + 1 < len(words):
                    self.values.setdefault(name, []).append(words[i + 1])
                    i += 1
                i += 1
                continue
            if len(t) > 2 and t in takes:  # a one-dash long option: openssl -in FILE
                self.flags.add(t)
                if i + 1 < len(words):
                    self.values.setdefault(t, []).append(words[i + 1])
                    i += 1
                i += 1
                continue
            # short options, possibly bundled
            j = 1
            while j < len(t):
                opt = "-" + t[j]
                self.flags.add(opt)
                if opt in takes:
                    rest = t[j + 1:]
                    if rest:
                        self.values.setdefault(opt, []).append(Word(rest, dynamic=w.dynamic, refs=w.refs))
                    elif i + 1 < len(words):
                        self.values.setdefault(opt, []).append(words[i + 1])
                        i += 1
                    break
                j += 1
            i += 1

    def has(self, *names: str) -> bool:
        return any(n in self.flags for n in names)

    def value(self, *names: str) -> Word | None:
        for n in names:
            if n in self.values:
                return self.values[n][-1]
        return None

    def all_values(self, *names: str) -> list[Word]:
        out: list[Word] = []
        for n in names:
            out.extend(self.values.get(n, []))
        return out


class PSArgs:
    """PowerShell parameter binding for the cmdlets the guard models.

    Parameters may be abbreviated to any unique prefix. `positional` lists the
    parameter names that take positional values, in order.
    """

    def __init__(self, words: list[Word], params: list[str], switches: set[str] = frozenset(), positional: list[str] = ()):
        self.named: dict[str, Word] = {}
        self.switches: set[str] = set()
        self.extra: list[Word] = []
        all_names = list(params) + list(switches) + ["whatif", "confirm", "force", "verbose", "debug", "erroraction", "warningaction", "outvariable", "passthru"]
        pos = list(positional)
        i = 0
        while i < len(words):
            w = words[i]
            t = w.text
            m = re.fullmatch(r"-([\w?-]+)(:?)", t) if not w.dynamic else None
            if m:
                name = self._resolve(m.group(1).lower(), all_names)
                if name in switches or name in ("whatif", "confirm", "force", "verbose", "debug", "passthru"):
                    if m.group(2) and i + 1 < len(words):
                        if words[i + 1].text.lower().lstrip("$") not in ("false", "0"):
                            self.switches.add(name)
                        i += 2
                        continue
                    self.switches.add(name)
                    i += 1
                    continue
                if i + 1 < len(words):
                    self.named[name] = words[i + 1]
                    if name in pos:
                        pos.remove(name)
                    i += 2
                    continue
                i += 1
                continue
            if pos:
                self.named.setdefault(pos.pop(0), w)
            else:
                self.extra.append(w)
            i += 1

    @staticmethod
    def _resolve(given: str, names: list[str]) -> str:
        if given in names:
            return given
        hits = [n for n in names if n.startswith(given)]
        return hits[0] if len(hits) == 1 else given

    def get(self, *names: str) -> Word | None:
        for n in names:
            if n in self.named:
                return self.named[n]
        return None

    def items(self, *names: str) -> list[Word]:
        w = self.get(*names)
        if w is None:
            return []
        return list(w.items) if w.items else [w]

    def on(self, name: str) -> bool:
        return name in self.switches

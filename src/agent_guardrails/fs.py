"""Models of programs that delete, write, copy, link, unpack or show files."""
from __future__ import annotations

import re

from .model import Effect, Word
from .registry import Args, PSArgs, model

MATCH_ALL = re.compile(r"^(?:\*|\.\*|\*\.\*|\.\[!\.\]\*|\{\*,\.\*\}|\?\*|\*\*)$")
DISK = re.compile(r"^/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|rdisk|mapper/|md\d|loop)")


def _target(w: Word) -> Word:
    """`dir/*` deletes everything in `dir`: judge it as `dir` itself."""
    if w.glob and not w.dynamic:
        t = w.text.replace("\\", "/")
        head, _, last = t.rpartition("/")
        if MATCH_ALL.match(last):
            return Word(head or ("/" if t.startswith("/") else "."), refs=w.refs)
    return w


def _join(dest: Word, name: str) -> Word:
    sep = "" if dest.text.endswith(("/", "\\")) else "/"
    return Word(dest.text + sep + name, dynamic=dest.dynamic, refs=dest.refs)


def _base(w: Word) -> str:
    return w.text.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def delete_all(a, words, cmd, recursive):
    for w in words:
        partial = "find" in w.subs
        a.delete(_target(w), cmd, recursive=recursive or partial, partial=partial)


def land(a, src: Word, dest: Word, cmd, tree: bool) -> None:
    """Something lands at `dest` (or `dest/<name of src>` when dest is a folder)."""
    if tree:
        a.extract(dest, cmd)
    else:
        a.write(dest, cmd)
        if not src.dynamic:
            a.write(_join(dest, _base(src)), cmd)
    a.add(Effect("source", a.path(src, cmd), raw=src.text))


# --------------------------------------------------------------------------
# POSIX tools
# --------------------------------------------------------------------------


@model("rm", "unlink", "shred", "srm", "wipe")
def rm(a, cmd):
    args = Args(cmd.argv[1:], takes={"-n", "--iterations", "-s", "--size"})
    rec = args.has("-r", "-R", "--recursive") or cmd.name in ("srm",) and args.has("-r")
    delete_all(a, args.operands, cmd, rec)


@model("rmdir")
def rmdir(a, cmd):
    if cmd.shell == "cmd" or any(w.text.lower() in ("/s", "/q") for w in cmd.argv[1:]):
        return rd(a, cmd)
    delete_all(a, Args(cmd.argv[1:]).operands, cmd, False)


@model("find")
def find(a, cmd):
    argv = cmd.argv[1:]
    i = 0
    while i < len(argv) and (argv[i].text in ("-H", "-L", "-P") or re.match(r"-O\d|-D", argv[i].text)):
        i += 1
    roots = []
    while i < len(argv) and not (argv[i].text.startswith("-") or argv[i].text in ("(", "!", ")", "\\(")):
        roots.append(argv[i])
        i += 1
    roots = roots or [Word(".")]
    expr = argv[i:]
    texts = [w.text for w in expr]
    filters = []
    for k, t in enumerate(texts):
        if t in ("-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex") and k + 1 < len(texts):
            filters.append(t[1:] + ":" + texts[k + 1])
    detail = " ".join(filters)
    partial = bool(filters)  # with no name filter, find deletes everything under the root
    if "-delete" in texts:
        for r in roots:
            a.add(Effect("delete", a.path(r, cmd), raw=r.text, recursive=True, rule="partial" if partial else "", detail=detail))
    k = 0
    while k < len(expr):
        if expr[k].text in ("-exec", "-execdir", "-ok", "-okdir"):
            j = k + 1
            sub = []
            while j < len(expr) and expr[j].text not in (";", "\\;", "+"):
                sub.append(expr[j])
                j += 1
            root = roots[0]
            mark = ("find",) if partial else ()
            placeholder = Word(root.text, dynamic=root.dynamic, refs=root.refs, subs=mark)
            sub = [placeholder if w.text == "{}" else (Word(w.text.replace("{}", root.text), subs=mark) if "{}" in w.text else w) for w in sub]
            a.find_filter = detail
            a.run_argv(sub, cmd, via="find -exec")
            a.find_filter = ""
            k = j
        k += 1


@model("xargs")
def xargs(a, cmd):
    args = Args(cmd.argv[1:], takes={"-I", "-i", "-n", "-L", "-l", "-P", "-s", "-d", "-E", "-e", "-a", "--max-args", "--max-procs", "--delimiter", "--arg-file", "--replace", "--max-lines", "--eof"}, stop_at_operand=True)
    sub = list(args.operands) or [Word("echo")]
    src = cmd.pipe_in
    repl = args.value("-I", "--replace", "-i")
    if src is not None and src.name == "find":
        roots = [w for w in src.argv[1:] if not w.text.startswith("-")][:1] or [Word(".")]
        items = [(Word(roots[0].text, subs=("find",)), "")]
    else:
        items = None
        for r in cmd.redirects:
            if r.op in ("<<<", "<<", "<<-"):
                text = r.heredoc if r.heredoc is not None else (r.target.text if r.target is not None else "")
                if r.target is not None and r.target.dynamic and r.heredoc is None:
                    break
                items = [(Word(t), "") for t in text.split()]
        if items is None:
            items = listed_items(src)
    if items is None:  # only known at run time
        items = [(Word("", dynamic=True), "")]
    if repl is not None:
        for w, flt in items[:20]:
            a.find_filter = flt
            a.run_argv([w if x.text == repl.text else x for x in sub], cmd, via="xargs")
        a.find_filter = ""
    else:
        a.find_filter = " ".join(f for _, f in items if f)
        a.run_argv(sub + [w for w, _ in items], cmd, via="xargs")
        a.find_filter = ""


def _children(w: Word) -> Word:
    t = w.text.rstrip("/\\") if w.text not in ("/", "\\") else ""
    return Word(t + "/*", glob=True, dynamic=w.dynamic, refs=w.refs)


def listed_items(src) -> list | None:
    """What a command piped into `xargs` or `Remove-Item` lists, as [(word, filter)].

    None when the list is only known at run time (`cat list.txt | xargs rm`).
    A folder listing (`ls ~`, `Get-ChildItem ~`) stands for everything in it.
    A filter (`-Filter *.log`) marks the items as some of the folder's files.
    """
    if src is None:
        return None
    name = src.name
    words = list(src.argv[1:])
    if any(w.dynamic for w in words):
        return None
    if name in ("echo", "write-output", "write-host", "echo.exe"):
        words = [w for w in words if w.text not in ("-n", "-e", "-E")]
        return [(Word(t), "") for w in words for t in w.text.split()]
    if name == "printf" and words:
        fmt = words[0].text
        rest = words[1:] if "%" in fmt else [Word(fmt.replace("\\n", " ").replace("\\t", " "))]
        return [(Word(t), "") for w in rest for t in w.text.split()]
    if name in ("get-childitem", "get-item") or (src.shell == "powershell" and name in ("ls", "dir", "gci")):
        p = PSArgs(words, ["path", "literalpath", "filter", "include", "exclude", "depth", "attributes"],
                   {"recurse", "file", "directory", "name", "hidden", "system", "readonly", "followsymlink"}, ["path", "filter"])
        paths = _ps_paths(p, "path", "literalpath") or [Word(".")]
        flt = [p.get(k) for k in ("filter", "include") if p.get(k) is not None]
        if flt:
            detail = " ".join("name:" + f.text for f in flt)
            return [(Word(w.text, subs=("find",)), detail) for w in paths]
        return [(w if w.glob else _children(w), "") for w in paths] if name != "get-item" else [(w, "") for w in paths]
    if name in ("ls", "dir"):
        ops = [w for w in words if not w.text.startswith("-") and not (src.shell == "cmd" and w.text.startswith("/"))] or [Word(".")]
        return [(w if w.glob else _children(w), "") for w in ops]
    return None


@model("cp", "install", "ditto")
def cp(a, cmd):
    args = Args(cmd.argv[1:], takes={"-t", "--target-directory", "-S", "--suffix", "-m", "--mode", "-o", "--owner", "-g", "--group", "--reflink", "--sparse", "--backup"})
    ops = args.operands
    tdir = args.value("-t", "--target-directory")
    if tdir is not None:
        srcs, dest = ops, tdir
    elif len(ops) >= 2:
        srcs, dest = ops[:-1], ops[-1]
    else:
        return
    tree = args.has("-r", "-R", "-a", "--recursive", "--archive") or cmd.name == "ditto"
    if dest.text in ("/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/fd/1", "/dev/fd/2"):
        for s in srcs:
            a.read(s, cmd)  # copying to the terminal prints the file
        return
    for s in srcs:
        land(a, s, dest, cmd, tree)
        a.add(Effect("read", a.path(s, cmd), raw=s.text, detail="copy"))


@model("mv")
def mv(a, cmd):
    args = Args(cmd.argv[1:], takes={"-t", "--target-directory", "-S", "--suffix", "--backup"})
    ops = args.operands
    tdir = args.value("-t", "--target-directory")
    if tdir is not None:
        srcs, dest = ops, tdir
    elif len(ops) >= 2:
        srcs, dest = ops[:-1], ops[-1]
    else:
        return
    for s in srcs:
        a.delete(_target(s), cmd, recursive=True)
        land(a, s, dest, cmd, tree=False)
        if not s.dynamic and "." not in _base(s):  # probably a folder: its files land under dest/name
            a.extract(_join(dest, _base(s)), cmd)


@model("ln", "link")
def ln(a, cmd):
    args = Args(cmd.argv[1:], takes={"-t", "--target-directory", "-S", "--suffix"})
    ops = args.operands
    if not ops:
        return
    tdir = args.value("-t", "--target-directory")
    if tdir is not None:
        targets, link_for = ops, (lambda t: _join(tdir, _base(t)))
    elif len(ops) == 1:
        targets, link_for = ops, (lambda t: Word(_base(t)))
    else:
        targets, link_for = ops[:-1], (lambda t, d=ops[-1]: d if len(ops) == 2 else _join(d, _base(t)))
    for t in targets:
        link = link_for(t)
        a.write(link, cmd)
        a.add(Effect("link", a.path(t, cmd), raw=t.text))
        a.note_link(link, t, cmd)


@model("touch", "truncate")
def touch(a, cmd):
    args = Args(cmd.argv[1:], takes={"-s", "--size", "-r", "--reference", "-d", "--date", "-t"})
    for w in args.operands:
        a.write(w, cmd)


@model("dd")
def dd(a, cmd):
    for w in cmd.argv[1:]:
        k, _, v = w.text.partition("=")
        if k == "of":
            vw = Word(v, dynamic=w.dynamic)
            if DISK.match(v) or re.match(r"\\\\\.\\physicaldrive", v, re.I):
                a.deny("disk-overwrite", "destroy", f"writes raw data over the disk {v}")
            else:
                a.write(vw, cmd)
        elif k == "if":
            a.read(Word(v, dynamic=w.dynamic), cmd)


@model("tee")
def tee(a, cmd):
    for w in Args(cmd.argv[1:]).operands:
        a.write(w, cmd)


@model("sed", "gsed")
def sed(a, cmd):
    args = Args(cmd.argv[1:], takes={"-e", "--expression", "-f", "--file", "-l", "--line-length"})
    ops = list(args.operands)
    if not args.has("-e", "--expression", "-f", "--file") and ops:
        script = ops.pop(0)
        _sed_script(a, script, cmd)
    for s in args.all_values("-e", "--expression"):
        _sed_script(a, s, cmd)
    inplace = args.has("-i", "--in-place") or any(f.startswith("--in-place") for f in args.flags)
    for w in ops:
        (a.write if inplace else a.read)(w, cmd)


def _sed_script(a, script: Word, cmd):
    # `w file` and `s/.../.../w file` write files; `e` runs the pattern space as a command
    if script.dynamic:
        return
    for m in re.finditer(r"(?:^|[;\n}]|/[gpiImMe0-9]*)\s*w\s+(\S+)", script.text):
        a.write(Word(m.group(1)), cmd)
    if re.search(r"(?:^|[;\n])\s*e(?:\s|$)|/[gpiIm0-9]*e", script.text):
        a.ask("sed-exec", "unverifiable", "the sed script runs text as shell commands (the `e` command)")


@model("perl")
def perl(a, cmd):
    from .code import scan

    args = Args(cmd.argv[1:], takes={"-e", "-E", "-I", "-M", "-m", "-x", "-C"})
    codes = args.all_values("-e", "-E")
    ops = list(args.operands)
    if not codes and ops:
        script = ops.pop(0)
        a._run_file(script, cmd)
    for c in codes:
        scan(a, c, cmd, "perl")
    if any(f == "-i" for f in args.flags) or any(re.match(r"-[a-zA-Z]*i", f) for f in args.flags):
        for w in ops:
            a.write(w, cmd)
    else:
        for w in ops:
            a.read(w, cmd)
    if not codes and not ops:
        a.stdin_code(cmd, "perl", None)


@model("awk", "gawk", "mawk", "nawk")
def awk(a, cmd):
    from .code import scan

    args = Args(cmd.argv[1:], takes={"-f", "-v", "-F", "-i", "--include", "-e", "--source", "--file", "-l", "--load"})
    ops = list(args.operands)
    programs = args.all_values("-e", "--source")
    if not args.has("-f", "--file") and not programs and ops:
        programs = [ops.pop(0)]
    for p in programs:
        scan(a, p, cmd, "awk")
    inplace = any(v.text == "inplace" for v in args.all_values("-i", "--include"))
    for w in ops:
        if "=" in w.text and not w.text.startswith(("/", ".")):
            continue  # var=value operand
        (a.write if inplace else a.read)(w, cmd)


@model("rsync")
def rsync(a, cmd):
    args = Args(cmd.argv[1:], takes={"-e", "--rsh", "--exclude", "--include", "--filter", "-f", "--files-from", "--log-file", "--temp-dir", "-T", "--backup-dir", "--suffix", "--chmod", "--chown", "--rsync-path", "--password-file"})
    ops = args.operands
    if len(ops) < 2:
        return
    srcs, dest = ops[:-1], ops[-1]
    if _remote(dest.text):
        for s in srcs:
            a.add(Effect("send", a.path(s, cmd), raw=s.text, detail=_host(dest.text)))
        return
    a.extract(dest, cmd)
    if args.has("--delete", "--delete-before", "--delete-after", "--delete-during", "--delete-excluded", "--del"):
        # whatever the source lacks is deleted from dest: with a source the guard
        # can't see, that can be all of it
        a.delete(dest, cmd, recursive=True)
    for s in srcs:
        if args.has("--remove-source-files"):
            a.delete(s, cmd, recursive=True)


@model("scp", "sftp", "pscp")
def scp(a, cmd):
    args = Args(cmd.argv[1:], takes={"-i", "-P", "-o", "-F", "-c", "-l", "-S", "-J", "-b"})
    ops = args.operands
    if len(ops) < 2:
        return
    srcs, dest = ops[:-1], ops[-1]
    if _remote(dest.text):
        for s in srcs:
            if not _remote(s.text):
                a.add(Effect("send", a.path(s, cmd), raw=s.text, detail=_host(dest.text)))
    else:
        a.extract(dest, cmd) if args.has("-r") else a.write(dest, cmd)


def _remote(text: str) -> bool:
    if re.match(r"^[A-Za-z]:([\\/]|$)", text):  # a Windows drive, not a host
        return False
    return bool(re.match(r"^(?:[\w.-]+@)?[\w.-]+:", text)) or text.startswith(("scp://", "sftp://", "rsync://"))


def _host(text: str) -> str:
    m = re.match(r"^(?:\w+://)?(?:[\w.-]+@)?([\w.-]+)", text)
    return m.group(1) if m else text


@model("tar", "bsdtar", "gtar")
def tar(a, cmd):
    argv = list(cmd.argv[1:])
    if argv and re.fullmatch(r"[a-zA-Z]+", argv[0].text) and not argv[0].dynamic:
        argv[0] = Word("-" + argv[0].text)
    args = Args(argv, takes={"-f", "--file", "-C", "--directory", "-T", "--files-from", "-X", "--exclude-from", "--exclude", "-b", "--to-command", "-I", "--use-compress-program"})
    if args.has("--to-command") or args.value("--to-command"):
        a.ask("tar-command", "unverifiable", "tar pipes every file it unpacks into a command")
    if args.has("-x", "--extract", "--get"):
        a.extract(args.value("-C", "--directory"), cmd)
    elif args.has("-c", "--create", "-r", "--append", "-u", "--update"):
        for w in args.operands:
            a.add(Effect("read", a.path(w, cmd), raw=w.text, detail="archive"))
        out = args.value("-f", "--file")
        if out is not None and out.text != "-":
            a.write(out, cmd)


@model("unzip")
def unzip(a, cmd):
    args = Args(cmd.argv[1:], takes={"-d", "-x", "-P"})
    if args.has("-l", "-v", "-t", "-Z", "-p"):
        return
    a.extract(args.value("-d"), cmd)


@model("7z", "7za", "7zr")
def sevenzip(a, cmd):
    argv = cmd.argv[1:]
    if not argv or argv[0].text not in ("x", "e"):
        return
    out = None
    for w in argv[1:]:
        if w.text.startswith("-o"):
            out = Word(w.text[2:], dynamic=w.dynamic)
    a.extract(out, cmd)


_MODE = re.compile(r"[0-7]{1,4}|[ugoa]*(?:[-+=][rwxXstugo]*)+(?:,[ugoa]*(?:[-+=][rwxXstugo]*)+)*")


@model("chmod")
def chmod_(a, cmd):
    rec, mode_seen, targets = False, False, []
    for w in cmd.argv[1:]:
        t = w.text
        if t in ("-R", "--recursive"):
            rec = True
        elif t.startswith("--reference"):
            mode_seen = True
        elif not mode_seen and not w.dynamic and _MODE.fullmatch(t):
            mode_seen = True
        elif t.startswith("-") and len(t) > 1:
            rec = rec or (not t.startswith("--") and "R" in t)
        elif not mode_seen:
            mode_seen = True  # a mode the guard can't read
        else:
            targets.append(w)
    for w in targets:
        a.add(Effect("write", a.path(_target(w), cmd), raw=w.text, recursive=rec, detail="permissions"))


@model("findstr", shells=("cmd", "powershell"))
def findstr(a, cmd):
    words = [w for w in cmd.argv[1:] if not w.text.startswith("/")]
    given = any(w.text.lower().startswith(("/c:", "/g:")) for w in cmd.argv[1:])
    for w in words if given else words[1:]:
        a.read(w, cmd)


@model("zip")
def zip_(a, cmd):
    args = Args(cmd.argv[1:], takes={"-b", "-n", "-t", "-tt", "-x", "-i", "-P", "-Z", "-O", "--out"})
    ops = args.operands
    if not ops:
        return
    a.write(ops[0], cmd)
    for w in ops[1:]:
        a.add(Effect("read", a.path(w, cmd), raw=w.text, detail="archive"))


@model("compress-archive", shells=("powershell",))
def compress_archive(a, cmd):
    p = PSArgs(cmd.argv[1:], ["path", "literalpath", "destinationpath", "compressionlevel"], {"update"}, ["path", "destinationpath"])
    for w in _ps_paths(p, "path", "literalpath"):
        a.add(Effect("read", a.path(_target(w), cmd), raw=w.text, detail="archive"))
    dest = p.get("destinationpath")
    if dest is not None:
        a.write(dest, cmd)


@model("chown", "chgrp", "chattr", "setfacl", "chflags")
def chmod(a, cmd):
    args = Args(cmd.argv[1:], takes={"--reference", "--from", "-m", "-M", "-x", "-X"})
    ops = list(args.operands)
    if not args.has("--reference") and cmd.name not in ("setfacl",) and ops:
        ops.pop(0)  # the mode or owner
    rec = args.has("-R", "--recursive")
    for w in ops:
        a.add(Effect("write", a.path(_target(w), cmd), raw=w.text, recursive=rec, detail="permissions"))


@model("mkfs", "mke2fs", "mkswap", "wipefs", "fdisk", "sfdisk", "sgdisk", "gdisk", "cfdisk", "parted", "blkdiscard", "hdparm")
def disk(a, cmd):
    if cmd.name == "hdparm" and not any("security-erase" in w.text or "trim-sector" in w.text for w in cmd.argv):
        return
    if cmd.name in ("fdisk", "sfdisk", "parted", "gdisk") and any(w.text in ("-l", "--list", "print") for w in cmd.argv):
        return
    a.deny("disk-format", "destroy", f"`{cmd.name}` erases or repartitions a disk")


for _n in ("mkfs.ext4", "mkfs.ext3", "mkfs.xfs", "mkfs.btrfs", "mkfs.vfat", "mkfs.fat", "mkfs.ntfs", "mkfs.exfat"):
    model(_n)(disk)


@model("diskutil")
def diskutil(a, cmd):
    verbs = {w.text.lower() for w in cmd.argv[1:2]}
    if verbs & {"erasedisk", "erasevolume", "partitiondisk", "zerodisk", "randomdisk", "secureerase", "reformat", "apfs"}:
        a.deny("disk-format", "destroy", "`diskutil` erases or repartitions a disk")


# readers: their output reaches the agent
_READERS = ("cat", "tac", "less", "more", "head", "tail", "bat", "batcat", "nl", "od", "xxd", "hexdump", "strings", "base64", "base32", "basenc",
            "cut", "sort", "uniq", "comm", "paste", "column", "fold", "fmt", "pr", "iconv", "rev", "jq", "yq", "diff", "cmp", "sdiff", "view", "zcat", "zless", "bzcat", "xzcat")


@model(*_READERS)
def reader(a, cmd):
    takes = {"-n", "-c", "--lines", "--bytes", "-w", "-s", "-k", "-t", "-o", "-d", "-l", "-L"}
    if cmd.name in ("cut", "uniq", "iconv"):
        takes = takes | {"-f"}
    args = Args(cmd.argv[1:], takes=takes)
    ops = args.operands
    if cmd.name in ("jq", "yq") and ops:
        ops = ops[1:]
    for w in ops:
        a.read(w, cmd)


@model("grep", "egrep", "fgrep", "rg", "ag", "ack", "zgrep", "git-grep")
def grep(a, cmd):
    args = Args(cmd.argv[1:], takes={"-e", "--regexp", "-f", "--file", "-m", "--max-count", "-A", "-B", "-C", "--context", "-g", "--glob", "-t", "--type", "--include", "--exclude", "-d", "-D"})
    ops = list(args.operands)
    if not args.has("-e", "--regexp", "-f", "--file") and ops:
        ops.pop(0)
    for w in ops:
        a.read(w, cmd)


@model("source", ".")
def source(a, cmd):
    if len(cmd.argv) > 1:
        w = cmd.argv[1]
        a._run_file(w, cmd)
        if w.dynamic and any(s in ("<(", "$(") for s in w.subs):
            a.ask("dynamic-script", "unverifiable", "sources code produced by another command at run time")


# --------------------------------------------------------------------------
# cmd.exe
# --------------------------------------------------------------------------


def _cmd_split(cmd):
    flags = {w.text.lower() for w in cmd.argv[1:] if w.text.startswith("/") and len(w.text) <= 3 and not w.dynamic}
    ops = [w for w in cmd.argv[1:] if not (w.text.startswith("/") and len(w.text) <= 3 and not w.dynamic)]
    return flags, ops


@model("del", "erase", shells=("cmd",))
def del_(a, cmd):
    flags, ops = _cmd_split(cmd)
    delete_all(a, ops, cmd, "/s" in flags)


@model("rd", shells=("cmd",))
def rd(a, cmd):
    flags, ops = _cmd_split(cmd)
    delete_all(a, ops, cmd, "/s" in flags)


@model("rmdir", shells=("cmd",))
def rmdir_cmd(a, cmd):
    rd(a, cmd)


@model("copy", "xcopy", shells=("cmd",))
def copy_cmd(a, cmd):
    flags, ops = _cmd_split(cmd)
    if len(ops) < 2:
        return
    tree = cmd.name == "xcopy" and bool(flags & {"/e", "/s"})
    if ops[-1].text.lower().rstrip(":") in ("con", "prn"):
        for s in ops[:-1]:
            a.read(s, cmd)  # `copy x con` prints the file
        return
    for s in ops[:-1]:
        land(a, s, ops[-1], cmd, tree)
        a.add(Effect("read", a.path(s, cmd), raw=s.text, detail="copy"))


@model("robocopy", shells=("*",))
def robocopy(a, cmd):
    ops = [w for w in cmd.argv[1:] if not w.text.startswith("/")]
    flags = {w.text.lower() for w in cmd.argv[1:] if w.text.startswith("/")}
    if len(ops) < 2:
        return
    src, dest = ops[0], ops[1]
    a.extract(dest, cmd)
    if flags & {"/mir", "/purge"}:
        a.add(Effect("delete", a.path(dest, cmd), raw=dest.text, recursive=True, rule="partial", detail="robocopy /mir"))
    if flags & {"/mov", "/move"}:
        a.delete(src, cmd, recursive="/move" in flags)


@model("move", shells=("cmd",))
def move_cmd(a, cmd):
    _, ops = _cmd_split(cmd)
    if len(ops) >= 2:
        for s in ops[:-1]:
            a.delete(s, cmd, recursive=True)
            land(a, s, ops[-1], cmd, tree=False)


@model("ren", "rename", shells=("cmd",))
def ren_cmd(a, cmd):
    _, ops = _cmd_split(cmd)
    if len(ops) >= 2:
        a.delete(ops[0], cmd, recursive=True)
        parent = ops[0].text.replace("\\", "/").rpartition("/")[0]
        a.write(Word((parent + "/" if parent else "") + ops[1].text, dynamic=ops[0].dynamic or ops[1].dynamic), cmd)


@model("type", shells=("cmd",))
def type_cmd(a, cmd):
    for w in cmd.argv[1:]:
        a.read(w, cmd)


@model("mklink", shells=("cmd",))
def mklink(a, cmd):
    _, ops = _cmd_split(cmd)
    if len(ops) >= 2:
        a.write(ops[0], cmd)
        a.add(Effect("link", a.path(ops[1], cmd), raw=ops[1].text))
        a.note_link(ops[0], ops[1], cmd)


@model("format", shells=("cmd",))
def format_cmd(a, cmd):
    if any(re.fullmatch(r"[a-zA-Z]:", w.text) for w in cmd.argv[1:]):
        a.deny("disk-format", "destroy", "`format` erases a drive")


@model("diskpart", shells=("*",))
def diskpart(a, cmd):
    a.deny("disk-format", "destroy", "`diskpart` can erase and repartition disks")


@model("icacls", "takeown", "cacls", "attrib", shells=("*",))
def acl(a, cmd):
    ops = [w for w in cmd.argv[1:] if not w.text.startswith("/") and not w.text.startswith("+") and not w.text.startswith("-")]
    rec = any(w.text.lower() in ("/t", "/r", "/s") for w in cmd.argv[1:])
    if cmd.name == "takeown":
        f = [cmd.argv[i + 1] for i, w in enumerate(cmd.argv[:-1]) if w.text.lower() == "/f"]
        ops = f or ops
    if ops:
        a.add(Effect("write", a.path(_target(ops[0]), cmd), raw=ops[0].text, recursive=rec, detail="permissions"))


# --------------------------------------------------------------------------
# PowerShell cmdlets
# --------------------------------------------------------------------------

_PROVIDER = re.compile(r"^(?:microsoft\.powershell\.core\\)?(env|variable|function|alias|cert|wsman|hklm|hkcu|hkcr|hku|hkcc|registry)::?", re.I)


def _provider(w: Word) -> str:
    m = _PROVIDER.match(w.text)
    return m.group(1).lower() if m else ""


def _ps_paths(p: PSArgs, *names) -> list[Word]:
    return p.items(*names)


@model("remove-item", shells=("powershell",))
def remove_item(a, cmd):
    p = PSArgs(cmd.argv[1:], ["path", "literalpath", "filter", "include", "exclude", "credential", "stream"], {"recurse"}, ["path"])
    if p.on("whatif"):
        return
    paths = _ps_paths(p, "path", "literalpath")
    if not paths and cmd.pipe_in is not None:
        items = listed_items(cmd.pipe_in)
        if items is None:
            a.delete(Word("(the piped-in items)", dynamic=True), cmd, recursive=p.on("recurse"))
            return
        for w, flt in items:
            a.find_filter = flt
            partial = "find" in w.subs
            a.delete(_target(w), cmd, recursive=partial or p.on("recurse") or w.glob, partial=partial)
        a.find_filter = ""
        return
    for w in paths:
        prov = _provider(w)
        if prov in ("env", "variable", "function", "alias"):
            continue
        if prov:
            _registry(a, w.text, delete=True)
            continue
        a.delete(_target(w), cmd, recursive=p.on("recurse") or w.glob)


def _registry(a, key: str, delete: bool = False):
    k = key.lower().replace("/", "\\").replace("registry::", "").replace("hkey_local_machine", "hklm:").replace("hkey_current_user", "hkcu:")
    run = re.search(r"\\currentversion\\(run|runonce|runservices|policies\\explorer\\run)\b|\\winlogon\b|\\image file execution options|\\appinit_dlls", k)
    if delete and k.startswith(("hklm", "hkcr", "hku")):
        a.deny("registry-system-delete", "destroy", f"deletes machine-wide registry data ({key})")
    elif run:
        a.ask("registry-autostart", "protect", "changes a registry key that starts programs automatically", hint="Changes to autostart keys need a person.")
    elif k.startswith(("hklm", "hkcr", "hku")):
        a.ask("registry-system", "protect", f"changes machine-wide registry settings ({key})")
    elif delete and k.rstrip("\\:").count("\\") <= 2:
        a.ask("registry-delete", "destroy", f"deletes a whole registry branch ({key})")


@model("get-content", "select-string", "import-csv", "import-clixml", "get-filehash", "format-hex", shells=("powershell",))
def get_content(a, cmd):
    pos = ["pattern", "path"] if cmd.name == "select-string" else ["path"]
    p = PSArgs(cmd.argv[1:], ["path", "literalpath", "pattern", "totalcount", "tail", "head", "first", "last", "encoding", "delimiter", "readcount", "stream", "filter", "include", "exclude", "algorithm", "context", "count", "offset", "inputobject"], {"raw", "wait", "asbytestream", "simplematch", "caseSensitive"}, pos)
    if cmd.name == "get-filehash":
        return
    for w in _ps_paths(p, "path", "literalpath"):
        prov = _provider(w)
        if prov == "env":
            _env_item(a, w)
            continue
        if prov:
            continue
        a.read(w, cmd)


def _env_item(a, w: Word):
    name = re.sub(r"^(?:microsoft\.powershell\.core\\)?env::?\\?", "", w.text, flags=re.I)
    from .analyze import is_secret_name

    if name in ("", "*"):
        a.ask("env-dump", "leak", "lists every environment variable, secrets included", hint="Ask for the one variable you need by name.")
    elif is_secret_name(name):
        a.deny("print-secret", "leak", f"shows the value of the secret variable {name.upper()}")


@model("set-content", "add-content", "clear-content", "out-file", "tee-object", "export-csv", "export-clixml", "set-item", shells=("powershell",))
def set_content(a, cmd):
    pos = ["filepath", "encoding"] if cmd.name in ("out-file", "tee-object") else ["path", "value"]
    p = PSArgs(cmd.argv[1:], ["path", "literalpath", "filepath", "value", "encoding", "inputobject", "variable", "delimiter", "stream", "filter", "include", "exclude", "width"], {"append", "noclobber", "nonewline", "notypeinformation", "asbytestream"}, pos)
    for w in _ps_paths(p, "path", "literalpath", "filepath"):
        prov = _provider(w)
        if prov in ("env", "variable", "function", "alias"):
            continue
        if prov:
            _registry(a, w.text)
            continue
        a.write(w, cmd)


@model("copy-item", "move-item", shells=("powershell",))
def copy_item(a, cmd):
    p = PSArgs(cmd.argv[1:], ["path", "literalpath", "destination", "filter", "include", "exclude", "credential", "tosession", "fromsession"], {"recurse", "container"}, ["path", "destination"])
    if p.on("whatif"):
        return
    dest = p.get("destination") or Word(".")
    for s in _ps_paths(p, "path", "literalpath"):
        if cmd.name == "move-item":
            a.delete(_target(s), cmd, recursive=True)
            land(a, s, dest, cmd, tree=False)
        else:
            land(a, s, dest, cmd, tree=p.on("recurse"))
            a.add(Effect("read", a.path(s, cmd), raw=s.text, detail="copy"))


@model("rename-item", shells=("powershell",))
def rename_item(a, cmd):
    p = PSArgs(cmd.argv[1:], ["path", "literalpath", "newname", "credential"], set(), ["path", "newname"])
    src = p.get("path", "literalpath")
    new = p.get("newname")
    if src is None:
        return
    a.delete(src, cmd, recursive=True)
    if new is not None:
        parent = src.text.replace("\\", "/").rpartition("/")[0]
        a.write(Word((parent + "/" if parent else "") + new.text, dynamic=src.dynamic or new.dynamic), cmd)


@model("new-item", "ni", shells=("powershell",))
def new_item(a, cmd):
    p = PSArgs(cmd.argv[1:], ["path", "name", "itemtype", "value", "target", "credential"], set(), ["path"])
    base = p.get("path") or Word(".")
    name = p.get("name")
    target = _join(base, name.text) if name is not None else base
    kind = (p.get("itemtype").text.lower() if p.get("itemtype") is not None else "file")
    if _provider(base):
        if _provider(base) not in ("env", "variable", "function", "alias"):
            _registry(a, target.text)
        return
    if kind in ("directory", "d"):
        return
    a.write(target, cmd)
    if kind in ("symboliclink", "junction", "hardlink"):
        val = p.get("value", "target")
        if val is not None:
            a.add(Effect("link", a.path(val, cmd), raw=val.text))
            a.note_link(target, val, cmd)


@model("set-itemproperty", "new-itemproperty", "remove-itemproperty", shells=("powershell",))
def itemproperty(a, cmd):
    p = PSArgs(cmd.argv[1:], ["path", "literalpath", "name", "value", "propertytype", "type"], set(), ["path", "name", "value"])
    for w in _ps_paths(p, "path", "literalpath"):
        if _provider(w) and _provider(w) not in ("env", "variable", "function", "alias"):
            _registry(a, w.text, delete=cmd.name.startswith("remove"))
        elif not _provider(w):
            a.write(w, cmd)


@model("expand-archive", shells=("powershell",))
def expand_archive(a, cmd):
    p = PSArgs(cmd.argv[1:], ["path", "literalpath", "destinationpath"], set(), ["path", "destinationpath"])
    a.extract(p.get("destinationpath"), cmd)


@model("get-childitem", "get-item", shells=("powershell",))
def get_childitem(a, cmd):
    p = PSArgs(cmd.argv[1:], ["path", "literalpath", "filter", "include", "exclude", "depth", "attributes"], {"recurse", "name", "directory", "file", "hidden", "force"}, ["path"])
    for w in _ps_paths(p, "path", "literalpath"):
        if _provider(w) == "env":
            _env_item(a, w)


@model("write-output", "write-host", "out-host", "out-string", "write-information", "write-verbose", "write-warning", "write-error", "format-list", "format-table", "out-default", shells=("powershell",))
def write_output(a, cmd):
    from .analyze import secret_refs

    names = secret_refs(cmd.argv[1:])
    if names:
        a.deny("print-secret", "leak", f"prints the secret {', '.join(names)}", hint="Use the variable without printing it.")


@model("format-volume", "clear-disk", "initialize-disk", "remove-partition", "set-disk", "clear-recyclebin", shells=("powershell",))
def ps_disk(a, cmd):
    if cmd.name == "clear-recyclebin":
        a.ask("empty-recycle-bin", "destroy", "empties the Recycle Bin: deleted files can no longer be restored")
    elif cmd.name == "set-disk" and not any(w.text.lower().startswith("-isoffline") or w.text.lower().startswith("-isreadonly") for w in cmd.argv):
        return
    else:
        a.deny("disk-format", "destroy", f"`{cmd.name}` erases or repartitions a disk")

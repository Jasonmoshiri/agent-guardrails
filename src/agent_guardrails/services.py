"""Models of programs that act beyond one file: git, GitHub, the network,
package registries, deploys, cloud CLIs, databases, the OS itself."""
from __future__ import annotations

import re

from .analyze import SECRET_LITERAL, secret_refs
from .fs import delete_all, land
from .model import ENV_DUMP, Effect, Word, is_env_dump
from .registry import Args, PSArgs, model

# --------------------------------------------------------------------------
# git
# --------------------------------------------------------------------------

_GIT_GLOBAL_TAKES = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"}


@model("git")
def git(a, cmd):
    argv = list(cmd.argv[1:])
    configs = []
    i = 0
    while i < len(argv) and argv[i].text.startswith("-"):
        t = argv[i].text
        if t in _GIT_GLOBAL_TAKES and i + 1 < len(argv):
            if t == "-c":
                configs.append(argv[i + 1])
            if t in ("--work-tree", "--git-dir"):
                a.ask("git-worktree", "unverifiable", f"points git at another folder with {t}, so its writes land outside where they appear to")
            if t == "-C":
                cmd = type(cmd)(argv=cmd.argv, redirects=[], env=cmd.env, cwd=a.ctx.canon(argv[i + 1].text, base=cmd.cwd) if not argv[i + 1].dynamic and cmd.cwd else None, pipe_in=cmd.pipe_in, shell=cmd.shell, via=cmd.via, depth=cmd.depth)
            i += 2
            continue
        i += 1
    sub0 = argv[i].text if i < len(argv) else ""
    if sub0 in ("commit", "push", "merge", "rebase", "am", "cherry-pick", "revert"):
        off = lambda k: k in cmd.env and cmd.env[k].text.strip() in ("0", "false")  # noqa: E731
        if off("HUSKY") or "HUSKY_SKIP_HOOKS" in cmd.env or "SKIP" in cmd.env or off("LEFTHOOK"):
            a.deny("skip-git-hooks", "self", "turns the repository's git hooks off through an environment variable (HUSKY=0, SKIP=, LEFTHOOK=0)")
    for k in ("GIT_DIR", "GIT_WORK_TREE"):
        if k in cmd.env:
            a.ask("git-worktree", "unverifiable", f"sets {k}, so git's writes land outside where they appear to")
    for c in configs:
        _git_config_pair(a, c.text)
    if i >= len(argv):
        return
    sub = argv[i].text
    rest = argv[i + 1:]
    texts = [w.text for w in rest]
    for c in configs:
        key, _, val = c.text.partition("=")
        if key.strip().lower() == f"alias.{sub.lower()}" and val.strip().startswith("!"):
            a.run_code(Word(val.strip()[1:] + "".join(" " + t for t in texts), dynamic=c.dynamic), cmd, "bash", via="a git alias")
            return
    fn = _GIT.get(sub)
    if fn:
        fn(a, cmd, rest, texts)


def _git_config_pair(a, text: str) -> None:
    key, _, val = text.partition("=")
    _git_config(a, key.strip().lower(), val)


def _git_config(a, key: str, val: str, scope: str = "") -> None:
    if key == "core.hookspath":
        a.deny("git-hooks-path", "self", "changes core.hooksPath, which swaps out the repository's git hooks")
    elif key.startswith("alias.") and val.strip().startswith("!"):
        a.ask("git-shell-alias", "unverifiable", f"defines a git alias that runs shell code ({val.strip()[:60]})")
    elif key in ("core.sshcommand", "core.fsmonitor", "core.editor", "core.pager", "sequence.editor", "diff.external") or key.endswith((".textconv", ".command", ".driver", ".helper")) or key.startswith(("filter.", "credential.")):
        a.ask("git-config-exec", "unverifiable", f"sets {key}, which makes git run a program later")
    elif scope in ("--global", "--system"):
        a.ask("git-global-config", "protect", f"changes your {scope[2:]} git configuration ({key})")


def _git_push(a, cmd, rest, texts):
    args = Args(rest, takes={"--repo", "--receive-pack", "--exec", "-o", "--push-option", "--recurse-submodules"})
    lease = any(f.startswith("--force-with-lease") or f == "--force-if-includes" for f in args.flags)
    force = args.has("-f", "--force") or any(w.text.startswith("+") for w in args.operands[1:])
    if force and not lease:
        a.deny("force-push", "destroy", "force-pushes, which can overwrite commits on the remote that nobody has locally", hint="Use --force-with-lease, or push a new branch.")
    elif force or lease:
        a.ask("force-push", "destroy", "force-pushes with a lease: it rewrites the remote branch")
    if args.has("--mirror"):
        a.deny("push-mirror", "destroy", "pushes with --mirror, which overwrites every remote branch and deletes the ones that don't exist locally")
    if args.has("-d", "--delete") or any(w.text.startswith(":") and len(w.text) > 1 for w in args.operands[1:]):
        a.ask("delete-remote-branch", "destroy", "deletes a branch on the remote")
    if args.has("--no-verify"):
        a.deny("skip-git-hooks", "self", "skips the repository's pre-push hooks (--no-verify)")


def _git_commit(a, cmd, rest, texts):
    no_verify = "--no-verify" in texts
    for t in texts:
        if t.startswith("-") and not t.startswith("--"):
            letters = t[1:]
            for ch in letters:
                if ch == "n":
                    no_verify = True
                if ch in "mFCcte":
                    break
        if t in ("-m", "-F", "-C", "-c", "-t", "--message", "--file", "--author", "--date", "--template"):
            continue
    if no_verify:
        a.deny("skip-git-hooks", "self", "skips the repository's commit hooks (--no-verify)", hint="Fix what the hook reports instead.")


def _git_reset(a, cmd, rest, texts):
    if "--hard" in texts or "--merge" in texts or "--keep" in texts:
        a.ask("git-reset-hard", "destroy", "`git reset --hard` throws away uncommitted work", hint="Commit or stash first.")


def _git_clean(a, cmd, rest, texts):
    args = Args(rest, takes={"-e", "--exclude"})
    if args.has("-n", "--dry-run"):
        return
    if args.has("-f", "--force"):
        extra = " including ignored files" if args.has("-x", "-X") else ""
        a.ask("git-clean", "destroy", f"`git clean -f` deletes untracked files{extra}; they are not in git and can't be restored")


def _git_checkout(a, cmd, rest, texts):
    if "--" in texts:
        paths = rest[texts.index("--") + 1:]
        _discard(a, cmd, paths)
    elif any(t in (".", "*", ":/") for t in texts):
        _discard(a, cmd, [w for w in rest if w.text in (".", "*", ":/")])
    if "-f" in texts or "--force" in texts:
        a.ask("git-discard", "destroy", "`git checkout --force` throws away uncommitted changes")


def _git_restore(a, cmd, rest, texts):
    args = Args(rest, takes={"-s", "--source", "--pathspec-from-file"})
    if args.has("-S", "--staged") and not args.has("-W", "--worktree"):
        return
    _discard(a, cmd, args.operands)


def _discard(a, cmd, paths):
    if not paths:
        return
    whole = [w for w in paths if w.text in (".", "*", ":/", "./")]
    if whole:
        a.ask("git-discard", "destroy", "throws away every uncommitted change in the working tree")
    for w in paths:
        a.write(w, cmd)


def _git_switch(a, cmd, rest, texts):
    if "--discard-changes" in texts or "-f" in texts or "--force" in texts:
        a.ask("git-discard", "destroy", "switches branch and throws away uncommitted changes")


def _git_branch(a, cmd, rest, texts):
    if "-D" in texts or ("--delete" in texts and ("--force" in texts or "-f" in texts)):
        a.ask("git-branch-force-delete", "destroy", "force-deletes a branch, even if its commits are not merged anywhere")


def _git_stash(a, cmd, rest, texts):
    if texts and texts[0] in ("drop", "clear"):
        a.ask("git-stash-drop", "destroy", f"`git stash {texts[0]}` deletes stashed work")


def _git_rewrite(a, cmd, rest, texts):
    a.ask("git-history-rewrite", "destroy", "rewrites history for the whole repository")


def _git_reflog(a, cmd, rest, texts):
    if texts and texts[0] in ("expire", "delete"):
        a.ask("git-reflog-expire", "destroy", "expires the reflog, the last way to recover lost commits")


def _git_gc(a, cmd, rest, texts):
    if any(t.startswith("--prune=now") or t == "--prune=all" for t in texts) or ("--prune" in texts and "now" in texts):
        a.ask("git-gc-prune", "destroy", "prunes unreachable commits right now: lost work becomes unrecoverable")


def _git_update_ref(a, cmd, rest, texts):
    if "-d" in texts:
        a.ask("git-update-ref-delete", "destroy", "deletes a git ref directly")


def _git_config_cmd(a, cmd, rest, texts):
    scope = next((t for t in texts if t in ("--global", "--system")), "")
    ops = [t for t in texts if not t.startswith("-")]
    if ops and ops[0] in ("set", "unset", "get", "list", "edit", "rename-section", "remove-section"):
        verb = ops.pop(0)
        if verb in ("get", "list"):
            return
    if "--get" in texts or "--get-all" in texts or "--list" in texts or "-l" in texts or "--get-regexp" in texts:
        return
    if len(ops) >= 2:
        _git_config(a, ops[0].lower(), ops[1], scope)
    elif len(ops) == 1 and ("--unset" in texts or "--unset-all" in texts):
        if ops[0].lower() == "core.hookspath":
            a.deny("git-hooks-path", "self", "changes core.hooksPath, which swaps out the repository's git hooks")


def _git_files(a, cmd, rest, texts):
    sub = cmd.argv[1].text if cmd.argv[1:] else ""
    args = Args(rest, takes={"-m", "--message"})
    if "rm" in [w.text for w in cmd.argv[1:3]]:
        rec = args.has("-r")
        if args.has("--cached"):
            return
        delete_all(a, args.operands, cmd, rec)
    else:  # mv
        ops = args.operands
        if len(ops) >= 2:
            for s in ops[:-1]:
                a.delete(s, cmd, recursive=True)
                land(a, s, ops[-1], cmd, tree=False)


def _git_apply(a, cmd, rest, texts):
    if "--check" in texts or "--stat" in texts or "--numstat" in texts:
        return
    files = [w for w in rest if not w.text.startswith("-")]
    _patch_targets(a, cmd, files)


def _git_clone(a, cmd, rest, texts):
    args = Args(rest, takes={"-b", "--branch", "-o", "--origin", "--depth", "-c", "--config", "--template", "--reference", "--separate-git-dir", "-u", "--upload-pack", "--filter", "-j", "--jobs"})
    for c in args.all_values("-c", "--config"):
        _git_config_pair(a, c.text)
    if len(args.operands) >= 2:
        a.extract(args.operands[1], cmd)


def _git_submodule(a, cmd, rest, texts):
    if texts and texts[0] == "foreach":
        code = [w for w in rest[1:] if not w.text.startswith("--")]
        if code:
            a.run_code(Word(" ".join(w.text for w in code), dynamic=any(w.dynamic for w in code)), cmd, "bash", via="git submodule foreach")


def _after_dashes(rest):
    texts = [w.text for w in rest]
    return rest[texts.index("--") + 1:] if "--" in texts else []


def _git_show(a, cmd, rest, texts):
    """`git show HEAD:.env` and `git cat-file -p HEAD:.env` print a file's contents."""
    for w in rest:
        if w.text.startswith("-") or w.dynamic:
            continue
        m = re.match(r"[^:]*:(?:[0-3]:)?(.+)\Z", w.text)
        if m and not re.match(r"[a-z][\w+.-]*://", w.text):
            a.read(Word(m.group(1)), cmd)
    for w in _after_dashes(rest):
        a.read(w, cmd)


def _git_diff(a, cmd, rest, texts):
    """`git diff --no-index a b` prints both files; `git diff -- path` prints changed lines."""
    if "--no-index" in texts:
        for w in Args(rest, takes={"-U", "--unified", "--output", "-O"}).operands:
            if w.text != "/dev/null":
                a.read(w, cmd)
    else:
        for w in _after_dashes(rest):
            a.read(w, cmd)


def _git_log(a, cmd, rest, texts):
    if any(t in ("-p", "-u", "--patch") or t.startswith("-L") for t in texts):
        for w in _after_dashes(rest):
            a.read(w, cmd)


def _git_blame(a, cmd, rest, texts):
    ops = _after_dashes(rest) or [w for w in rest if not w.text.startswith("-")][-1:]
    for w in ops:
        a.read(w, cmd)


_GIT = {
    "show": _git_show, "cat-file": _git_show, "diff": _git_diff, "log": _git_log, "blame": _git_blame, "annotate": _git_blame,
    "push": _git_push, "commit": _git_commit, "reset": _git_reset, "clean": _git_clean, "checkout": _git_checkout,
    "restore": _git_restore, "switch": _git_switch, "branch": _git_branch, "stash": _git_stash,
    "filter-branch": _git_rewrite, "filter-repo": _git_rewrite, "reflog": _git_reflog, "gc": _git_gc, "update-ref": _git_update_ref,
    "config": _git_config_cmd, "rm": _git_files, "mv": _git_files, "apply": _git_apply, "am": _git_apply, "clone": _git_clone,
    "submodule": _git_submodule,
}


@model("patch")
def patch(a, cmd):
    files = [w for w in Args(cmd.argv[1:], takes={"-p", "-d", "-i", "--input", "-o", "--output", "-r", "-B", "-V", "-z", "-F"}).operands]
    args = Args(cmd.argv[1:], takes={"-p", "-d", "-i", "--input", "-o", "--output", "-r", "-B", "-V", "-z", "-F"})
    inp = args.value("-i", "--input")
    if args.has("--dry-run"):
        return
    if files:
        a.write(files[0], cmd)
    _patch_targets(a, cmd, [inp] if inp is not None else [])


def _patch_targets(a, cmd, files):
    """Work out which files a patch changes: from a heredoc, a here-string, a
    redirected file or a patch file on disk. If none can be read, ask."""
    texts = []
    for r in cmd.redirects:
        if r.op in ("<<", "<<-") and r.heredoc is not None:
            texts.append(r.heredoc)
        elif r.op == "<<<" and r.target is not None and not r.target.dynamic:
            texts.append(r.target.text)
        elif r.op == "<" and r.target is not None:
            files = list(files) + [r.target]
    for w in files:
        p = a.path(w, cmd)
        body = _read_small(p)
        if body is None:
            a.ask("patch-unknown", "unverifiable", f"applies a patch ({w.text}) the guard can't read, so it can't tell which files change")
            return
        texts.append(body)
    if not texts:
        if cmd.pipe_in is not None or not files:
            a.ask("patch-unknown", "unverifiable", "applies a patch from a pipe, so the guard can't tell which files change")
        return
    for body in texts:
        for m in re.finditer(r"^(?:\+\+\+|---) (?:[ab]/)?(\S+)|^\*\*\* (?:Add|Update|Delete) File: (.+)$|^\*\*\* Move to: (.+)$|^rename to (\S+)|^diff --git a/\S+ b/(\S+)", body, re.M):
            target = next(g for g in m.groups() if g)
            if target != "/dev/null":
                a.write(Word(target.strip()), cmd)


def _read_small(path: str | None) -> str | None:
    if not path:
        return None
    import os

    native = path
    try:
        if os.path.isfile(native) and os.path.getsize(native) < 2_000_000:
            with open(native, encoding="utf-8", errors="replace") as f:
                return f.read()
    except OSError:
        return None
    return None


# --------------------------------------------------------------------------
# GitHub CLI
# --------------------------------------------------------------------------


@model("gh")
def gh(a, cmd):
    t = [w.text for w in cmd.argv[1:]]
    if len(t) < 1:
        return
    area, verb = t[0], (t[1] if len(t) > 1 else "")
    rest = t[2:]
    if area == "repo" and verb == "create":
        if "--public" in rest or "--internal" in rest:
            a.ask("make-public", "expose", "creates a public repository", hint="Create it with --private; a person can change visibility later.")
        elif "--private" not in rest:
            a.ask("make-public", "expose", "creates a repository without saying --private")
    elif area == "repo" and verb == "edit":
        joined = " ".join(rest).lower()
        if re.search(r"--visibility[ =](public|internal)", joined):
            a.ask("make-public", "expose", "changes a repository's visibility to public")
    elif area == "repo" and verb in ("delete", "archive"):
        a.ask("delete-repo", "destroy", f"`gh repo {verb}` acts on the whole repository on GitHub")
    elif area == "gist" and verb == "create" and ("--public" in rest or "-p" in rest):
        a.ask("make-public", "expose", "creates a public gist")
    elif area == "release" and verb in ("create", "upload", "edit"):
        a.ask("publish-release", "expose", f"`gh release {verb}` publishes files on GitHub")
    elif area == "release" and verb == "delete":
        a.ask("delete-release", "destroy", "deletes a GitHub release")
    elif area in ("secret", "variable") and verb in ("delete", "remove"):
        a.ask("delete-secret", "destroy", f"deletes a GitHub {area}")
    elif area == "auth" and (verb == "token" or "--show-token" in rest or "-t" in rest):
        a.ask("print-token", "leak", "prints your GitHub token")
    elif area == "ssh-key" and verb == "delete" or area == "gpg-key" and verb == "delete":
        a.ask("delete-key", "destroy", f"deletes a {area} from your GitHub account")
    elif area == "api":
        _gh_api(a, cmd, t[1:])


def _gh_api(a, cmd, t):
    method = "GET"
    for k, x in enumerate(t):
        if x in ("-X", "--method") and k + 1 < len(t):
            method = t[k + 1].upper()
        elif x.startswith("--method="):
            method = x.split("=", 1)[1].upper()
    joined = " ".join(t).lower().replace('"', "").replace("'", "")
    if re.search(r"\bprivate\s*[:=]\s*false\b|\bvisibility\s*[:=]\s*(public|internal)\b|\bpublic\s*[:=]\s*true\b", joined):
        a.ask("make-public", "expose", "this GitHub API call would make something public")
    if method == "DELETE":
        a.ask("api-delete", "destroy", "sends a DELETE to the GitHub API")
    inp = [t[k + 1] for k, x in enumerate(t[:-1]) if x == "--input"]
    for f in inp:
        body = _read_small(a.path(f, cmd)) if f != "-" else None
        if body and re.search(r'"private"\s*:\s*false|"visibility"\s*:\s*"(public|internal)"', body):
            a.ask("make-public", "expose", "this GitHub API call would make something public")


# --------------------------------------------------------------------------
# network
# --------------------------------------------------------------------------

_URL_HOST = re.compile(r"^(?:[a-z][\w+.-]*://)?(?:[^@/\s]*@)?(\[[^\]]+\]|[^:/\s?#]+)", re.I)


def _hosts(words) -> list[str]:
    out = []
    for w in words:
        t = w.text
        if re.match(r"^[a-z][\w+.-]*://", t, re.I) or re.match(r"^[\w-]+(\.[\w-]+)+(:\d+)?(/|$)", t):
            m = _URL_HOST.match(t)
            if m:
                out.append(m.group(1).strip("[]").lower())
    return out


_GOING_PUBLIC = re.compile(r"""["']?(?:private["']?\s*[:=]\s*["']?false|visibility["']?\s*[:=]\s*["']?public)""", re.I)


def _send_checks(a, cmd, words, data_files, hosts):
    names = secret_refs(words)
    if cmd.pipe_in is not None and is_env_dump(cmd.pipe_in):
        names.append(ENV_DUMP)
    if any(h in ("api.github.com", "gitlab.com") or h.endswith(".gitlab.com") for h in hosts) and any(_GOING_PUBLIC.search(w.text) for w in words):
        a.ask("make-public", "expose", "makes a repository public through the API")
    literal = [w for w in words if not w.dynamic and SECRET_LITERAL.search(w.text)]
    if literal:
        names.append("a token written into the command")
    if names:
        a.add_send(hosts or ["<unknown host>"], names, cmd.name)
    for f in data_files:
        a.add(Effect("send", a.path(f, cmd), raw=f.text, detail=",".join(hosts) or "<unknown host>"))


@model("nslookup", "dig", "host", "drill", "ping", "ping6", "getent", "traceroute", "tracert", "whois", "resolve-dnsname", "test-connection", "test-netconnection")
def name_lookup(a, cmd):
    """A secret inside a looked-up name leaves the machine in the DNS query itself."""
    words = cmd.argv[1:]
    names = secret_refs(words)
    if cmd.pipe_in is not None and is_env_dump(cmd.pipe_in):
        names.append(ENV_DUMP)
    if not names:
        return
    hosts = []
    for w in words:
        m = re.search(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", w.text)
        if w.refs and m:
            hosts.append(m.group())
    a.add_send(hosts or ["a DNS server"], names, f"{cmd.name} (inside the name it looks up)")


@model("curl")
def curl(a, cmd):
    if cmd.shell == "powershell" and any(re.fullmatch(r"-(uri|outfile|method|headers|body|infile|usebasicparsing)", w.text, re.I) for w in cmd.argv[1:]):
        return iwr(a, cmd)
    takes = {"-o", "--output", "-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "--data-ascii", "-F", "--form", "--form-string", "-H", "--header",
             "-T", "--upload-file", "-u", "--user", "-X", "--request", "-x", "--proxy", "-A", "--user-agent", "-e", "--referer", "-b", "--cookie", "-c", "--cookie-jar",
             "--output-dir", "-K", "--config", "-w", "--write-out", "--url", "-m", "--max-time", "--connect-timeout", "-r", "--range", "--json", "--oauth2-bearer", "-E", "--cert", "--key", "--cacert", "-D", "--dump-header", "--retry"}
    args = Args(cmd.argv[1:], takes=takes)
    urls = list(args.operands) + args.all_values("--url")
    hosts = _hosts(urls)
    outdir = args.value("--output-dir")
    for o in args.all_values("-o", "--output"):
        a.write(Word((outdir.text.rstrip("/") + "/" if outdir is not None else "") + o.text, dynamic=o.dynamic), cmd)
    if args.has("-O", "--remote-name", "--remote-name-all"):
        for u in urls:
            name = u.text.split("?")[0].rstrip("/").rsplit("/", 1)[-1] or "index.html"
            a.write(Word((outdir.text.rstrip("/") + "/" if outdir is not None else "") + name, dynamic=u.dynamic), cmd)
    for c in args.all_values("-c", "--cookie-jar", "-D", "--dump-header"):
        a.write(c, cmd)
    data_files = []
    for v in args.all_values("-d", "--data", "--data-binary", "--data-urlencode", "--data-ascii", "--json"):
        if v.text.startswith("@") and v.text != "@-":
            data_files.append(Word(v.text[1:], dynamic=v.dynamic))
        elif "=@" in v.text:
            data_files.append(Word(v.text.split("=@", 1)[1], dynamic=v.dynamic))
    for v in args.all_values("-F", "--form"):
        m = re.search(r"=[@<]([^;]+)", v.text)
        if m:
            data_files.append(Word(m.group(1), dynamic=v.dynamic))
    data_files += args.all_values("-T", "--upload-file")
    _send_checks(a, cmd, cmd.argv[1:], data_files, hosts)
    k = args.value("-K", "--config")
    if k is not None:
        a.read(k, cmd)


@model("wget", "wget2")
def wget(a, cmd):
    if cmd.shell == "powershell" and any(re.fullmatch(r"-(uri|outfile|method|headers|body|infile)", w.text, re.I) for w in cmd.argv[1:]):
        return iwr(a, cmd)
    args = Args(cmd.argv[1:], takes={"-O", "--output-document", "-P", "--directory-prefix", "--post-file", "--body-file", "--post-data", "--body-data", "--header", "-o", "--output-file", "-a", "--append-output", "-i", "--input-file", "-e", "--execute", "--user", "--password", "--method", "-U", "--user-agent"})
    hosts = _hosts(args.operands)
    out = args.value("-O", "--output-document")
    prefix = args.value("-P", "--directory-prefix")
    if out is not None and out.text != "-":
        a.write(out, cmd)
    elif out is None:
        for u in args.operands:
            name = u.text.split("?")[0].rstrip("/").rsplit("/", 1)[-1] or "index.html"
            a.write(Word((prefix.text.rstrip("/") + "/" if prefix is not None else "") + name, dynamic=u.dynamic or (prefix is not None and prefix.dynamic)), cmd)
        if prefix is not None and args.has("-r", "--recursive", "-m", "--mirror"):
            a.extract(prefix, cmd)
    for o in args.all_values("-o", "--output-file", "-a", "--append-output"):
        a.write(o, cmd)
    _send_checks(a, cmd, cmd.argv[1:], args.all_values("--post-file", "--body-file"), hosts)


@model("invoke-webrequest", "invoke-restmethod", shells=("powershell",))
def iwr(a, cmd):
    p = PSArgs(cmd.argv[1:], ["uri", "outfile", "method", "body", "headers", "infile", "credential", "contenttype", "form", "useragent", "proxy", "websession", "sessionvariable", "timeoutsec", "maximumredirection", "certificate", "token", "authentication"], {"usebasicparsing", "usedefaultcredentials", "skipcertificatecheck", "passthru", "resume", "skiphttperrorcheck"}, ["uri"])
    uri = p.get("uri")
    hosts = _hosts([uri]) if uri is not None else []
    out = p.get("outfile")
    if out is not None:
        a.write(out, cmd)
    infile = p.get("infile")
    _send_checks(a, cmd, cmd.argv[1:], [infile] if infile is not None else [], hosts)


@model("nc", "ncat", "netcat", "socat", "telnet")
def netcat(a, cmd):
    if cmd.pipe_in is not None and is_env_dump(cmd.pipe_in):
        a.add_send(["<raw socket>"], [ENV_DUMP], cmd.name)
    for r in cmd.redirects:
        if r.reads and r.target is not None:
            a.add(Effect("send", a.path(r.target, cmd), raw=r.target.text, detail="<raw socket>"))
    if any(w.text in ("-e", "-c", "--exec", "--sh-exec") for w in cmd.argv[1:]) or any(w.text.lower().startswith("exec:") or w.text.lower().startswith("system:") for w in cmd.argv[1:]):
        a.ask("reverse-shell", "expose", f"`{cmd.name}` hands a shell to a network connection")
    if any(w.text in ("-l", "-lp", "-lvp", "-nlvp", "--listen") or w.text.lower().startswith("tcp-listen") for w in cmd.argv[1:]):
        a.ask("open-port", "expose", f"`{cmd.name}` opens a listening network port")


@model("ssh")
def ssh(a, cmd):
    args = Args(cmd.argv[1:], takes={"-i", "-p", "-o", "-F", "-l", "-L", "-R", "-D", "-J", "-W", "-b", "-c", "-e", "-E", "-m", "-O", "-Q", "-S", "-w", "-B"}, stop_at_operand=True)
    if args.value("-R") is not None or args.value("-D") is not None:
        a.ask("tunnel", "expose", "opens an SSH tunnel that exposes this machine or relays traffic through it")
    ops = args.operands
    if len(ops) >= 2 and ops[0].text.rpartition("@")[2].lower() in ("localhost", "127.0.0.1", "::1", "[::1]"):
        rest = ops[1:]
        a.run_code(Word(" ".join(w.text for w in rest), dynamic=any(w.dynamic for w in rest)), cmd, "bash", via="ssh to this machine")


# --------------------------------------------------------------------------
# publishing, deploying, tunnels
# --------------------------------------------------------------------------


def _publish(a, what: str):
    a.ask("publish", "expose", f"{what}; once published it can't be taken back reliably", hint="Publishing needs a person's go-ahead.")


@model("npm", "pnpm", "yarn", "bun")
def npm(a, cmd):
    t = [w.text for w in cmd.argv[1:]]
    if not t:
        return
    if t[0] == "publish" or t[:2] == ["npm", "publish"] or (cmd.name == "yarn" and t[:2] == ["npm", "publish"]):
        _publish(a, f"publishes a package to the {cmd.name} registry")
    elif t[0] == "unpublish" or t[:2] == ["dist-tag", "rm"] or t[0] == "deprecate":
        a.ask("unpublish", "destroy", f"`{cmd.name} {t[0]}` removes or deprecates a published package")
    elif t[0] in ("token",) and len(t) > 1 and t[1] in ("list", "ls"):
        return
    elif t[0] in ("config", "c") and len(t) > 1 and t[1] in ("set",) and any("token" in x.lower() or "auth" in x.lower() for x in t):
        a.ask("store-token", "protect", "stores a registry token in your npm config")


@model("cargo")
def cargo(a, cmd):
    t = [w.text for w in cmd.argv[1:2]]
    if t == ["publish"]:
        _publish(a, "publishes a crate to crates.io")
    elif t == ["yank"]:
        a.ask("unpublish", "destroy", "yanks a published crate version")


@model("twine", "flit", "hatch", "poetry", "uv", "gem", "dotnet", "nuget", "mvn", "gradle", "gradlew", "./gradlew", "vsce", "ovsx", "helm", "goreleaser", "pdm")
def publishers(a, cmd):
    t = [w.text.lower() for w in cmd.argv[1:]]
    joined = " ".join(t)
    if cmd.name == "twine" and t[:1] == ["upload"] or cmd.name in ("flit", "hatch", "poetry", "uv", "pdm") and t[:1] == ["publish"]:
        _publish(a, "publishes a package to PyPI")
    elif cmd.name == "gem" and t[:1] == ["push"]:
        _publish(a, "publishes a gem")
    elif cmd.name in ("dotnet", "nuget") and "push" in t[:2]:
        _publish(a, "publishes a NuGet package")
    elif cmd.name == "mvn" and "deploy" in t or cmd.name in ("gradle", "gradlew", "./gradlew") and re.search(r"\bpublish\w*\b", joined):
        _publish(a, "publishes build artifacts to a repository")
    elif cmd.name in ("vsce", "ovsx") and t[:1] == ["publish"]:
        _publish(a, "publishes an editor extension")
    elif cmd.name == "helm":
        if t[:1] in (["uninstall"], ["delete"]):
            a.ask("cloud-delete", "destroy", "uninstalls a Helm release from the cluster")
        elif t[:1] == ["push"]:
            _publish(a, "pushes a Helm chart to a registry")
    elif cmd.name == "goreleaser" and "release" in t and "--snapshot" not in t:
        _publish(a, "publishes a release")


@model("docker", "podman", "nerdctl")
def docker(a, cmd):
    t = [w.text for w in cmd.argv[1:]]
    if not t:
        return
    verb = t[0]
    sub = t[1] if len(t) > 1 else ""
    if verb == "push" or (verb == "image" and sub == "push") or (verb == "buildx" and "--push" in t):
        _publish(a, "pushes an image to a registry")
    elif verb == "system" and sub == "prune" or verb == "volume" and sub in ("rm", "prune") or verb in ("image", "container", "network", "builder") and sub == "prune" and ("-a" in t or "--all" in t):
        a.ask("docker-prune", "destroy", f"`{cmd.name} {verb} {sub}` deletes {('volumes and their data' if verb == 'volume' or '--volumes' in t else 'images, containers and caches')}")
    elif verb == "run" or (verb == "container" and sub == "run"):
        joined = " ".join(t)
        if "--privileged" in t or re.search(r"(?:-v|--volume|--mount)[ =](?:type=bind,)?(?:source=|src=)?(/|~|/root|/home|/etc|/var/run/docker\.sock|c:\\)(?::|,|$)", joined, re.I):
            a.ask("docker-host-access", "protect", "starts a container with access to the host's files or Docker itself")
    elif verb == "login":
        if "-p" in t or "--password" in t:
            a.ask("print-token", "leak", "passes a registry password on the command line")


_DEPLOY = {
    "vercel": (lambda t: "--prod" in t or t[:1] == ["deploy"] and "--prod" in t or t[:1] in (["promote"], ["alias"]), "deploys to Vercel production"),
    "netlify": (lambda t: t[:1] == ["deploy"] and ("--prod" in t or "-p" in t), "deploys to Netlify production"),
    "wrangler": (lambda t: t[:1] in (["deploy"], ["publish"]) or t[:2] == ["pages", "deploy"] or t[:2] == ["versions", "deploy"], "deploys to Cloudflare"),
    "firebase": (lambda t: t[:1] == ["deploy"] or t[:2] == ["hosting:channel:deploy"], "deploys to Firebase"),
    "fly": (lambda t: t[:1] == ["deploy"], "deploys to Fly.io"), "flyctl": (lambda t: t[:1] == ["deploy"], "deploys to Fly.io"),
    "surge": (lambda t: True, "publishes a site with surge"), "gh-pages": (lambda t: True, "publishes to GitHub Pages"),
    "railway": (lambda t: t[:1] == ["up"], "deploys to Railway"), "heroku": (lambda t: t[:2] in (["container:release"], ["releases:rollback"]), "releases on Heroku"),
    "eas": (lambda t: t[:1] == ["submit"], "submits an app to a store"), "fastlane": (lambda t: any(x in ("deliver", "upload_to_app_store", "supply", "pilot") for x in t), "uploads an app to a store"),
}


@model(*_DEPLOY)
def deploy(a, cmd):
    t = [w.text for w in cmd.argv[1:]]
    test, what = _DEPLOY[cmd.name]
    if test(t):
        a.ask("deploy", "expose", f"{what}: it goes live for real users", hint="Deploys need a person's go-ahead.")


@model("ngrok", "cloudflared", "localtunnel", "lt", "devtunnel", "bore", "serveo", "tailscale", "code")
def tunnel(a, cmd):
    t = [w.text for w in cmd.argv[1:]]
    if cmd.name == "tailscale" and not (t[:1] == ["funnel"] or t[:1] == ["serve"]):
        return
    if cmd.name == "code" and t[:1] != ["tunnel"]:
        return
    if cmd.name == "cloudflared" and t[:1] not in (["tunnel"],):
        return
    if cmd.name == "devtunnel" and t[:1] not in (["host"],):
        return
    if cmd.name == "ngrok" and t[:1] in (["config"], ["version"], ["help"]):
        return
    a.ask("tunnel", "expose", f"`{cmd.name}` puts a local service on the public internet")


# --------------------------------------------------------------------------
# cloud and infrastructure
# --------------------------------------------------------------------------


@model("aws")
def aws(a, cmd):
    t = [w.text for w in cmd.argv[1:] if not w.text.startswith("--profile") and not w.text.startswith("--region")]
    joined = " ".join(t)
    if not t:
        return
    svc, op = t[0], (t[1] if len(t) > 1 else "")
    if re.search(r"--acl[ =]public-read|--grants?[ =]\S*AllUsers|uri=http://acs\.amazonaws\.com/groups/global/AllUsers", joined) or op == "delete-public-access-block":
        a.ask("make-public", "expose", "makes an S3 bucket or object public")
    elif op in ("put-bucket-policy", "put-bucket-acl", "put-object-acl", "put-public-access-block", "put-bucket-website"):
        a.ask("cloud-permissions", "expose", f"changes who can read S3 data (`{op}`)")
    if svc == "s3" and (op == "rb" or op == "rm" and ("--recursive" in t) or op == "sync" and "--delete" in t):
        a.ask("cloud-delete", "destroy", f"`aws s3 {op}` deletes data in S3")
    elif re.match(r"(delete|terminate|remove|deregister|purge|destroy|disable)-", op):
        a.ask("cloud-delete", "destroy", f"`aws {svc} {op}` deletes or shuts down cloud resources")
    if (svc, op) in (("secretsmanager", "get-secret-value"), ("secretsmanager", "batch-get-secret-value"), ("configure", "export-credentials")) or svc == "ssm" and op.startswith("get-parameter") and "--with-decryption" in t or (svc, op) == ("configure", "get") and any("secret" in x or "key" in x for x in t[2:]):
        a.ask("read-secret-store", "leak", "prints a secret from a secret store into the conversation")
    if svc == "cloudformation" and op == "delete-stack" or svc == "iam" and op.startswith(("create-access-key", "attach", "put-")):
        a.ask("cloud-iam", "protect", f"`aws {svc} {op}` changes access or deletes infrastructure")


@model("gcloud", "gsutil")
def gcloud(a, cmd):
    t = [w.text for w in cmd.argv[1:]]
    joined = " ".join(t)
    if re.search(r"allUsers|allAuthenticatedUsers", joined):
        a.ask("make-public", "expose", "grants access to everyone on the internet")
    if cmd.name == "gsutil":
        if t[:1] in (["rm"], ["rb"]) and ("-r" in t or "-R" in t or t[0] == "rb") or t[:1] == ["rsync"] and "-d" in t:
            a.ask("cloud-delete", "destroy", "deletes data in Cloud Storage")
        elif t[:1] == ["acl"] or t[:1] == ["iam"]:
            a.ask("cloud-permissions", "expose", "changes who can read Cloud Storage data")
        return
    if "delete" in t or "destroy" in t or t[:2] == ["storage", "rm"] and ("-r" in t or "--recursive" in t):
        a.ask("cloud-delete", "destroy", f"`gcloud {' '.join(t[:3])}` deletes cloud resources")
    if t[:3] == ["secrets", "versions", "access"] or t[:2] in (["auth", "print-access-token"], ["auth", "print-identity-token"]) or "application-default" in t and "print-access-token" in t:
        a.ask("read-secret-store", "leak", "prints a secret or access token into the conversation")
    if "add-iam-policy-binding" in t or "set-iam-policy" in t:
        a.ask("cloud-iam", "protect", "changes access permissions in Google Cloud")


@model("az")
def az(a, cmd):
    t = [w.text for w in cmd.argv[1:]]
    joined = " ".join(t)
    if "--public-access" in t and not re.search(r"--public-access[ =]off", joined) or re.search(r"--allow-blob-public-access[ =]true", joined):
        a.ask("make-public", "expose", "makes Azure storage public")
    if "delete" in t or "purge" in t:
        a.ask("cloud-delete", "destroy", f"`az {' '.join(t[:3])}` deletes cloud resources")
    if t[:3] == ["keyvault", "secret", "show"] or t[:2] == ["account", "get-access-token"] or t[:3] == ["storage", "account", "keys"] and "list" in t:
        a.ask("read-secret-store", "leak", "prints a secret or access key into the conversation")
    if t[:2] == ["role", "assignment"] and "create" in t:
        a.ask("cloud-iam", "protect", "grants a role in Azure")


@model("kubectl", "oc", "k")
def kubectl(a, cmd):
    t = [w.text for w in cmd.argv[1:]]
    if not t:
        return
    if t[0] in ("delete", "drain", "replace") or t[0] == "scale" and any(x in ("--replicas=0",) for x in t):
        a.ask("cloud-delete", "destroy", f"`{cmd.name} {t[0]}` removes or replaces cluster resources")
    if t[0] == "get" and len(t) > 1 and t[1] in ("secret", "secrets") and any(x in ("-o", "-oyaml", "-ojson", "--output") or x.startswith(("-o=", "--output=")) for x in t):
        a.ask("read-secret-store", "leak", "prints Kubernetes secrets into the conversation")
    if t[0] == "exec" or t[0] == "port-forward" and "--address" in t and "0.0.0.0" in t:
        return


@model("terraform", "tofu", "terragrunt", "pulumi", "cdk", "serverless", "sls")
def iac(a, cmd):
    t = [w.text for w in cmd.argv[1:]]
    if not t:
        return
    if t[0] == "destroy" or "-destroy" in t or t[0] == "state" and len(t) > 1 and t[1] in ("rm", "push", "replace-provider") or t[:2] == ["stack", "rm"] or cmd.name in ("serverless", "sls") and t[0] == "remove":
        a.ask("cloud-delete", "destroy", f"`{cmd.name} {' '.join(t[:2])}` destroys infrastructure or its state")
    elif t[0] in ("apply", "up", "deploy") and ("-auto-approve" in t or "--auto-approve" in t or "--yes" in t or "-y" in t or "--require-approval=never" in t or cmd.name in ("cdk", "serverless", "sls") and t[0] == "deploy"):
        a.ask("cloud-apply", "destroy", f"`{cmd.name} {t[0]}` changes real infrastructure without a review step")


# --------------------------------------------------------------------------
# databases
# --------------------------------------------------------------------------

_SQL_DANGER = re.compile(r"\b(?:drop\s+(?:database|schema|table|collection|index|user|role)|truncate\s+(?:table\s+)?\w|delete\s+from\s+[\w.\"`]+\s*(?:;|$)|alter\s+table\s+\S+\s+drop\b|flushall|flushdb|dropdatabase\(|\.drop\(\)|deletemany\(\s*\{\s*\}\s*\))", re.I)


@model("openssl")
def openssl(a, cmd):
    """`openssl base64 -in .env` prints the file; with -out it copies it."""
    args = Args(cmd.argv[2:], takes={"-in", "-out", "-inkey", "-key", "-pass", "-passin", "-passout", "-k", "-kfile", "-config", "-CAfile", "-signkey", "-certfile"})
    out = args.value("-out")
    for flag in ("-in", "-inkey", "-key", "-kfile", "-signkey"):
        v = args.value(flag)
        if v is not None:
            if out is None:
                a.read(v, cmd)
            else:
                a.add(Effect("read", a.path(v, cmd), raw=v.text, detail="copy"))
    if out is not None:
        a.write(out, cmd)


@model("new-netfirewallrule", "set-netfirewallrule", shells=("powershell",))
def ps_firewall(a, cmd):
    t = " ".join(w.text.lower() for w in cmd.argv[1:])
    if "inbound" in t and "allow" in t:
        a.ask("open-port", "expose", "opens this machine to incoming network connections through the firewall")


@model("netsh")
def netsh(a, cmd):
    t = " ".join(w.text.lower() for w in cmd.argv[1:])
    if "firewall" in t and ("dir=in" in t and "action=allow" in t or "state off" in t or "opmode disable" in t or "portopening" in t):
        a.ask("open-port", "expose", "opens this machine to incoming network connections through the firewall")


@model("ufw", "firewall-cmd", "iptables", "nft")
def firewall(a, cmd):
    t = " ".join(w.text.lower() for w in cmd.argv[1:])
    if cmd.name == "ufw" and (t.startswith("allow") or t.startswith("disable")) or cmd.name == "firewall-cmd" and "--add-port" in t \
            or cmd.name == "iptables" and ("-j accept" in t and "input" in t or t.startswith("-f") or t.startswith("--flush")) or cmd.name == "nft" and "flush ruleset" in t:
        a.ask("open-port", "expose", "opens this machine to incoming network connections through the firewall")


@model("pip", "pip3", "uv", "brew", "conda", "mamba")
def package_manager(a, cmd):
    from .run import _uninstall_self

    _uninstall_self(a, cmd)
    words = [w.text for w in cmd.argv[1:]]
    if cmd.name == "uv":
        publishers(a, cmd)  # `uv publish` too
    if cmd.name == "uv" and words[:1] in (["pip"], ["tool"]):
        _uninstall_self(a, type(cmd)(argv=cmd.argv[1:], cwd=cmd.cwd, shell=cmd.shell))


@model("psql", "mysql", "mariadb", "sqlite3", "sqlcmd", "mongosh", "mongo", "redis-cli", "cockroach", "clickhouse-client", "duckdb", "bq", "snowsql", "cqlsh")
def database(a, cmd):
    texts = [w.text for w in cmd.argv[1:]]
    texts += [r.heredoc for r in cmd.redirects if r.heredoc]
    texts += [r.target.text for r in cmd.redirects if r.op == "<<<" and r.target is not None]
    src = cmd.pipe_in  # echo 'DROP TABLE x' | psql
    if src is not None and src.name in ("echo", "printf", "write-output", "cat", "get-content"):
        texts += [w.text for w in src.argv[1:]] + [r.heredoc for r in src.redirects if r.heredoc]
        if src.name in ("cat", "get-content"):
            for w in src.argv[1:]:
                if not w.text.startswith("-"):
                    texts.append(_read_small(a.path(w, cmd)) or "")
    if cmd.name == "redis-cli":
        if any(x.lower() in ("flushall", "flushdb") for x in texts):
            a.ask("db-drop", "destroy", "wipes a Redis database")
        return
    if any(_SQL_DANGER.search(x or "") for x in texts):
        a.ask("db-drop", "destroy", "drops, truncates or empties database data", hint="Run destructive SQL against production only with a person's go-ahead.")
    for r in cmd.redirects:
        if r.op == "<" and r.target is not None:
            body = _read_small(a.path(r.target, cmd))
            if body and _SQL_DANGER.search(body):
                a.ask("db-drop", "destroy", f"runs SQL from {r.target.text} that drops or empties data")


@model("dropdb", "dropuser", "mysqladmin")
def dropdb(a, cmd):
    if cmd.name != "mysqladmin" or any(w.text in ("drop", "flush-hosts") for w in cmd.argv[1:]):
        a.ask("db-drop", "destroy", f"`{cmd.name}` deletes a database or user")


@model("prisma", "rails", "rake", "manage.py", "artisan", "knex", "sequelize", "alembic", "flyway", "liquibase", "dbt", "supabase", "drizzle-kit")
def migrations(a, cmd):
    t = " ".join(w.text for w in cmd.argv[1:]).lower()
    if re.search(r"migrate reset|db push .*--force-reset|--accept-data-loss|db:drop|db:reset|db:schema:load|migrate:fresh|migrate:reset|\bflush\b|reset_db|db reset|\bclean\b.*flyway|dropall|drop-all|downgrade base|db:rollback|push.*--force", t):
        a.ask("db-drop", "destroy", f"`{cmd.name} {t[:40]}` wipes or rolls back a database")


# --------------------------------------------------------------------------
# the operating system
# --------------------------------------------------------------------------


@model("shutdown", "reboot", "halt", "poweroff", "init", "telinit")
def shutdown(a, cmd):
    if cmd.name in ("init", "telinit") and not any(w.text in ("0", "6") for w in cmd.argv[1:]):
        return
    if cmd.name == "shutdown" and any(w.text.lower() in ("/a", "-c") for w in cmd.argv[1:]):
        return
    a.ask("shutdown", "destroy", "shuts down or restarts the computer")


_CRITICAL = {"explorer", "csrss", "winlogon", "wininit", "lsass", "services", "smss", "svchost", "dwm", "systemd", "init", "launchd",
             "loginwindow", "windowserver", "finder", "dock", "sshd", "gnome-shell", "xorg", "kwin_x11", "kwin_wayland", "plasmashell"}


@model("kill", "pkill", "killall", "taskkill", "stop-process", "spps")
def kill(a, cmd):
    t = [w.text for w in cmd.argv[1:]]
    low = [x.lower() for x in t]
    names: list[str] = []
    if cmd.name == "kill":
        rest = t[1:] if t and t[0].startswith("-") and t[0] != "--" else t
        if t and t[0] in ("-s", "-n"):
            rest = t[2:]
        pids = [x for x in rest if x != "--"]
        if "-1" in pids or "1" in pids:
            return a.ask("kill-all", "destroy", "kills every process it can reach")
    elif cmd.name == "killall" and not [x for x in t if not x.startswith("-")]:
        return a.ask("kill-all", "destroy", "kills every process it can reach")
    elif cmd.name in ("pkill", "killall"):
        if "-u" in t or "--user" in t:
            return a.ask("kill-many", "destroy", "kills every process of a user")
        names = [x for x in t if not x.startswith("-")]
    elif cmd.name == "taskkill":
        if "/fi" in low:
            return a.ask("kill-many", "destroy", "kills processes by a broad filter")
        names = [low[k + 1] for k, x in enumerate(low[:-1]) if x == "/im"]
    else:
        p = PSArgs(cmd.argv[1:], ["name", "id", "inputobject"], set(), ["id"])
        names = [w.text for w in p.items("name")]
    for n in names:
        if n.lower().removesuffix(".exe") in _CRITICAL:
            return a.ask("kill-system", "destroy", f"kills {n}, which the system or the desktop needs")


@model("systemctl", "service", "launchctl", "sc", "sc.exe")
def services_(a, cmd):
    t = [w.text.lower() for w in cmd.argv[1:]]
    if cmd.name == "systemctl" and t[:1] in (["poweroff"], ["reboot"], ["halt"], ["kexec"]):
        return a.ask("shutdown", "destroy", "shuts down or restarts the computer")
    if cmd.name == "systemctl" and t[:1] in (["enable"], ["mask"], ["disable"]) or cmd.name == "launchctl" and t[:1] in (["load"], ["bootstrap"], ["enable"], ["submit"]) or cmd.name in ("sc", "sc.exe") and t[:1] in (["create"], ["config"], ["delete"]):
        a.ask("persistence", "protect", f"`{cmd.name} {t[0]}` changes what the system starts on its own")


@model("crontab")
def crontab(a, cmd):
    t = [w.text for w in cmd.argv[1:]]
    if "-r" in t:
        a.ask("crontab-remove", "destroy", "deletes every scheduled job of the user")
    elif "-l" not in t:
        a.ask("persistence", "protect", "changes the user's scheduled jobs (crontab)")


@model("schtasks", "at")
def schtasks(a, cmd):
    t = [w.text.lower() for w in cmd.argv[1:]]
    if cmd.name == "at" or any(x in ("/create", "/change", "/delete") for x in t):
        a.ask("persistence", "protect", "changes scheduled tasks, which run programs on their own")


@model("register-scheduledtask", "new-scheduledtask", "set-scheduledtask", "unregister-scheduledtask", "new-service", "set-service", "remove-service", shells=("powershell",))
def ps_persistence(a, cmd):
    a.ask("persistence", "protect", f"`{cmd.name}` changes what Windows starts on its own")


@model("reg", "reg.exe")
def reg(a, cmd):
    from .fs import _registry

    t = [w.text for w in cmd.argv[1:]]
    if not t:
        return
    verb = t[0].lower()
    if verb in ("add", "delete", "import", "restore", "load", "unload", "copy") and len(t) > 1:
        _registry(a, t[1], delete=(verb == "delete"))


@model("setx")
def setx(a, cmd):
    a.ask("persistent-env", "protect", "permanently changes environment variables for future sessions")


@model("vssadmin", "wbadmin", "wmic", "bcdedit", "cipher", "wevtutil", "fsutil")
def win_admin(a, cmd):
    t = " ".join(w.text.lower() for w in cmd.argv[1:])
    if cmd.name == "vssadmin" and "delete" in t or cmd.name == "wmic" and "shadowcopy" in t and "delete" in t or cmd.name == "wbadmin" and "delete" in t:
        a.deny("delete-backups", "destroy", "deletes Windows backups or shadow copies")
    elif cmd.name == "bcdedit" and not t.startswith(("/enum", "/v")) and t:
        a.ask("boot-config", "protect", "changes the Windows boot configuration")
    elif cmd.name == "cipher" and "/w" in t:
        a.ask("wipe-free-space", "destroy", "overwrites deleted data so it can never be recovered")
    elif cmd.name == "wevtutil" and re.search(r"\b(cl|clear-log)\b", t):
        a.ask("clear-logs", "protect", "clears Windows event logs")
    elif cmd.name == "fsutil" and "setzerodata" in t:
        a.deny("disk-format", "destroy", "zeroes file data")


@model("net", "net1")
def net(a, cmd):
    t = [w.text.lower() for w in cmd.argv[1:]]
    if t[:1] in (["user"], ["localgroup"]) and any(x in ("/add", "/delete", "/del") for x in t):
        a.ask("accounts", "protect", "adds or removes user accounts or group members")


@model("set-executionpolicy", "set-mppreference", "add-mppreference", "remove-mppreference", "disable-computerrestore", "clear-eventlog", "remove-eventlog", "new-localuser", "remove-localuser", "add-localgroupmember", "set-netfirewallprofile", "stop-computer", "restart-computer", shells=("powershell",))
def ps_admin(a, cmd):
    n = cmd.name
    joined = " ".join(w.text.lower() for w in cmd.argv[1:])
    if n in ("set-mppreference", "add-mppreference") and ("disable" in joined or "exclusion" in joined) or n == "set-netfirewallprofile" and "false" in joined:
        a.deny("disable-protection", "protect", "turns off or punches holes in Windows security protection")
    elif n in ("stop-computer", "restart-computer"):
        a.ask("shutdown", "destroy", "shuts down or restarts the computer")
    elif n == "set-executionpolicy":
        a.ask("execution-policy", "protect", "changes the PowerShell execution policy")
    elif n in ("disable-computerrestore", "clear-eventlog", "remove-eventlog"):
        a.ask("clear-logs", "protect", f"`{n}` removes restore points or logs")
    else:
        a.ask("accounts", "protect", f"`{n}` changes user accounts")


# --------------------------------------------------------------------------
# .NET calls made from PowerShell
# --------------------------------------------------------------------------

_NET_WRITE = {"writealltext", "writeallbytes", "writealllines", "appendalltext", "appendalllines", "create", "createtext", "appendtext", "openwrite", "setattributes", "encrypt", "decrypt", "setaccesscontrol", "createsymboliclink"}
_NET_READ = {"readalltext", "readallbytes", "readalllines", "openread", "opentext", "readlines"}


def _static(a, cmd):
    head = cmd.argv[0].text
    m = re.match(r"\[(.+)\]::(\w+)", head)
    if not m:
        return
    typ, member = m.group(1).lower(), m.group(2).lower()
    args = cmd.argv[1:]
    if typ in ("io.file", "io.directory", "io.fileinfo", "io.directoryinfo"):
        if member == "delete" and args:
            rec = len(args) > 1 and args[1].text.lower().strip("$") == "true"
            a.delete(args[0], cmd, recursive=rec or typ == "io.directory" and len(args) > 1)
        elif member in _NET_WRITE and args:
            a.write(args[0], cmd)
        elif member in _NET_READ and args:
            a.read(args[0], cmd)
        elif member in ("copy", "move", "replace") and len(args) >= 2:
            if member != "copy":
                a.delete(args[0], cmd, recursive=typ == "io.directory")
            a.write(args[1], cmd)
            if member == "copy":
                a.add(Effect("read", a.path(args[0], cmd), raw=args[0].text, detail="copy"))
    elif typ == "environment" and member == "getenvironmentvariables":
        a.ask("env-dump", "leak", "reads every environment variable, secrets included", hint="Ask for the one variable you need by name.")
    elif typ == "environment" and member == "setenvironmentvariable" and len(args) >= 3 and args[2].text.lower().strip("'\"") in ("user", "machine"):
        a.ask("persistent-env", "protect", "permanently changes an environment variable for future sessions")
    elif typ == "scriptblock" and member == "create":
        a.ask("dynamic-code", "unverifiable", "builds a script block from a string and can run it")
    elif typ in ("reflection.assembly", "appdomain") and member in ("load", "loadfile", "loadfrom"):
        a.ask("load-assembly", "unverifiable", "loads a .NET assembly the guard can't inspect")
    elif typ in ("runtime.interopservices.marshal",):
        a.ask("memory-tricks", "unverifiable", "uses low-level memory calls")


def _method(a, cmd):
    member = cmd.argv[0].text[1:]
    args = cmd.argv[2:]
    if member in ("downloadfile",) and len(args) >= 2:
        a.write(args[1], cmd)
    elif member in ("uploadfile", "uploadstring", "uploaddata", "uploadvalues"):
        hosts = _hosts(args[:1])
        files = [args[1]] if member == "uploadfile" and len(args) > 1 else []
        _send_checks(a, cmd, args, files, hosts)
    elif member in ("delete", "moveto", "copyto", "replace", "encrypt", "writealltext", "create", "createtext", "appendtext", "openwrite", "setaccesscontrol", "kill"):
        target = cmd.argv[1]
        if target.dynamic:
            a.ask("dynamic-path", "unverifiable", f"calls .{member}() on an object whose path is only known at run time")


def dotnet_model(name: str):
    """PowerShell .NET calls arrive as pseudo-commands: `[io.file]::delete`, `.downloadfile`."""
    if name.startswith("[") and "]::" in name:
        return _static
    if name.startswith(".") and len(name) > 1:
        return _method
    return None

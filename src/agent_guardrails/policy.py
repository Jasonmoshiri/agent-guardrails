"""The policy: what may happen without a person, what needs one, what never happens.

Three promises, plus the guard protecting itself:

  destroy  - nothing gets destroyed: no deleting the system, your home, the
             project, git history or anything outside the project tree;
             recoverable-but-painful operations (reset --hard, cloud deletes,
             DROP TABLE) need a person.
  expose   - nothing goes public: publishing packages, deploying, making repos
             or buckets public, opening tunnels needs a person.
  leak     - no secrets leave: secret files are never shown to the agent,
             secret variables are never printed or sent to unknown hosts.
  self     - the guard, the agent's hooks and git hooks can't be changed by
             the agent it is guarding.

Every rule has a default decision. A user config can change any of them; a
project config (which arrives with a cloned repository, so may be hostile)
can only make them stricter.
"""
from __future__ import annotations

import os
import re

from .model import ALLOW, ASK, DENY, Effect, Finding, stronger
from .paths import PathContext, PathSet

PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
DISK_DEVICE = re.compile(r"^/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|rdisk|mapper/|md\d|loop)|^//\./physicaldrive", re.I)

# path groups, in the order they are checked
GROUPS = {
    "self": {
        "decision": DENY,
        "what": "the guard or the agent's hooks",
        "paths": [
            "{project}/.claude/hooks", "{project}/.claude/hooks/**", "~/.claude/hooks", "~/.claude/hooks/**", "~/.claude/plugins/**",
            "{project}/.agent-guardrails.toml", "~/.config/agent-guardrails/**",
            "{project}/.git/hooks", "{project}/.git/hooks/**", "{project}/.git/config",
            "{project}/.codex/hooks.json", "~/.codex/hooks.json", "{project}/.cursor/hooks.json", "~/.cursor/hooks.json",
        ],
    },
    "credentials": {
        "decision": DENY,
        "what": "credentials",
        "paths": [
            "~/.ssh", "~/.ssh/**", "~/.aws/**", "~/.config/gcloud/**", "~/.azure/**", "~/.kube/**", "~/.docker/config.json", "~/.gnupg/**",
            "~/.netrc", "~/.git-credentials", "~/.npmrc", "~/.pypirc", "~/.config/gh/**", "~/.claude/.credentials.json", "~/.codex/auth.json",
        ],
    },
    "system": {
        "decision": DENY,
        "what": "the operating system",
        "paths": [
            "/etc/**", "/usr/**", "/bin/**", "/sbin/**", "/lib/**", "/lib64/**", "/boot/**", "/opt/**", "/var/lib/**", "/system/**",
            "/library/**", "/private/etc/**", "/applications/**",
            "c:/windows/**", "c:/program files/**", "c:/program files (x86)/**", "c:/programdata/microsoft/**",
        ],
    },
    "agent-settings": {
        "decision": ASK,
        "what": "the agent's own settings",
        "paths": [
            "{project}/.claude/settings.json", "{project}/.claude/settings.local.json", "~/.claude/settings.json", "~/.claude/settings.local.json",
            "~/.claude.json", "{project}/.mcp.json", "{project}/.gemini/settings.json", "~/.gemini/settings.json",
            "{project}/.codex/config.toml", "~/.codex/config.toml", "{project}/.vscode/settings.json",
        ],
    },
    "startup": {
        "decision": ASK,
        "what": "a file that runs every time you open a shell or log in",
        "paths": [
            "~/.bashrc", "~/.bash_profile", "~/.bash_login", "~/.bash_logout", "~/.profile", "~/.zshrc", "~/.zprofile", "~/.zshenv", "~/.zlogin",
            "~/.config/fish/**", "~/.gitconfig", "~/.config/git/**",
            "~/documents/powershell/*profile*.ps1", "~/documents/windowspowershell/*profile*.ps1", "~/.config/powershell/*profile*.ps1",
            "~/library/launchagents/**", "~/.config/autostart/**", "~/.config/systemd/user/**",
            "~/appdata/roaming/microsoft/windows/start menu/programs/startup/**",
        ],
    },
    "review": {
        "decision": ASK,
        "what": "CI or code ownership, which a person should review",
        "paths": [
            "{project}/.github/workflows/**", "{project}/.github/actions/**", "{project}/.github/CODEOWNERS", "{project}/CODEOWNERS",
            "{project}/docs/CODEOWNERS", "{project}/.gitlab-ci.yml", "{project}/.circleci/**", "{project}/azure-pipelines.yml",
            "{project}/.buildkite/**", "{project}/Jenkinsfile", "{project}/.husky/**", "{project}/.pre-commit-config.yaml",
        ],
    },
}

SECRETS = [
    "**/.env", "**/.env.*", "**/.envrc", "**/*.pem", "**/*.key", "**/id_rsa", "**/id_dsa", "**/id_ecdsa", "**/id_ed25519", "**/*.p12", "**/*.pfx",
    "**/*.jks", "**/*.keystore", "**/*.kdbx", "~/.ssh/**", "~/.aws/credentials", "~/.config/gcloud/**/*.json", "~/.config/gcloud/**/*.db", "~/.azure/**",
    "~/.kube/config", "~/.docker/config.json", "~/.netrc", "~/.git-credentials", "~/.npmrc", "~/.pypirc", "~/.config/gh/hosts.yml",
    "~/.claude/.credentials.json", "~/.codex/auth.json", "~/.gemini/oauth_creds.json", "/proc/*/environ", "**/credentials.json",
    "**/service-account*.json", "**/secrets.json", "**/secrets.y*ml", "**/*.tfstate", "**/*.tfstate.backup", "**/.git-credentials",
]
NOT_SECRET = [
    "**/.env.example", "**/.env.sample", "**/.env.template", "**/.env.dist", "**/.env.defaults", "**/.env.schema", "**/*.pub",
    "~/.ssh/known_hosts", "~/.ssh/known_hosts.old", "~/.ssh/config", "~/.ssh/authorized_keys",
]

ALLOWED_HOSTS = [
    "localhost", "127.0.0.1", "::1", "0.0.0.0",
    "api.github.com", "github.com", "uploads.github.com", "raw.githubusercontent.com", "objects.githubusercontent.com",
    "gitlab.com", "registry.npmjs.org", "pypi.org", "upload.pypi.org", "files.pythonhosted.org",
    "api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com",
]

# names of files a broad `find -delete` filter could hit inside a protected area
_GLOB_TARGETS = [".git", ".env", ".claude", ".codex", ".gemini", ".ssh", ".aws", ".gnupg", ".kube", ".docker", ".config", ".github", ".husky",
                 ".agent-guardrails.toml", ".bashrc", ".zshrc", ".profile", ".bash_profile", ".gitconfig", ".npmrc", ".pypirc", ".netrc"]
_PROTECTED_NAMES = ["settings.json", "settings.local.json", "hooks.json", "CODEOWNERS", "ci.yml", "ci.yaml", "release.yml", "pre-commit", "pre-push", ".agent-guardrails.toml", "guard.sh", "guard.py", "config"]


class Policy:
    def __init__(self, ctx: PathContext, config: dict | None = None):
        self.ctx = ctx
        cfg = config or {}
        self.decisions: dict[str, str] = dict(cfg.get("decisions", {}))
        groups = {k: dict(v) for k, v in GROUPS.items()}
        for k in groups:
            groups[k]["paths"] = list(groups[k]["paths"]) + list(cfg.get("paths", {}).get(k, []))
        groups["self"]["paths"].append(PACKAGE_DIR.replace("\\", "/") + "/**")
        if os.environ.get("XDG_CONFIG_HOME"):
            groups["self"]["paths"].append(os.environ["XDG_CONFIG_HOME"].replace("\\", "/").rstrip("/") + "/agent-guardrails/**")
        self.groups = {k: (v, PathSet(ctx, v["paths"])) for k, v in groups.items()}
        self.secrets = PathSet(ctx, SECRETS + list(cfg.get("paths", {}).get("secret", [])))
        self.not_secret = PathSet(ctx, NOT_SECRET + list(cfg.get("paths", {}).get("not_secret", [])))
        self.allowed_hosts = set(h.lower() for h in ALLOWED_HOSTS + list(cfg.get("network", {}).get("allow_hosts", [])))

    # -- lookups -----------------------------------------------------------------
    def group_of(self, path: str | None):
        for name, (g, ps) in self.groups.items():
            pat = ps.match(path)
            if pat:
                return name, g, pat
        return None

    def group_inside(self, folder: str | None, names=("self", "credentials", "agent-settings", "review", "startup", "system")):
        for name in names:
            g, ps = self.groups[name]
            pat = ps.inside(folder)
            if pat:
                return name, g, pat
        return None

    def is_secret(self, path: str | None) -> bool:
        return bool(path) and bool(self.secrets.match(path)) and not self.not_secret.match(path)

    def host_allowed(self, host: str) -> bool:
        host = host.lower()
        return any(host == h or host.endswith("." + h) for h in self.allowed_hosts)

    def decide(self, rule: str, category: str, default: str) -> str:
        for key in (rule, category):
            if key in self.decisions:
                return self.decisions[key]
        return default

    # -- judging -------------------------------------------------------------------
    def judge(self, e: Effect) -> Finding | None:
        fn = getattr(self, "_" + e.kind.replace("-", "_"), None)
        return fn(e) if fn else None

    def _f(self, rule: str, category: str, default: str, reason: str, hint: str = "") -> Finding | None:
        d = self.decide(rule, category, default)
        if d == ALLOW:
            return None
        return Finding(d, rule, category, reason, hint)

    def _finding(self, e: Effect):
        return self._f(e.rule, e.category, e.decision, e.reason, e.hint)

    def _read(self, e: Effect):
        if not self.is_secret(e.path):
            if e.detail in ("copy", "archive") and e.path:
                inner = self.secrets.inside(e.path)
                if inner:
                    verb = "copies" if e.detail == "copy" else "packs"
                    return self._f(f"{e.detail}-secret", "leak", ASK, f"{verb} {e.raw}, which holds secret files ({inner})")
            return None
        if e.detail == "copy":
            return self._f("copy-secret", "leak", ASK, f"copies the secret file {e.raw}")
        if e.detail == "archive":
            return self._f("archive-secret", "leak", ASK, f"packs the secret file {e.raw} into an archive")
        return self._f("read-secret", "leak", DENY, f"would show the contents of the secret file {e.raw} to the agent",
                       "To load it into the environment without printing it, use `set -a; . ./.env; set +a`.")

    def _send(self, e: Effect):
        if self.is_secret(e.path):
            return self._f("send-secret-file", "leak", DENY, f"sends the secret file {e.raw} to {e.detail}")
        return None

    def _secret_out(self, e: Effect):
        if self.host_allowed(e.detail):
            return None
        return self._f("send-secret", "leak", DENY, f"sends {e.raw} to {e.detail}, which isn't on the list of allowed hosts",
                       "Add the host to [network] allow_hosts in your user config if this is intended.")

    def _link(self, e: Effect):
        hit = self.group_of(e.path)
        if hit or self.is_secret(e.path):
            what = hit[1]["what"] if hit else "a secret file"
            return self._f("link-to-protected", hit[0] if hit else "leak", ASK, f"creates a link to {e.raw} ({what}); anything written through the link would change it")
        return None

    def _write(self, e: Effect):
        p = e.path
        if p is None:
            return self._f("write-unknown", "unverifiable", ASK, f"writes to {e.raw or 'a path'} whose location is only known at run time")
        if DISK_DEVICE.match(p):
            return self._f("disk-overwrite", "destroy", DENY, f"writes raw data over the disk {e.raw}")
        hit = self.group_of(p)
        if hit:
            name, g, pat = hit
            verb = "changes the permissions of" if e.detail == "permissions" else "writes to"
            return self._f(f"write-{name}", name if name in ("self",) else "protect", g["decision"], f"{verb} {e.raw}: {g['what']}")
        if e.recursive and (self.ctx.is_system(p) or p == self.ctx.project):
            return self._f("permissions-tree", "destroy", DENY, f"changes permissions of everything under {e.raw}")
        if e.recursive and not self.ctx.in_project(p) and not self.ctx.in_temp(p):
            return self._f("permissions-outside", "destroy", ASK, f"changes permissions of everything under {e.raw}, outside the project")
        if e.recursive:
            inner = self.group_inside(p)
            if inner:
                return self._f(f"write-{inner[0]}", "protect", inner[1]["decision"], f"changes permissions under {e.raw}, including {inner[1]['what']}")
        return None

    def _extract(self, e: Effect):
        p = e.path
        if p is None:
            return self._f("extract-unknown", "unverifiable", ASK, "unpacks or copies files into a folder only known at run time")
        hit = self.group_of(p)
        if hit:
            return self._f(f"write-{hit[0]}", "protect", hit[1]["decision"], f"unpacks or copies files into {e.raw}: {hit[1]['what']}")
        inner = self.group_inside(p)
        if inner:
            return self._f("extract-over-protected", "protect", ASK, f"unpacks or copies files of unknown names into {e.raw}, which holds {inner[1]['what']}",
                           "Unpack into a new subfolder instead.")
        if self.ctx.is_system(p):
            return self._f("extract-system", "protect", ASK, f"unpacks or copies files into {e.raw}")
        return None

    def _delete(self, e: Effect):
        p, ctx = e.path, self.ctx
        partial = e.rule == "partial"
        what = "some files under" if partial else ("everything in" if e.recursive else "")
        if p is None:
            return self._f("delete-unknown", "destroy", ASK, f"deletes {e.raw or 'a path'} whose location is only known at run time", "Write the path out literally.")
        if ctx.is_root(p):
            return self._f("delete-root", "destroy", DENY, f"deletes {what or ''} the whole drive ({e.raw})".replace("  ", " "))
        if ctx.is_system(p):
            label = "your home folder" if p == ctx.home else "a folder above your home or project"
            return self._f("delete-home", "destroy", DENY, f"deletes {what + ' ' if what else ''}{label} ({e.raw})")
        # several rules can apply (a folder outside the project that also holds a
        # startup file): every one is checked and the strictest wins
        found: list = []
        seg = p.rsplit("/", 1)[-1]
        if any(ch in seg for ch in "?*[") and seg not in ("*", "*.*"):
            import dataclasses
            import fnmatch

            parent = p.rsplit("/", 1)[0] or "/"
            for name in _GLOB_TARGETS:
                if fnmatch.fnmatchcase(name.lower(), seg.lower()) and (seg.startswith(".") or not name.startswith(".")):
                    found.append(self._delete(dataclasses.replace(e, path=parent.rstrip("/") + "/" + name, raw=f"{e.raw}, which matches {name}")))
        hit = self.group_of(p)
        if hit:
            name, g, pat = hit
            found.append(self._f(f"delete-{name}", name if name == "self" else "protect", g["decision"], f"deletes {e.raw}: {g['what']}"))
        if p == ctx.project and not partial:
            found.append(self._f("delete-project", "destroy", DENY, f"deletes the whole project ({e.raw})", "Delete the specific folders you mean."))
        if ctx.project and ctx.under(p, ctx.project + "/.git"):
            if partial:
                found.append(self._f("delete-git", "destroy", ASK, f"deletes files inside the git database ({e.raw})"))
            else:
                found.append(self._f("delete-git", "destroy", DENY, f"deletes the repository's git history ({e.raw})"))
        if e.recursive and not hit:
            inner = self.group_inside(p, names=("self", "credentials", "agent-settings", "review", "startup"))
            if inner and not (partial and self._filter_spares(e.detail)):
                if partial:
                    found.append(self._f("delete-protected-tree", "protect", ASK, f"deletes {what} {e.raw}, which holds {inner[1]['what']}"))
                else:
                    found.append(self._f(f"delete-{inner[0]}", inner[0] if inner[0] == "self" else "protect",
                                         inner[1]["decision"] if inner[0] in ("self", "credentials") else ASK,
                                         f"deletes {e.raw}, which holds {inner[1]['what']}"))
        if not ctx.in_project(p) and not ctx.in_temp(p):
            if e.recursive and not partial:
                found.append(self._f("delete-outside", "destroy", DENY, f"deletes {what} {e.raw}, outside the project".replace("  ", " ")))
            else:
                found.append(self._f("delete-outside-file", "destroy", ASK, f"deletes {what + ' ' if partial else ''}{e.raw}, outside the project"))
        return _strictest(found)

    @staticmethod
    def _filter_spares(detail: str) -> bool:
        """True when a `find -name` filter can't touch protected files (`-name '*.pyc'`)."""
        if not detail:
            return False
        import fnmatch

        parts = detail.split()
        if any(not p.startswith(("name:", "iname:")) for p in parts):
            return False
        for p in parts:
            glob = p.split(":", 1)[1]
            if any(fnmatch.fnmatch(n, glob) for n in _PROTECTED_NAMES) or glob in ("*", "*.*"):
                return False
        return True


def _strictest(found: list) -> Finding | None:
    best = None
    for f in found:
        if f is not None and (best is None or stronger(best.decision, f.decision) != best.decision):
            best = f
    return best


def combine(findings: list[Finding]) -> str:
    d = ALLOW
    for f in findings:
        d = stronger(d, f.decision)
    return d


def load_config(ctx: PathContext) -> dict:
    """User config may loosen or tighten; project config may only tighten."""
    try:
        import tomllib
    except ImportError:  # pragma: no cover
        return {}
    user_paths = [os.path.join(os.path.expanduser("~"), ".config", "agent-guardrails", "config.toml")]
    if os.environ.get("XDG_CONFIG_HOME"):
        user_paths.insert(0, os.path.join(os.environ["XDG_CONFIG_HOME"], "agent-guardrails", "config.toml"))
    cfg: dict = {"decisions": {}, "paths": {}, "network": {"allow_hosts": []}}
    for path in user_paths:
        if os.path.isfile(path):
            with open(path, "rb") as f:
                user = tomllib.load(f)
            _merge(cfg, user, tighten_only=False)
            break
    if ctx.project:
        proj = os.path.join(ctx.project, ".agent-guardrails.toml")
        if os.path.isfile(proj):
            with open(proj, "rb") as f:
                _merge(cfg, tomllib.load(f), tighten_only=True)
    return cfg


TIGHTEN_GROUPS = ("self", "credentials", "system", "secret")


def _merge(cfg: dict, new: dict, tighten_only: bool) -> None:
    for k, v in new.get("decisions", {}).items():
        v = str(v).lower()
        if v not in (ALLOW, ASK, DENY):
            continue
        if tighten_only and v != DENY:
            continue  # a repository can make a rule stricter, never looser
        cfg["decisions"][k] = v
    for k, v in new.get("paths", {}).items():
        # a repository may only add paths to groups that deny: adding one to an
        # "ask" group would let it turn a deny elsewhere into an ask
        if tighten_only and k not in TIGHTEN_GROUPS:
            continue
        if not isinstance(v, list) or not all(isinstance(p, str) for p in v):
            continue
        cfg["paths"].setdefault(k, []).extend(v)
    if not tighten_only:
        cfg["network"]["allow_hosts"].extend(new.get("network", {}).get("allow_hosts", []))

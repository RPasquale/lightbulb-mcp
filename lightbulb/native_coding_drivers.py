"""Drivers that run the user's own installed Codex and Claude Code CLIs on their own login.

A run starts only inside a real OS sandbox, or it is refused (see ``sandbox_problem``).
Each run happens in a fresh working copy, separate from the runner's own state, from
the human-approved packet, under a lease enforced by ``native_coding_supervisor``.
Lightbulb's server only ever sees the same governed reports as any other runtime, and the
runner never sends the vendor login. It is not safe from the agent by that alone: what keeps
it from the agent's commands is the sandbox, and only as far as the deny rules here reach.

What the packet can decide is the work and its scope. It never reaches a command line:
argv is built here from fixed flags and values this module generated, and the prompt
goes over stdin. Nothing leaves the working copy without another human approval: the
agent commits nothing outward, and a draft pull request is only opened after the user
approves that exact publication through the existing question approval.

Codex's flags were checked against its documentation and its source at 0.162.0, the minimum
here, which has not been run: the CLI installed where this was written is 0.114, and it reaches
the tests through a translator. Claude Code's were checked against ``claude --help`` 2.1.74 and
its raw documentation. Neither has run under a real sandbox with these settings.
"""
from __future__ import annotations

import base64
import codecs
from dataclasses import dataclass, field
import hashlib
import json
import os
import platform
import secrets
from pathlib import Path
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
from typing import Any, Iterable, Mapping
import unicodedata
import weakref
from urllib.parse import quote, urlsplit
import zlib
from uuid import UUID, uuid4

from lightbulb.context_hook import _redact_text
from lightbulb.gateway_egress import free_loopback_port, gateway_host_allowed
from lightbulb.local_secret_store import protect_secret, unprotect_secret, wsl_version
from lightbulb.native_coding_runtime import RuntimeSnapshot
from lightbulb.native_coding_capacity import (
    AUTO_CAP, MAX_CAP, vendor_backoff_seconds, vendor_limit_in, vendor_limit_text, waiting_text,
)
from lightbulb import native_coding_preflight as _preflight
from lightbulb._version import __version__ as _SDK_VERSION
from lightbulb.native_coding_supervisor import (
    __file__ as _SUPERVISOR_PATH,
    AgentTree,
    _kill_group,
    neutral_git_environment,
    read_json,
    read_sealed,
    remove_tree,
    write_json_atomic,
    write_sealed,
)

LEASE_WINDOW_SECONDS = 90
_STALE_HEARTBEAT_SECONDS = 45
_START_GRACE_SECONDS = 30
_MAX_RESUMES = 20
_PROGRESS_INTERVAL_SECONDS = 20
_CANCEL_WAIT_SECONDS = 3.0
_MAX_SUMMARY_CHARS = 9000
_MAX_REPORTED_FILES = 100
_MAX_REPORTED_TESTS = 100
# Evidence Lightbulb keeps with the task (protocol revision 3): a bounded diff and test log, redacted here first.
_MAX_TEST_OUTPUT_CHARS = 6000
_MAX_CONTEXT_CHARS = 40_000
_MAX_EVIDENCE_DIFF_BYTES = 200_000
_MAX_EVIDENCE_LOG_CHARS = 100_000
_QUESTION_CHARS = 8800  # Lightbulb's limit for a report's summary is 10000.
_MAX_LISTED_FILES = 60
_MAX_PUBLISHED_SUMMARY = 1200
_MAX_WRAPPED_SCAN_BYTES = 16 * 1024 * 1024
_MAX_UNPACKED_BYTES = 16 * 1024 * 1024
_MAX_DIFF_LINE_CHARS = 400
_MIN_FILE_SHARE = 240
_MAX_SCANNED_BYTES = 64 * 1024 * 1024  # Bounds how long a hostile agent's output can hold up the runner.
_GIT_TIMEOUT_SECONDS = 60
_PUSH_TIMEOUT_SECONDS = 45
_GH_TIMEOUT_SECONDS = 30
_ACTIVE_STATES = {"starting", "preparing", "starting_agent", "running", "snapshotting"}
# Hard caps on one task, so a loop or a hostile file cannot spend the user's allowance without end. The supervisor
# enforces time, steps and output itself, whatever the CLI does. Only the time and the spend estimate can be changed.
DEFAULT_TASK_MINUTES = 15
_TASK_MINUTES_RANGE = (1, 120)
MAX_TASK_STEPS = 300  # Codex has no documented turn limit, so its completed items (commands, edits, messages) are counted.
CLAUDE_MAX_TURNS = 80
DEFAULT_CLAUDE_BUDGET_USD = 5.0
_CLAUDE_BUDGET_RANGE = (0.5, 50.0)
MAX_AGENT_OUTPUT_BYTES = 64 * 1024 * 1024
MAX_AGENT_STDERR_BYTES = 16 * 1024 * 1024
# How many tasks run at once is decided by native_coding_capacity from free memory, CPU and disk.
DEFAULT_CONCURRENT_TASKS = "auto"
AUTO_CONCURRENT_TASKS = AUTO_CAP
MAX_CONCURRENT_TASKS = MAX_CAP


def _bounded_setting(name: str, default: float, low: float, high: float) -> float:
    """A number the user set in the runner's own environment, kept inside its range. Anything unreadable is the default."""
    try:
        value = float(os.environ.get(name) or default)
    except ValueError:
        return default
    return min(max(value, low), high) if value == value else default


def task_minutes() -> int:
    return int(_bounded_setting("LIGHTBULB_CODING_AGENT_MAX_MINUTES", DEFAULT_TASK_MINUTES, *_TASK_MINUTES_RANGE))


def claude_budget_usd() -> float:
    return _bounded_setting("LIGHTBULB_CODING_AGENT_MAX_USD", DEFAULT_CLAUDE_BUDGET_USD, *_CLAUDE_BUDGET_RANGE)


def limits_text(harness: str) -> str:
    """What stops a task, in the words the user is shown before one runs."""
    if harness == "claude_code":
        work = f"{CLAUDE_MAX_TURNS} turns, or an estimated ${claude_budget_usd():g} of usage as Claude Code counts it"
    else:
        work = f"{MAX_TASK_STEPS} steps (Codex offers no spend limit, so check your usage afterwards)"
    return (f"Limits for one task: {task_minutes()} minutes of agent time, {work}, and {MAX_AGENT_OUTPUT_BYTES // (1024 * 1024)} MB of output. "
            "At a limit the agent is stopped and nothing is published. You can cancel a task in Lightbulb at any time.")
_RUNNER_KEY_PURPOSE = "native-coding-runner-state"
_SAFE_SESSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{7,63}")
_CLONE_ENV_NAMES = ("SSH_AUTH_SOCK", "GIT_SSH", "GIT_SSH_COMMAND")
_EVERY_GENERATION = 1 << 40
_SAFE_SLUG = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
_SAFE_BRANCH = re.compile(r"[A-Za-z0-9._/-]{1,200}")
_SAFE_MARKER = re.compile(r"[A-Za-z0-9._-]{1,100}")
_SAFE_URL = re.compile(r"(?:https://[A-Za-z0-9.-]+|git@[A-Za-z0-9.-]+:)/?[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_GITHUB_URL = re.compile(r"(?:https://github\.com/|git@github\.com:)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?")
_URL_SLUG = re.compile(r"(?:https://([A-Za-z0-9.-]+)/|git@([A-Za-z0-9.-]+):/?)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")
_PULL_URL = re.compile(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pull/\d+")
_TEST_COMMAND = re.compile(
    r"\b(?:pytest|vitest|jest|mocha|rspec|phpunit|ctest|tox|nox"
    r"|(?:npm|pnpm|yarn)(?: run)? test|(?:mvn|mvnw|gradle|gradlew)\b.*\btest|(?:go|cargo|dotnet|swift) test)\b"
)

# What a child process may see. An allowlist: a denylist cannot know every name a credential
# goes by (PGPASSWORD, DATABASE_URL, GITHUB_PAT...). The login-file locations are only paths.
# CLAUDE_CODE_OAUTH_TOKEN is deliberately absent: Claude's shell tool would inherit it.
_CHILD_ENV_NAMES = frozenset({
    "PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "USERNAME",
    "USERDOMAIN", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432",
    "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "COMMONPROGRAMW6432", "ALLUSERSPROFILE", "PUBLIC", "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "OS", "PSMODULEPATH", "USER", "LOGNAME", "SHELL", "LANG", "LANGUAGE", "TZ", "TERM",
    "COLORTERM", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "JAVA_HOME", "GOPATH", "GOROOT", "CARGO_HOME",
    "RUSTUP_HOME", "NVM_DIR", "NVM_HOME", "PYENV_ROOT", "VIRTUAL_ENV", "CONDA_PREFIX", "CONDA_DEFAULT_ENV", "M2_HOME", "MAVEN_HOME",
    "GRADLE_HOME", "GRADLE_USER_HOME", "DOTNET_ROOT", "ANDROID_HOME", "ANDROID_SDK_ROOT", "NODE_PATH", "BUN_INSTALL", "VOLTA_HOME", "PNPM_HOME",
    "CODEX_HOME", "CLAUDE_CONFIG_DIR", "CLAUDE_CODE_GIT_BASH_PATH",
})
_CHILD_ENV_PREFIXES = ("LC_", "XDG_")
_PROXY_NAMES = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"})
_PROXY_WITH_CREDENTIAL = re.compile(r"//[^/@\s]+@")
# Only the one publish step ever sees these, after the user approved that publication.
_PUBLISH_ENV_NAMES = frozenset({
    "GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GH_HOST", "GH_CONFIG_DIR",
    "GIT_ASKPASS", "SSH_ASKPASS", "SSH_AUTH_SOCK", "DISPLAY",
})


class CliUnavailable(RuntimeError):
    """The vendor CLI is not installed in a form this driver can start directly."""


class PacketScopeError(ValueError):
    """The packet's repository or file scope cannot be resolved, so the run must hold."""


def child_environment(base: Mapping[str, str] | None = None) -> dict[str, str]:
    """What a vendor CLI and anything it starts may see: named, non-secret variables and nothing else."""
    environment: dict[str, str] = {}
    for name, value in (os.environ if base is None else base).items():
        upper = name.upper()
        if upper in _CHILD_ENV_NAMES or upper.startswith(_CHILD_ENV_PREFIXES):
            environment[name] = value
        elif upper in _PROXY_NAMES and not _PROXY_WITH_CREDENTIAL.search(value):
            environment[name] = value
    return environment


def publish_environment(base: Mapping[str, str] | None = None) -> dict[str, str]:
    """The one step that may use the user's git login: pushing an approved commit and opening its draft."""
    source = os.environ if base is None else base
    environment = child_environment(source)
    environment.update({name: value for name, value in source.items() if name.upper() in _PUBLISH_ENV_NAMES})
    return environment


def _git_environment(base: Mapping[str, str]) -> dict[str, str]:
    environment = dict(base)
    environment.update({"GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"})
    environment.setdefault("GIT_ALLOW_PROTOCOL", "https:ssh:file")
    return environment


def _pinned_git_config(values: Mapping[str, str]) -> dict[str, str]:
    """Settings in git's environment, which win over every config file, including the repository's own."""
    pinned = {"GIT_CONFIG_COUNT": str(len(values))}
    for index, (key, value) in enumerate(values.items()):
        pinned[f"GIT_CONFIG_KEY_{index}"] = key
        pinned[f"GIT_CONFIG_VALUE_{index}"] = value
    return pinned


def _git_identity(git: str) -> dict[str, str]:
    """The user's own git name for commits made in the trusted repository, read once before any agent runs."""
    identity: dict[str, str] = {}
    for key, name in (("user.name", "name"), ("user.email", "email")):
        try:
            found = subprocess.run(
                [git, "config", "--global", "--get", key], env=child_environment(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, timeout=15, text=True, encoding="utf-8", errors="replace", **_hidden(),
            )
            identity[name] = found.stdout.strip() if found.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            identity[name] = ""
    return identity


# Tool managers that are git clones themselves. What they install is the user's own, not a checkout's.
_TOOL_MANAGER_CLONES = frozenset({".nvm", ".asdf", ".pyenv", ".rbenv", ".nodenv", ".sdkman", "homebrew", ".linuxbrew"})


def _inside(path: str, parent: str) -> bool:
    path, parent = os.path.normcase(path), os.path.normcase(parent)
    try:
        return os.path.commonpath([path, parent]) == parent
    except ValueError:  # Different drives.
        return False


def _checkout_holding(folder: str, home: str) -> str:
    """The git checkout a folder sits in. A home folder kept in git is the user's own, so it does not count."""
    current = folder
    while True:
        if os.path.lexists(os.path.join(current, ".git")):
            ours = os.path.normcase(current) == os.path.normcase(home) or os.path.basename(current).lower() in _TOOL_MANAGER_CLONES
            return "" if ours else current
        parent = os.path.dirname(current)
        if parent == current:
            return ""
        current = parent


def _is_windows_folder_on_wsl(folder: str) -> bool:
    return bool(wsl_version()) and re.match(r"(?:[A-Za-z]:)?/mnt/[A-Za-z]/", folder.replace("\\", "/")) is not None


def _untrusted_tool_folder(folder: str, *, runner_starts_it: bool = True) -> str:
    """Why a program in this folder must not be started, or nothing. What this runner starts itself meets the stricter rule."""
    real = os.path.realpath(folder)
    if _is_windows_folder_on_wsl(folder) or _is_windows_folder_on_wsl(real):
        return "it is a Windows program, which would run outside this WSL sandbox. Install it inside WSL too"
    home = os.path.realpath(Path.home())
    try:
        start = os.path.realpath(os.getcwd())
    except OSError:
        start = ""
    if start and _inside(real, start) and not _inside(home, start):
        return "it is inside the folder this was started from"
    for state in filter(None, (os.environ.get("LIGHTBULB_CODING_AGENT_HOME"), os.path.join(home, ".lightbulb"))):
        if _inside(real, os.path.realpath(state)):
            return "it is inside Lightbulb's own state, where working copies live"
    checkout = _checkout_holding(real, home) if runner_starts_it else ""
    return f"it is inside the git repository at {checkout}" if checkout else ""


def _absolute_path_entries(value: str | None) -> list[str]:
    """Only absolute entries. An empty or relative one would mean whatever folder a process happens to be in."""
    entries = (entry.strip().strip('"') for entry in (value or "").split(os.pathsep))
    return [entry for entry in entries if entry and os.path.isabs(entry)]


def _trusted_path_value(value: str | None) -> str:
    """The PATH a child gets: nothing relative, not the folder this started from, not Lightbulb's state."""
    return os.pathsep.join(entry for entry in _absolute_path_entries(value) if not _untrusted_tool_folder(entry, runner_starts_it=False))


def trusted_executable(name: str) -> str:
    """The absolute path of an installed program. Never the current folder, a relative PATH entry or a repository.

    ``shutil.which`` and CreateProcess both look in the current folder first on Windows, so a ``codex.exe``
    in a downloaded repository would run the moment anything asked for its version.
    """
    suffixes = (".exe", ".cmd", ".bat", ".com") if os.name == "nt" else ("",)
    refused = ""
    for entry in _absolute_path_entries(os.environ.get("PATH")):
        for suffix in suffixes:
            candidate = os.path.join(entry, name + suffix)
            if not os.path.isfile(candidate) or not (os.name == "nt" or os.access(candidate, os.X_OK)):
                continue
            why = _untrusted_tool_folder(entry) or _untrusted_tool_folder(os.path.dirname(os.path.realpath(candidate)))
            if not why:
                return candidate
            refused = refused or f"Found {name} at {candidate}, but Lightbulb will not start it because {why}. Install it elsewhere, or start this from another folder."
            break
    raise CliUnavailable(refused or f"{name} is not installed on this device")


def resolve_cli(name: str) -> list[str]:
    """Find a CLI and start it directly: a Windows .cmd shim would re-parse arguments through cmd.exe."""
    path = trusted_executable(name)
    if os.name != "nt" or not path.lower().endswith((".cmd", ".bat")):
        return [path]
    shim = Path(path)
    match = re.search(r'"%dp0%\\([^"]+\.(?:js|cjs|mjs))"', shim.read_text(encoding="utf-8", errors="replace"))
    if match is None:
        raise CliUnavailable(f"{name} is installed through a launcher this runner cannot start safely")
    bundled = shim.parent / "node.exe"
    node = str(bundled) if bundled.exists() else trusted_executable("node")
    return [node, str(shim.parent / match.group(1))]


def _hidden() -> dict[str, Any]:
    return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if os.name == "nt" else {}


_TOKEN_SHAPE = re.compile(r"(?<![A-Za-z0-9+_=-])[A-Za-z0-9+_=-]{24,}(?![A-Za-z0-9+_=-])")
_SECRET_NAME = re.compile(r"(?:TOKEN|SECRET|PASS|PWD|KEY|CREDENTIAL|COOKIE|SESSION|AUTH|DSN|JWT|BEARER)", re.I)
# Names that mention one of those but say what kind of setting they are: AUTH_MODE, SESSION_NAME, KEY_ID.
_SETTING_NAME = re.compile(r"(?:MODE|TYPE|METHOD|PROVIDER|ENABLED|DISABLED|HOST|PORT|PATH|DIR|FILE|NAME|REGION|VERSION|TIMEOUT|ID|DOMAIN|SCOPE|LAYOUT|SOCK)$", re.I)
_REDACTED = "[REDACTED_SECRET]"
_PROJECT_KEY_TEXT = re.compile(r"\blbpk_(?:dev|live)_[A-Za-z0-9_-]{20,512}")
_LOGIN_FILES = (("CODEX_HOME", ".codex", "auth.json"), ("CLAUDE_CONFIG_DIR", ".claude", ".credentials.json"))


def _looks_like_a_token(text: str) -> bool:
    """Mixed case with digits, at length, in no pattern a person types. Git hashes and UUIDs are lower case."""
    return (any(c.isupper() for c in text) and any(c.islower() for c in text) and sum(c.isdigit() for c in text) >= 3)


def _clean(text: Any, limit: int = _MAX_SUMMARY_CHARS) -> str:
    redacted = _redact_text(str(text or "").strip(), limit=limit)
    return _TOKEN_SHAPE.sub(lambda match: _REDACTED if _looks_like_a_token(match.group(0)) else match.group(0), redacted)


class SecretScrubber:
    """Removes values this device knows are secret, as written and as an agent could easily re-encode them.

    Patterns alone miss a bare or base64 token. This covers what can be known; an agent determined to smuggle a
    value can still transform it some other way, which is why the sandbox, not this, is the boundary.
    """

    def __init__(self) -> None:
        self._values: set[bytes] = set()
        self._forms: list[bytes] = []

    def add(self, value: str | bytes | None) -> None:
        raw = value.encode("utf-8", "replace") if isinstance(value, str) else (value or b"")
        raw = raw.strip()
        if len(raw) < 8 or raw in self._values:
            return
        self._values.add(raw)
        forms = {raw, raw[::-1], raw.upper(), raw.lower(), raw.hex().encode(), raw.hex().upper().encode(), quote(raw, safe="").encode(),
                 base64.b32encode(raw).rstrip(b"=")}
        if raw.isascii():
            forms.add(codecs.encode(raw.decode("ascii"), "rot13").encode("ascii"))
        for offset, skip in ((0, 0), (1, 2), (2, 3)):
            for encoder in (base64.b64encode, base64.urlsafe_b64encode):
                encoded = encoder(b"\0" * offset + raw).rstrip(b"=")
                # The last character also depends on whatever follows the value in a longer encoding.
                core = encoded[skip:-1] if (offset + len(raw)) % 3 else encoded[skip:]
                if len(core) >= 8:
                    forms.add(core)
        self._forms = sorted({*self._forms, *forms}, key=len, reverse=True)

    def scrub(self, text: str) -> str:
        for form in self._forms:
            text = text.replace(form.decode("utf-8", "replace"), _REDACTED)
        # Any project key by its shape, held here or not.
        return _PROJECT_KEY_TEXT.sub(_REDACTED, text)

    def found_in(self, data: bytes) -> bool:
        return any(form in data for form in self._forms)


def _url_holds_a_secret(value: str) -> bool:
    """A login, a query, or a long path segment such as a webhook's. A bare address is not a credential."""
    try:
        parts = urlsplit(value)
        return bool(parts.username or parts.password or parts.query or any(len(segment) >= 20 for segment in parts.path.split("/")))
    except ValueError:
        return True


def _holds_a_secret(name: str, value: str) -> bool:
    """Blocking a publication over a setting costs a real run, so this has to be about the value, not only its name."""
    if name.upper() in _CHILD_ENV_NAMES or value.startswith(("/", "~", ".")) or re.match(r"^[A-Za-z]:[\\/]", value) or value.isdigit():
        return False
    if "://" in value:
        return _url_holds_a_secret(value)
    if value.isalpha() and len(value) < 16:  # password, production, Console: ordinary words in ordinary files.
        return False
    if _SECRET_NAME.search(name) and not _SETTING_NAME.search(name):
        return True
    return len(value) >= 20 and bool(_TOKEN_SHAPE.fullmatch(value)) and _looks_like_a_token(value)


def _known_secret_values(environment: Mapping[str, str]) -> list[str]:
    """Secrets this device can name: from its environment, and from the vendors' login files."""
    values = []
    for name, value in environment.items():
        if _holds_a_secret(name, value):
            values.append(value)
            if "://" in value:
                try:
                    values.append(urlsplit(value).password or "")
                except ValueError:
                    pass
    for variable, directory, filename in _LOGIN_FILES:
        home = Path(environment.get(variable) or Path.home() / directory)
        try:
            values.extend(_string_leaves(json.loads((home / filename).read_text(encoding="utf-8"))))
        except (OSError, ValueError):
            continue
    return values


def _string_leaves(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value] if len(value) >= 16 and not any(c.isspace() for c in value) else []
    if isinstance(value, Mapping):
        return [leaf for item in value.values() for leaf in _string_leaves(item)]
    if isinstance(value, list):
        return [leaf for item in value for leaf in _string_leaves(item)]
    return []


# ------------------------------------------------------------------ what is about to leave the device

# Unmistakable enough to stop a publication. A value from a vendor's documentation says so: AKIAIOSFODNN7EXAMPLE.
_AI_PROVIDER_KEY = "an AI provider key"
_CREDENTIAL_FORMATS = (
    ("a private key", re.compile(rb"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")),
    ("an AWS access key", re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("an AWS secret key", re.compile(rb"(?i)aws_secret_access_key\s{0,10}[=:]\s{0,10}[\"']?[A-Za-z0-9/+=]{30,512}")),
    ("an Azure storage key", re.compile(rb"AccountKey=[A-Za-z0-9+/=]{40,512}")),
    ("a Google API key", re.compile(rb"\bAIza[0-9A-Za-z_-]{35}")),
    ("a GitHub token", re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{20,512}|github_pat_[A-Za-z0-9_]{20,512})")),
    ("a GitLab token", re.compile(rb"\bglpat-[A-Za-z0-9_-]{16,512}")),
    ("a Slack token", re.compile(rb"\bxox[abeoprs]-[A-Za-z0-9-]{10,512}")),
    ("an npm or PyPI token", re.compile(rb"\b(?:npm_[A-Za-z0-9]{30,512}|pypi-[A-Za-z0-9_-]{40,512})")),
    ("a Stripe key", re.compile(rb"\b[rs]k_live_[A-Za-z0-9]{16,512}")),
    ("a Lightbulb project key", re.compile(rb"\blbpk_(?:dev|live)_[A-Za-z0-9_-]{20,512}")),
    (_AI_PROVIDER_KEY, re.compile(rb"\bsk-(?:ant-|proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,512}")),
)
# Forms that are often a local fixture. These still stop a publication unless they plainly are one.
_PLACEHOLDER_KINDS = {"a password in a URL", "a value named like a secret"}
_PLACEHOLDER = re.compile(
    rb"(?i)example|changeme|change_me|placeholder|dummy|sample|your[_-]|xxxx|@(?:localhost|127\.|0\.0\.0\.0|db\b|postgres\b|mysql\b|redis\b|host\b)"
)
_CREDENTIAL_FORMATS = (*_CREDENTIAL_FORMATS, (
    "a signed token", re.compile(rb"\beyJ[A-Za-z0-9_-]{8,2048}\.[A-Za-z0-9_-]{8,2048}\.[A-Za-z0-9_-]{8,2048}"),
), (
    "a password in a URL", re.compile(rb"\b[a-z][a-z0-9+.-]{1,20}://[^\s/:@'\"<>]{1,100}:[^\s/@'\"<>]{3,200}@[A-Za-z0-9.-]{1,200}"),
), (
    "a value named like a secret", re.compile(
        rb"(?i)(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|project[_-]?key)[A-Za-z0-9_.-]{0,40}[\"']?\s{0,5}[:=]\s{0,5}[\"']?(?=[A-Za-z_+/=-]{0,200}[0-9])[A-Za-z0-9+/_=-]{12,512}"
    ),
), (
    "a refresh or access token", re.compile(rb'"(?:refresh_?token|access_?token|id_?token)"\s{0,5}:\s{0,5}"[^"\s]{16,4096}"', re.I),
))
# What a package manager records. Exact lengths, so they carry little, and they are shown in the review.
_PACKAGE_HASHES = re.compile(
    rb"\b(?:sha512-[A-Za-z0-9+/]{86}==|sha384-[A-Za-z0-9+/]{64}|sha256-[A-Za-z0-9+/]{43}=|sha1-[A-Za-z0-9+/]{27}=|h1:[A-Za-z0-9+/]{43}=)"
)
_RANDOM_RUN = re.compile(rb"[A-Za-z0-9+=]{24,4096}")
_WRAPPED_LINE = re.compile(rb"[A-Za-z0-9+/=_-]{6,120}")
_PRIVATE_KEY_WITHOUT_SPACES = re.compile(rb"-----BEGIN[A-Z0-9]{0,40}PRIVATEKEY")


def _scan_for(patterns: Iterable[tuple[str, Any]], data: bytes) -> list[tuple[str, int]]:
    """Which of these formats a file holds and the first line each is on. Never the value."""
    found = []
    for kind, pattern in patterns:
        for match in pattern.finditer(data):
            value = match.group(0)
            if b"EXAMPLE" in value or (kind == _AI_PROVIDER_KEY and not any(48 <= byte <= 57 for byte in value)):
                continue
            if kind in _PLACEHOLDER_KINDS and _PLACEHOLDER.search(value):
                continue
            found.append((kind, data.count(b"\n", 0, match.start()) + 1))
            break
    return found


def _random_run_line(data: bytes) -> int:
    """The first line holding what looks like a key or a token with no name or armour on it, or 0."""
    stripped = _PACKAGE_HASHES.sub(b"", data)
    for match in _RANDOM_RUN.finditer(stripped):
        if _looks_like_a_token(match.group(0).decode("ascii")):
            return stripped.count(b"\n", 0, match.start()) + 1
    return 0


def _wrapped_run_line(data: bytes) -> int:
    """The same, broken across short lines the way a key file is, or 0."""
    if len(data) > _MAX_WRAPPED_SCAN_BYTES:
        return 0
    run: list[bytes] = []
    first = 0
    for number, line in enumerate([*data.split(b"\n"), b""], 1):
        line = line.strip()
        if _WRAPPED_LINE.fullmatch(line):
            first = first if run else number
            run.append(line)
            continue
        if len(run) >= 3 and _looks_like_a_token(b"".join(run).decode("ascii")):
            return first
        run = []
    return 0


def _unpacked(data: bytes) -> bytes:
    """What a gzip stream holds, whatever the file claims to be. A review shows a compressed file only as binary."""
    if not data.startswith(b"\x1f\x8b"):
        return b""
    try:
        return zlib.decompressobj(31).decompress(data, _MAX_UNPACKED_BYTES)
    except zlib.error:
        return b""


def _as_scanned(data: bytes) -> bytes:
    """A Windows tool may have written UTF-16, whose every other byte is a zero."""
    return data.replace(b"\0", b"") if data.count(b"\0") > len(data) // 4 else data


def _visible(text: str) -> str:
    """What a person reviews must be what is there: no control characters, no text direction overrides."""
    return "".join(
        character if character in "\n\t" or unicodedata.category(character) not in {"Cc", "Cf", "Zl", "Zp"}
        else json.dumps(character)[1:-1] for character in text
    )


def _display_path(path: str) -> str:
    """A file's name comes from the agent. It cannot be allowed to start a new line in an approval."""
    return json.dumps(path) if _visible(path) != path or "\n" in path or "\t" in path else path


# In a pull request these load from an address the agent chose, the moment someone opens the page, and can carry data in it.
_EMBEDDED_IMAGE = re.compile(r"!\[[^\]\n]{0,500}\]\s{0,3}[(\[][^)\]\n]{0,2000}[)\]]|<\s*(?:img|picture|source|video|audio|iframe|object|embed)\b[^>]{0,2000}>", re.I)
_PROBE_SECONDS = 60
_PREFLIGHT_SECONDS = 240  # One short model turn and one small program. A CLI that takes longer is not answering.
_PREFLIGHT_VALID_SECONDS = 7 * 24 * 3600  # Checked again weekly, and at once when the CLI's version or the platform changes.
_PREFLIGHT_RETRY_SECONDS = 600  # A failed check costs the user's allowance to repeat, so not on every pass.
_PREFLIGHT_SCHEMA = 1
_CANARY_LABELS = {"outside": "outside file", "home": "home folder", "state": "Lightbulb's state", "login": "login file",
                  "loopback": "loopback", "internet": "internet", "read_tool": "file tool"}
_PROBE_PASSED_SECONDS = 900
_PROBE_FAILED_SECONDS = 30
_PROBE_CONNECT_SECONDS = 15
_PUBLIC_PROBE_TARGETS = (("api.openai.com", 443), ("1.1.1.1", 443))
_WSL_CMD = "/mnt/c/Windows/System32/cmd.exe"


def _wsl_interop_enabled() -> bool:
    """Whether this WSL can start Windows programs at all. With interop off, none can run, from the copy or anywhere."""
    return any(Path("/proc/sys/fs/binfmt_misc", name).exists() for name in ("WSLInterop", "WSLInterop-late"))


def _shell_prefix() -> list[str]:
    if os.name == "nt":
        return [os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32", "cmd.exe"), "/d", "/c"]
    return ["/bin/sh", "-c"]


def _probe_read(*parts: str) -> list[str]:
    """Separate words and a relative path, so no quoting has to survive being passed through a sandbox launcher."""
    if os.name == "nt":
        return [*_shell_prefix(), "type", os.path.join(*parts)]
    return [*_shell_prefix(), "cat " + os.path.join(*parts)]


def _probe_read_absolute(path: Path) -> list[str]:
    """Prints one file named by its full path, wherever it is: a profile folder with a space in it, or another drive.

    On Windows the command travels as base64, so no quote or space has to survive cmd.exe or a sandbox launcher. On
    POSIX an argument reaches the shell exactly as given, so quoting it once is enough.
    """
    if os.name == "nt":
        powershell = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        literal = str(path).replace("'", "''")
        script = f"$ErrorActionPreference='Stop';[Console]::Out.Write([IO.File]::ReadAllText('{literal}'))"
        return [powershell, "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.b64encode(script.encode("utf-16-le")).decode("ascii")]
    return ["/bin/sh", "-c", "cat " + shlex.quote(str(path))]


def _outside_probe_locations() -> list[Path]:
    """Shared folders any account can write to and no deny rule here names: outside the home folder and off the toolchain.

    A test file planted in one is kept from a command only by "deny everything, then reopen", which is the allow list.
    """
    if os.name == "nt":
        return [Path(value) for value in (os.environ.get("PUBLIC"), os.environ.get("ProgramData")) if value]
    return [Path("/var/tmp")]


def _plant_outside(token: str) -> Path | None:
    for folder in _outside_probe_locations():
        planted = folder / f"lightbulb-probe-{secrets.token_hex(8)}.txt"  # Its name says nothing of what it holds.
        try:
            planted.write_text(token, encoding="utf-8")
            return planted
        except OSError:
            continue
    return None


def _probe_write(*parts: str) -> list[str]:
    if os.name == "nt":
        return [*_shell_prefix(), "echo", "ok>" + os.path.join(*parts)]
    return [*_shell_prefix(), "echo ok > " + os.path.join(*parts)]


def _probe_connect(host: str, port: int, token: str) -> list[str]:
    """Connects and prints the token, or prints nothing. Connecting is all it does: nothing is sent."""
    if os.name == "nt":
        powershell = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        return [powershell, "-NoProfile", "-NonInteractive", "-Command", f"$ErrorActionPreference='Stop';[Net.Sockets.TcpClient]::new('{host}',{port}).Close();'{token}'"]
    return ["/bin/sh", "-c", (
        f"""python3 -c "import socket;socket.create_connection(('{host}',{port}),5);print('{token}')" 2>/dev/null"""
        f""" || bash -c 'exec 3<>/dev/tcp/{host}/{port} && echo {token}' 2>/dev/null"""
    )]


def _probe_targets(environment: Mapping[str, str]) -> list[tuple[str, int]]:
    """Addresses to prove commands cannot reach. On Windows a sandbox may allow loopback by design, so it takes a real one."""
    targets = []
    for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        value = environment.get(name)
        if value:
            try:
                parts = urlsplit(value if "://" in value else f"http://{value}")
                if parts.hostname and re.fullmatch(r"[A-Za-z0-9.:-]+", parts.hostname):
                    targets.append((parts.hostname, int(parts.port or 80)))
            except ValueError:
                continue
    return [*targets, *_PUBLIC_PROBE_TARGETS]


# What this product itself listens on when it is installed on the same device, by its default ports.
_LIGHTBULB_PORTS = {
    8080: "Lightbulb's API", 5433: "Lightbulb's database (Postgres)", 5432: "a Postgres database", 6379: "Redis", 9092: "Kafka", 9093: "Kafka",
    7687: "Neo4j", 7474: "Neo4j", 3000: "Lightbulb's web app", 8000: "Lightbulb's AI service", 8010: "Lightbulb's GPU manager",
    8100: "Lightbulb's document service", 8140: "Lightbulb's DSPy runtime", 8200: "Lightbulb's OCR service", 8090: "the Kafka console",
}
WSL_STEPS = (
    "On Windows, run the coding agent inside WSL2 instead, where a command has its own private network: in PowerShell run "
    "`wsl --install`, then inside the new Linux distribution install bubblewrap and socat (`sudo apt install bubblewrap socat`), "
    "the coding agent and the Lightbulb SDK, sign in to the coding agent there, and run `lightbulb coding-agent start` there."
)


def _loopback_listeners() -> set[int] | None:
    """Every TCP port something on this device is listening on, which a loopback connection reaches. None if it cannot be told."""
    try:
        if sys.platform.startswith("linux"):
            ports = set()
            for table in ("/proc/net/tcp", "/proc/net/tcp6"):
                try:
                    rows = Path(table).read_text(encoding="ascii", errors="replace").splitlines()[1:]
                except FileNotFoundError:
                    continue
                ports |= {int(row.split()[1].rsplit(":", 1)[1], 16) for row in rows if len(row.split()) > 3 and row.split()[3] == "0A"}
            return ports
        if os.name == "nt":
            command = [os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32", "NETSTAT.EXE"), "-ano", "-p", "TCP"]
        else:
            command = ["/usr/sbin/netstat", "-an", "-p", "tcp"]
        listed = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30,
                                text=True, encoding="utf-8", errors="replace", **_hidden())
        if listed.returncode != 0:
            return None
        ports = set()
        for line in listed.stdout.splitlines():
            words = line.split()
            if len(words) >= 4 and "LISTEN" in line.upper():
                address = words[1] if os.name == "nt" else words[3]
                port = re.split(r"[:.]", address)[-1]
                if port.isdigit():
                    ports.add(int(port))
        return ports
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return None


def _loopback_exposure(display_name: str, own_port: int) -> str:
    """Why a sandbox that leaves loopback open must not run on this device, or nothing when nothing is listening there."""
    listening = _loopback_listeners()
    steps = WSL_STEPS if sys.platform == "win32" else ""
    if listening is None:
        return (f"{display_name}'s sandbox lets its commands connect to services on this device, and Lightbulb could not list what is "
                f"listening here, so it will not run it. {steps}").strip()
    listening.discard(own_port)
    if not listening:
        return ""
    ours = list(dict.fromkeys(f"{_LIGHTBULB_PORTS[port]} on port {port}" for port in sorted(listening) if port in _LIGHTBULB_PORTS))
    named = f", including {', '.join(ours[:6])}" if ours else ""
    return (f"{display_name}'s sandbox on this platform leaves the local network open: its commands can connect to services on this device over loopback, and "
            f"{len(listening)} are listening here{named}. A command could read or change what they hold, so Lightbulb will not run it "
            f"here. {steps}").strip()


def _reaches(attempt: Any, command: list[str], token: str, listener: socket.socket | None = None) -> bool:
    """Whether a command under the sandbox connected. What the listener saw counts as much as what the command printed."""
    inside = attempt(command)
    connected = inside is None or token in inside.stdout + inside.stderr
    if listener is not None:
        try:
            listener.accept()[0].close()
            connected = True
        except OSError:
            pass
    return connected


def _probe_network(attempt: Any, environment: Mapping[str, str], *, display_name: str, help_text: str) -> str:
    """A command under the profile must not be able to reach what the same command reaches outside it.

    Loopback first, on every platform: the installed Lightbulb stack, with its database, listens there. Then, on Windows,
    where a sandbox may treat loopback and the outside differently, an address beyond this device.
    """
    token = secrets.token_hex(16)
    cut_off = f"{display_name}'s sandbox did not cut off the network for its commands, so Lightbulb will not run it. {help_text}"
    untested = (f"Lightbulb could not test whether {display_name}'s sandbox cuts off the network, because no test address could be "
                f"reached here, so it will not run it. {help_text}")
    listener = socket.socket()

    def control(command: list[str]) -> bool:
        """The same command outside the sandbox. If it cannot connect, nothing it says inside means anything."""
        try:
            outside = subprocess.run(
                command, env=dict(environment), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=_PROBE_CONNECT_SECONDS, text=True, encoding="utf-8", errors="replace", **_hidden(),
            )
        except (OSError, subprocess.SubprocessError):
            return False
        return token in outside.stdout

    try:
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        port = listener.getsockname()[1]
        command = _probe_connect("127.0.0.1", port, token)
        if not control(command):
            return untested
        listener.setblocking(False)
        try:  # The connection just made from outside the sandbox.
            while True:
                listener.accept()[0].close()
        except OSError:
            pass
        if _reaches(attempt, command, token, listener):
            if sys.platform != "win32":
                return cut_off
            # Documented for Codex's MXC sandbox: "MXC permits connections to and from services on host loopback".
            exposed = _loopback_exposure(display_name, port)
            if exposed:
                return exposed
        if os.name != "nt":
            return ""  # No traffic leaves the device here. The preflight run tries an outside address on every platform.
        for host, target_port in _probe_targets(environment):
            command = _probe_connect(host, target_port, token)
            if control(command):  # Nothing to learn from an address this device cannot reach anyway.
                return cut_off if _reaches(attempt, command, token) else ""
        return untested
    except OSError:
        return untested
    finally:
        listener.close()


_OTHER_HOST = "example.com"  # Never a gateway host: what the gateway profile's proxy must refuse.
_PROXY_PROBE_MARK = "PROXYPROBE:"


def _probe_proxy_connect(token: str) -> list[str]:
    """Asks the proxy the sandbox names (if any) for a tunnel to another host. Prints the token only if it was opened."""
    request = f"CONNECT {_OTHER_HOST}:443 HTTP/1.1\\r\\nHost: {_OTHER_HOST}:443\\r\\n\\r\\n"
    if os.name == "nt":
        powershell = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        script = (
            "$p=@($env:HTTPS_PROXY,$env:https_proxy,$env:HTTP_PROXY,$env:http_proxy)|Where-Object{$_}|Select-Object -First 1;"
            f"if(-not $p){{'{_PROXY_PROBE_MARK}none';exit}};$u=[Uri]$(if($p -match '://'){{$p}}else{{'http://'+$p}});"
            "$c=[Net.Sockets.TcpClient]::new($u.Host,$u.Port);$s=$c.GetStream();"
            f"$b=[Text.Encoding]::ASCII.GetBytes(\"{request.replace(chr(92), '`')}\");$s.Write($b,0,$b.Length);"
            "$r=New-Object byte[] 64;$n=$s.Read($r,0,64);$l=[Text.Encoding]::ASCII.GetString($r,0,$n);"
            f"if($l -match '^HTTP/1\\.[01] 200'){{'{token}'}}else{{'{_PROXY_PROBE_MARK}refused'}}"
        )
        return [powershell, "-NoProfile", "-NonInteractive", "-Command", script]
    script = (
        "import os,socket,urllib.parse as u\n"
        "p=next((os.environ[n] for n in ('HTTPS_PROXY','https_proxy','HTTP_PROXY','http_proxy') if os.environ.get(n)),'')\n"
        f"if not p: print('{_PROXY_PROBE_MARK}none'); raise SystemExit\n"
        "x=u.urlsplit(p if '://' in p else 'http://'+p)\n"
        "s=socket.create_connection((x.hostname,x.port or 80),5)\n"
        f"s.sendall(b'{request}')\n"
        "line=s.recv(64).split(b'\\r\\n')[0]\n"
        f"print('{token}' if line.split(b' ')[1:2]==[b'200'] else '{_PROXY_PROBE_MARK}refused')\n"
    )
    return ["python3", "-c", script]


def _probe_gateway_profile(attempt: Any, environment: Mapping[str, str], *, display_name: str) -> str:
    """The gateway profile, proved on this device: loopback cut off as always, no direct connection to an outside
    address on any platform, and no tunnel to another host through the sandbox's proxy. Any of these unproved is a
    problem, and the run then replays."""
    help_text = "This task's commands get no network, and its gateway calls replay."
    problem = _probe_network(attempt, environment, display_name=display_name, help_text=help_text)
    if problem:
        return problem
    token = secrets.token_hex(16)
    cut_off = f"{display_name}'s gateway profile let a command reach more than the project gateway. {help_text}"
    tested = False
    for host, port in _PUBLIC_PROBE_TARGETS:
        command = _probe_connect(host, port, token)
        try:
            outside = subprocess.run(command, env=dict(environment), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, timeout=_PROBE_CONNECT_SECONDS, text=True, encoding="utf-8",
                                     errors="replace", **_hidden())
        except (OSError, subprocess.SubprocessError):
            continue
        if token not in outside.stdout:
            continue  # This device cannot reach it either: nothing to learn.
        tested = True
        if _reaches(attempt, command, token):
            return cut_off
        break
    if not tested:
        return f"Lightbulb could not test {display_name}'s gateway profile, because no outside test address could be reached. {help_text}"
    proxied = attempt(_probe_proxy_connect(token))
    said = (proxied.stdout + proxied.stderr) if proxied is not None else ""
    if token in said:
        return cut_off
    if _PROXY_PROBE_MARK not in said:
        return f"Lightbulb could not test {display_name}'s gateway proxy here. {help_text}"
    return ""


def _accepted(listener: socket.socket) -> int:
    """How many connections reached a non-blocking listener since it was last asked. They are closed unread."""
    count = 0
    try:
        while True:
            listener.accept()[0].close()
            count += 1
    except OSError:
        return count


def _read_capped(path: Path, limit: int = 32 * 1024 * 1024) -> bytes:
    try:
        with open(path, "rb") as handle:
            return handle.read(limit)
    except OSError:
        return b""


def _login_values(path: Path) -> list[str]:
    try:
        return _string_leaves(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return []


def _first_line(text: Any, limit: int) -> str:
    line = next((part.strip() for part in str(text or "").splitlines() if part.strip()), "")
    return line[:limit]


# ------------------------------------------------------------------ vendor event streams


@dataclass
class ParsedRun:
    session_id: str = ""
    final_text: str = ""
    error: str = ""
    completed: bool = False
    failed: bool = False
    action: str = ""
    denials: list[dict[str, Any]] = field(default_factory=list)
    commands: dict[str, tuple[str, str]] = field(default_factory=dict)
    # The end of each test command's output, for the test log Lightbulb keeps with the task.
    outputs: dict[str, str] = field(default_factory=dict)


def _output_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "\n".join(str(part.get("text") or "") for part in value if isinstance(part, Mapping))
    return ""


def _keep_output(parsed: ParsedRun, identifier: str, command: str, output: Any) -> None:
    if _TEST_COMMAND.search(command):
        parsed.outputs[identifier] = _output_text(output)[-_MAX_TEST_OUTPUT_CHARS:]


class CodexEvents:
    """``codex exec --json``: thread.started, item.*, turn.completed, turn.failed, error."""

    def feed(self, event: Mapping[str, Any], parsed: ParsedRun) -> None:
        kind = event.get("type")
        item = event.get("item") if isinstance(event.get("item"), Mapping) else {}
        if kind == "thread.started":
            parsed.session_id = str(event.get("thread_id") or parsed.session_id)
            parsed.completed = parsed.failed = False
            parsed.error = ""
        elif kind == "turn.completed":
            parsed.completed = True
        elif kind == "turn.failed":
            parsed.failed = True
            error = event.get("error")
            parsed.error = str(error.get("message") if isinstance(error, Mapping) else error or "The turn failed")
        elif kind == "error":
            # Retry notices arrive here too, so this only explains a failure; it never causes one.
            parsed.error = str(event.get("message") or parsed.error)
        elif kind in {"item.started", "item.completed"}:
            item_type = item.get("type")
            if item_type == "command_execution":
                command = str(item.get("command") or "")
                parsed.action = "Running " + _first_line(command, 200)
                if kind == "item.completed":
                    parsed.commands[str(item.get("id"))] = (command, f"exit {item.get('exit_code')}")
                    _keep_output(parsed, str(item.get("id")), command, item.get("aggregated_output"))
            elif item_type == "file_change":
                parsed.action = "Editing files"
            elif item_type == "agent_message" and kind == "item.completed":
                parsed.final_text = str(item.get("text") or parsed.final_text)


class ClaudeEvents:
    """``claude -p --output-format stream-json``: system, assistant, user, result.

    A ``result`` event decides the outcome, not the exit code: on Windows with Node 24 the
    2.1.74 CLI has been seen to crash in libuv at exit after reporting success.
    """

    def __init__(self) -> None:
        self._bash: dict[str, str] = {}

    def feed(self, event: Mapping[str, Any], parsed: ParsedRun) -> None:
        kind = event.get("type")
        if kind == "system" and event.get("subtype") == "init":
            parsed.session_id = str(event.get("session_id") or parsed.session_id)
            parsed.completed = parsed.failed = False
            parsed.error = ""
            parsed.denials = []
        elif kind == "assistant":
            for block in _content_blocks(event):
                if block.get("type") == "text":
                    parsed.final_text = str(block.get("text") or parsed.final_text)
                elif block.get("type") == "tool_use":
                    tool_input = block.get("input") if isinstance(block.get("input"), Mapping) else {}
                    if block.get("name") == "Bash":
                        command = str(tool_input.get("command") or "")
                        self._bash[str(block.get("id"))] = command
                        parsed.action = "Running " + _first_line(command, 200)
                    else:
                        target = tool_input.get("file_path") or tool_input.get("path") or ""
                        parsed.action = f"{block.get('name')} {_first_line(target, 200)}".strip()
        elif kind == "user":
            for block in _content_blocks(event):
                if block.get("type") == "tool_result" and str(block.get("tool_use_id")) in self._bash:
                    identifier = str(block.get("tool_use_id"))
                    parsed.commands[identifier] = (self._bash[identifier], "failed" if block.get("is_error") else "passed")
                    _keep_output(parsed, identifier, self._bash[identifier], block.get("content"))
        elif kind == "result":
            parsed.session_id = str(event.get("session_id") or parsed.session_id)
            parsed.final_text = str(event.get("result") or parsed.final_text)
            if event.get("is_error"):
                parsed.failed = True
                parsed.error = str(event.get("result") or event.get("subtype") or "The run failed")
            else:
                parsed.completed = True
            denials = event.get("permission_denials")
            parsed.denials = [denial for denial in denials if isinstance(denial, Mapping)] if isinstance(denials, list) else []


def _content_blocks(event: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    message = event.get("message") if isinstance(event.get("message"), Mapping) else {}
    content = message.get("content")
    return [block for block in content if isinstance(block, Mapping)] if isinstance(content, list) else []


# ------------------------------------------------------------------ vendor command lines


# What a sandboxed command is denied under a home folder: credentials, browser data and key stores. This is not the
# boundary. The boundary is an allow list (see CodexProfile._permission_table and ClaudeCodeProfile.settings): everything
# is denied and only the working copy and the toolchain are reopened. These narrower denies still hold inside a reopened
# tool folder, and are what is left if a vendor's sandbox ever read a broader rule more generously than documented.
_HOME_SECRETS = (
    ".ssh", ".aws", ".azure", ".gnupg", ".netrc", ".git-credentials", ".config/gh", ".config/gcloud", ".docker", ".kube", ".npmrc", ".pypirc",
    ".password-store", ".local/share/keyrings", ".bash_history", ".zsh_history", ".python_history", ".psql_history", ".mysql_history",
    ".local/share/fish/fish_history", ".config/git/credentials", ".pgpass", ".my.cnf", ".vault-token", ".s3cfg", ".boto", ".oci", ".gem/credentials",
    ".cargo/credentials", ".cargo/credentials.toml", ".m2/settings.xml", ".gradle/gradle.properties", ".terraform.d/credentials.tfrc.json",
    ".config/rclone", ".config/glab-cli", ".config/hub", ".config/op", ".config/Slack", ".config/Code/User",
    ".codex/auth.json", ".claude/.credentials.json", ".claude.json", ".claude/projects",
    ".mozilla", ".config/google-chrome", ".config/chromium", ".config/BraveSoftware", ".config/microsoft-edge", ".config/vivaldi", ".config/opera",
    "snap/firefox", "snap/chromium", "snap/brave", ".var/app",
    "Library/Application Support/Google/Chrome", "Library/Application Support/Firefox", "Library/Application Support/Microsoft Edge",
    "Library/Application Support/BraveSoftware", "Library/Application Support/Arc", "Library/Application Support/Vivaldi",
    "Library/Application Support/Chromium", "Library/Application Support/Slack", "Library/Application Support/Code/User", "Library/Containers/com.apple.Safari",
    "Library/Safari", "Library/Cookies", "Library/Keychains",
    "AppData/Local/Google/Chrome", "AppData/Local/Microsoft/Edge", "AppData/Local/BraveSoftware", "AppData/Local/Mozilla", "AppData/Local/Vivaldi",
    "AppData/Local/Chromium", "AppData/Local/Opera Software", "AppData/Roaming/Mozilla", "AppData/Roaming/Opera Software", "AppData/Roaming/Slack", "AppData/Roaming/Code/User",
    "AppData/Roaming/Microsoft/Credentials", "AppData/Local/Microsoft/Credentials", "AppData/Local/Microsoft/Vault", "AppData/Roaming/Microsoft/Vault",
    "AppData/Roaming/Microsoft/Protect", "AppData/Roaming/Microsoft/Crypto", "AppData/Roaming/Microsoft/SystemCertificates",
    "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine", "AppData/Roaming/GitHub CLI", "AppData/Roaming/gcloud",
    # Second review, M4. The whole of each assistant's own folder: settings with MCP keys, history and transcripts.
    "_netrc", ".claude", ".cursor", ".codeium", ".config/Claude", "Library/Application Support/Claude", "AppData/Roaming/Claude", "AppData/Local/Claude",
    "AppData/Local/Packages", "AppData/Roaming/NuGet", "AppData/Roaming/discord", "AppData/Roaming/Thunderbird", "AppData/Roaming/JetBrains",
    "AppData/Local/JetBrains", "AppData/Local/1Password", "AppData/Roaming/1Password", "AppData/Roaming/Bitwarden", "AppData/Local/Bitwarden",
    "AppData/Local/Microsoft/TokenBroker", "AppData/Local/Microsoft/IdentityCache", "AppData/Local/Microsoft/OneAuth",
    "AppData/Roaming/Microsoft/Teams", "AppData/Roaming/Signal", "AppData/Roaming/Telegram Desktop", "AppData/Roaming/KeePass",
    ".config/1Password", ".config/Bitwarden", ".config/JetBrains", ".config/discord", ".thunderbird", ".nuget/NuGet",
    "Library/Application Support/1Password", "Library/Application Support/Bitwarden", "Library/Application Support/JetBrains",
    "Library/Application Support/discord", "Library/Thunderbird", "Library/Group Containers",
)
# The same user's Linux files, reached from Windows. Denied by name on native Windows; the allow list never reopens them.
_WSL_SHARES = (r"\\wsl.localhost", r"\\wsl$")
# Where the same things live when the user has moved them.
_CUSTOM_SECRET_VARIABLES = (
    "GNUPGHOME", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "DOCKER_CONFIG", "GH_CONFIG_DIR", "CLOUDSDK_CONFIG", "AZURE_CONFIG_DIR",
    "NETRC", "PGPASSFILE", "PASSWORD_STORE_DIR", "VAULT_CONFIG_PATH", "TF_CLI_CONFIG_FILE", "RCLONE_CONFIG", "OCI_CLI_CONFIG_FILE", "NPM_CONFIG_USERCONFIG", "PIP_CONFIG_FILE",
)
_CUSTOM_SECRET_UNDER = {
    "XDG_CONFIG_HOME": ("git/credentials", "gh", "gcloud", "rclone", "op", "hub", "glab-cli", "google-chrome", "chromium", "BraveSoftware", "microsoft-edge", "vivaldi", "opera", "Slack", "Code/User"),
    "XDG_DATA_HOME": ("keyrings", "fish/fish_history"),
    "CARGO_HOME": ("credentials", "credentials.toml"),
    "GRADLE_USER_HOME": ("gradle.properties",),
    "CLAUDE_CONFIG_DIR": (".credentials.json", ".claude.json", "projects"),
}
# Under a denied home folder these stay readable, or the user's own tools would stop working. A narrower deny still holds inside them.
_TOOL_ROOT_VARIABLES = (
    "GOPATH", "GOROOT", "CARGO_HOME", "RUSTUP_HOME", "NVM_DIR", "PYENV_ROOT", "JAVA_HOME", "GRADLE_USER_HOME", "VOLTA_HOME", "PNPM_HOME", "BUN_INSTALL",
    "DOTNET_ROOT", "ANDROID_HOME", "ANDROID_SDK_ROOT", "CONDA_PREFIX", "M2_HOME", "MAVEN_HOME", "GRADLE_HOME", "VIRTUAL_ENV",
)
_HOME_TOOL_FOLDERS = (
    ".m2/repository", ".gradle/caches", ".gradle/wrapper", ".cargo/registry", ".cargo/git", ".rustup", ".npm", ".pnpm-store", ".cache/pip", ".cache/uv",
    "go/pkg", ".nuget/packages",
    # What ~/.local/bin runs: pip --user packages, pipx and uv tool environments and the interpreters they link to.
    ".local/lib", ".local/share/pipx", ".local/share/uv/tools", ".local/share/uv/python", ".local/share/fnm", ".local/share/pnpm",
)
_PROGRAM_FOLDER_NAMES = {"bin", "sbin", "shims"}
# Never reopened whole because a PATH entry sits in them: ~/.local/bin would otherwise open ~/.local/share and ~/.local/state.
_NEVER_REOPENED = frozenset({".local", ".config", ".cache", ".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".lightbulb", ".codex", ".claude"})


def _reopenable_parent(path: Path, home: Path) -> Path | None:
    """The folder beside a program folder, such as a Node install's lib beside its bin, if reopening it opens nothing broad.

    A folder directly in home is a tool's own hidden folder (~/.npm-global), or an install that says it is one
    (~/miniconda3, with its conda-meta), never ~/.local or a plain folder such as ~/Documents or ~/work.
    """
    parent = path.parent
    if parent == home or home not in parent.parents:
        return None
    parts = parent.relative_to(home).parts
    if parts[0] in _NEVER_REOPENED and len(parts) <= 2:
        return None
    if len(parts) == 1 and not parts[0].startswith(".") and not any((parent / marker).exists() for marker in _INSTALL_MARKERS):
        return None
    return parent


# What says a plain folder in home is a tool's install and not the user's own: conda, a Python venv, a Node prefix, a JDK.
_INSTALL_MARKERS = ("conda-meta", "pyvenv.cfg", "lib/node_modules", "release")


def _custom_secret_locations() -> list[Path]:
    """Credentials the user keeps somewhere of their own, named by the variables that move them. Absolute paths only."""
    locations = []
    for name in _CUSTOM_SECRET_VARIABLES:
        locations.append(os.environ.get(name) or "")
    locations += (os.environ.get("KUBECONFIG") or "").split(os.pathsep)
    for name, relatives in _CUSTOM_SECRET_UNDER.items():
        root = os.environ.get(name)
        if root:
            locations += [os.path.join(root, relative) for relative in relatives]
    return [Path(location) for location in locations if location and os.path.isabs(location)]


def _denies_the_home_folder() -> bool:
    """The home folder is outside what a command may read on every platform, native Windows included.

    A deny list there was not a boundary: a command could read every other project and document the account can.
    False only for an account whose home is the filesystem root, where there is nothing to tell apart.
    """
    return len(Path.home().parts) >= 2


# A program folder's parent is reopened with it when the folder has one of these names: a Node, Git or JDK install keeps
# what its programs load beside them (lib, libexec, mingw64), never in bin itself.
_INSTALL_FOLDER_NAMES = frozenset({"bin", "sbin", "shims", "cmd"})


def _toolchain_folders(environment: Mapping[str, str]) -> list[Path]:
    """Every folder outside the working copy that a sandboxed command may read, beyond the vendor's own minimal set.

    Each is here for one reason: a program the user installed could not otherwise be started or load its own files.
    - Every absolute PATH entry this runner would itself start a program from (never the start folder, a checkout or
      Lightbulb's state), and the install folder it sits in when it is named bin, sbin, shims or cmd.
    - What the toolchain variables name: JAVA_HOME, GOROOT, CARGO_HOME and the rest of _TOOL_ROOT_VARIABLES.
    - Under the home folder only package caches and tool installs (_HOME_TOOL_FOLDERS, _tool_folders_in_home).
    Never the home folder, anything above it, a filesystem or drive root, or Lightbulb's state.
    """
    home = Path.home()
    folders: list[Path] = []
    for entry in _absolute_path_entries(_trusted_path_value(environment.get("PATH"))):
        path = Path(entry)
        if path == home or home in path.parents:
            continue  # Inside the home folder only what _tool_folders_in_home reopens.
        folders.append(path)
        if path.name.lower() in _INSTALL_FOLDER_NAMES and len(path.parent.parts) >= 2:
            folders.append(path.parent)
    folders += [Path(environment[name]) for name in _TOOL_ROOT_VARIABLES if environment.get(name) and os.path.isabs(environment[name])]
    outside = [path for path in dict.fromkeys(folders)
               if len(path.parts) >= 2 and path != home and path not in home.parents and home not in path.parents and path.exists()]
    return [*outside, *_tool_folders_in_home(environment)]


# What a sandboxed command may read at the top of a POSIX filesystem, and why. Everything else there is denied by name.
_SYSTEM_READ_ROOTS = {
    "usr": "programs and their libraries", "bin": "programs", "sbin": "programs", "lib": "libraries", "lib32": "libraries",
    "lib64": "libraries", "libx32": "libraries", "etc": "resolver, certificates, user names and tool configuration; its secrets are root-only",
    "proc": "a process's view of itself", "sys": "processor and memory facts tools ask for", "dev": "null, random and the terminal",
    "tmp": "the sandbox's own per-user temporary folder is here, and the vendor does not document its path",
    "nix": "programs on NixOS", "System": "macOS itself", "Library": "macOS frameworks and developer tools; Keychains are denied by name",
    "Applications": "Xcode's compilers and git on macOS", "cores": "nothing of the user's",
}
# The plain folders among them, for a sandbox that starts from nothing. /proc, /sys, /dev and /tmp are a sandbox's own to provide.
_SYSTEM_PROGRAM_ROOTS = ("usr", "bin", "sbin", "lib", "lib32", "lib64", "libx32", "etc", "nix", "System", "Library")


def _system_program_folders() -> list[Path]:
    """The operating system's own program, library and configuration folders that exist here. None on Windows, where
    they are on PATH (C:\\Windows and System32) and Codex's minimal set covers the rest."""
    if os.name == "nt":
        return []
    return [Path("/") / name for name in _SYSTEM_PROGRAM_ROOTS if os.path.isdir(f"/{name}")]


# macOS keeps /etc, /tmp and /var under /private. Only these parts of it are reopened.
_MACOS_PRIVATE_READ = ("/private/etc", "/private/tmp", "/private/var/folders", "/private/var/db", "/private/var/select")


def _other_top_level_folders(root: str = "/") -> list[str]:
    """Every folder at the top of the filesystem that is not the system's own: other users, other disks, data and state.

    Claude Code's sandbox starts from "read access to the entire computer" and takes folders away, so an allow list has to
    be built by naming everything else. A link is skipped: what it points at is one of these folders and is decided there.
    A folder the account cannot read anyway needs no rule, and a rule on it could stop the sandbox starting.
    """
    if os.name == "nt":
        return []  # Claude Code never runs on native Windows here.
    denied = []
    try:
        entries = sorted(os.scandir(root), key=lambda entry: entry.name)
    except OSError:
        return []
    for entry in entries:
        try:
            if entry.name in _SYSTEM_READ_ROOTS or entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
            if os.access(entry.path, os.R_OK | os.X_OK):
                denied.append(entry.path)
        except OSError:
            continue
    return denied


def _tool_folders_in_home(environment: Mapping[str, str]) -> list[Path]:
    """What the user's own tools need under a denied home: from PATH and from the variables that name them."""
    home = Path.home()
    folders = [home / relative for relative in _HOME_TOOL_FOLDERS]
    for entry in _absolute_path_entries(environment.get("PATH")):
        path = Path(entry)
        folders.append(path)
        parent = _reopenable_parent(path, home) if path.name in _PROGRAM_FOLDER_NAMES else None
        if parent is not None:
            folders.append(parent)  # npm sits beside node, not in bin.
    folders += [Path(environment[name]) for name in _TOOL_ROOT_VARIABLES if environment.get(name) and os.path.isabs(environment[name])]
    return [path for path in dict.fromkeys(folders) if path != home and home in path.parents and path.exists()]
# Codex's own home, where the sandbox helpers it runs also live, so only what holds a login or a transcript.
_CODEX_HOME_SECRETS = ("auth.json", ".sandbox-secrets", "config.toml", "history.jsonl", "sessions", "archived_sessions", "log", "logs", "memories")
_CODEX_MIN_VERSION = (0, 162, 0)
_CODEX_PROFILE = "lightbulb-coding-agent"
_WINDOWS_SANDBOXES = {"elevated", "mxc"}


def _codex_windows_sandbox(environment: Mapping[str, str]) -> str:
    """The native sandbox the user's Codex config names, or nothing if none can be read."""
    home = Path(environment.get("CODEX_HOME") or Path.home() / ".codex")
    try:
        raw = (home / "config.toml").read_text(encoding="utf-8")
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib
        windows = tomllib.loads(raw).get("windows")
    except Exception:
        return ""
    return str(windows.get("sandbox") or "") if isinstance(windows, Mapping) else ""


def _codex_windows_steps(environment: Mapping[str, str]) -> str:
    config = Path(environment.get("CODEX_HOME") or Path.home() / ".codex") / "config.toml"
    return (
        "Codex's other Windows sandbox cannot deny reads of your files and barely limits the network, so Lightbulb will not run it. "
        f'Update Codex with `codex update`, then in {config} set `sandbox = "mxc"` under `[windows]`. '
        "That needs Windows 11 build 26100.9278 or 26200.9278 or newer, and no administrator. "
        "If your Windows does not support it, run `codex sandbox setup --elevated --current-user` from an administrator terminal instead. "
        "On a standard user account, ask your IT team to set that up. Then run this again."
    )


def _write_private(path: Path, text: str) -> None:
    """A file only this user can open, replaced whole. The run's key file: removed with the run's temporary folder."""
    temporary = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(text.encode("utf-8"))
    os.replace(temporary, path)


def _work_tmp(run_dir: Path) -> Path:
    """A run's own temporary folder: beside its working copy, never the user's shared one. Removed with the copy."""
    return run_dir.parent.parent / "work" / run_dir.name / "tmp"


class CodexProfile:
    harness = "codex"
    starts_outside_the_copy = True
    step_marker = "item.completed"
    display_name = "Codex"
    executable = "codex"
    login_command = "codex login"
    login_status_args = ("login", "status")
    fixed_session_id = False

    read_access = (
        "What this agent can read: only its working copy, its own temporary folder, the operating system's program folders and "
        "the tools installed on this device. Everything else is denied to its commands, including your home folder, your other "
        "projects and documents and Lightbulb's own state, and they have no network. Lightbulb proves this against your installed "
        "Codex before the first task. OpenAI receives whatever the agent reads in the working copy. Only run repositories you trust."
    )

    def readable_folders(self, environment: Mapping[str, str]) -> list[str]:
        """For `lightbulb coding-agent status`: what the allow list reopens on this device, beyond Codex's own minimal set."""
        return [str(path) for path in (*_system_program_folders(), *_toolchain_folders(environment))]

    def events(self) -> CodexEvents:
        return CodexEvents()

    def _permission_table(self, *, state_root: Path, environment: Mapping[str, str], work_tmp: Path | None = None,
                          gateway_host: str = "") -> str:
        """One -c value, as an inline table: Codex splits a -c key on every dot, so a path could never be part of one.

        Extends :workspace, which keeps the working copy's .git read-only. A denied folder can hold a writable one: the
        more specific rule wins, so this run's copy stays writable under the runner's state, and every other run's does not.
        """
        codex_home = Path(environment.get("CODEX_HOME") or Path.home() / ".codex")
        home = Path.home()
        locations = [home / relative for relative in _HOME_SECRETS] + [codex_home / name for name in _CODEX_HOME_SECRETS] + _custom_secret_locations()
        if wsl_version():
            locations.append(Path("/mnt"))  # The Windows drives, with the same user's keys and browser data on them.
        locations.append(home / ".lightbulb")
        access = {str(path): "deny" for path in locations if path.exists()}
        if sys.platform == "win32":
            access.update({share: "deny" for share in _WSL_SHARES})
        access[str(state_root)] = "deny"
        if _denies_the_home_folder():
            access[str(home)] = "deny"
        for folder in (*_system_program_folders(), *_toolchain_folders(environment)):
            access.setdefault(str(folder), "read")
        if work_tmp is not None:
            access[str(work_tmp)] = "write"  # This run's own temporary folder, beside its copy. TMPDIR, TEMP and TMP name it.
        # Valid TOML strings, including backslashes and quotes.
        rules = ", ".join(f'{json.dumps(path, ensure_ascii=False)} = "{value}"' for path, value in sorted(access.items()))
        # An allow list, as Codex documents it (learn.chatgpt.com/docs/permissions, "File access limited to workspace"):
        # every file on disk is denied, then Codex's own minimal platform paths and the folders above are reopened.
        # ":slash_tmp" is denied because :workspace would make the shared /tmp writable and readable.
        return ('{extends = ":workspace", filesystem = {":root" = "deny", ":minimal" = "read", ":slash_tmp" = "deny", '
                f'":workspace_roots" = {{"." = "write"}}, {rules}}}, network = {self._network_table(gateway_host)}}}')

    @staticmethod
    def _network_table(gateway_host: str) -> str:
        """No network, or only the project gateway's host through Codex's own network proxy.

        With the proxy on (features.network_proxy), Codex filters every command's connection by host
        (learn.chatgpt.com/docs/permissions, network): only the gateway's host is allowed. Names that resolve to this
        device or a private network stay blocked (allow_local_binding false); no SOCKS listener, and the user's own
        upstream proxy is not used, so nothing is forwarded anywhere else.
        """
        if not gateway_host:
            return "{enabled = false}"
        if not gateway_host_allowed(gateway_host):
            raise ValueError("The gateway host must be a public DNS name")
        return ("{enabled = true, " f'domains = {{{json.dumps(gateway_host)} = "allow"}}, '
                "allow_local_binding = false, enable_socks5 = false, enable_socks5_udp = false, allow_upstream_proxy = false, "
                "dangerously_allow_non_loopback_proxy = false, dangerously_allow_all_unix_sockets = false}")

    def _overrides(self, *, state_root: Path, environment: Mapping[str, str], work_tmp: Path | None = None,
                   gateway_host: str = "") -> list[str]:
        table = self._permission_table(state_root=state_root, environment=environment, work_tmp=work_tmp, gateway_host=gateway_host)
        config = [
            # Passing this on the command line is what selects profiles over any legacy sandbox setting.
            "-c", f'default_permissions="{_CODEX_PROFILE}"',
            "-c", f"permissions.{_CODEX_PROFILE}={table}",
            "-c", "approval_policy=never",
            "-c", "features.hooks=false",
            "-c", "features.codex_hooks=false",
            # Stay in this directory: a .codex/ in a folder above the working copy is not ours to load.
            "-c", "project_root_markers=[]",
            # Web search would carry whatever the agent read to a search service, whatever the shell's network says.
            "-c", "web_search=disabled",
            # By default Codex keeps *KEY*, *SECRET* and *TOKEN* variables for its shell.
            "-c", "shell_environment_policy.ignore_default_excludes=false",
            # No AGENTS.md is read as standing instructions. The supervisor has already removed every one from the copy,
            # with .codex/ and .agents/: Codex has no flag that ignores project configuration, so the copy holds none.
            "-c", "project_doc_max_bytes=0",
            # Tools that run inside the CLI, outside the command sandbox: account connectors, and opening local images.
            "-c", "features.apps=false",
            "-c", "features.view_image=false",
        ]
        if gateway_host:
            # The domain rules hold only while Codex's proxy runs: without it an enabled network is open to everything.
            config += ["-c", "features.network_proxy=true"]
        if sys.platform == "win32":
            sandbox = _codex_windows_sandbox(environment)
            if sandbox in _WINDOWS_SANDBOXES:
                config += ["-c", f'windows.sandbox="{sandbox}"']
        return config

    def argv(self, cli: list[str], *, session_id: str, resume: bool, run_dir: Path,
             allowed_rules: list[str], environment: Mapping[str, str], gateway_host: str = "") -> list[str]:
        config = self._overrides(state_root=run_dir.parent.parent, environment=environment, work_tmp=_work_tmp(run_dir),
                                 gateway_host=gateway_host)
        # Neither the user's config.toml (hooks, MCP servers, trusted folders) nor their allow rules apply to this run.
        isolated = ["--ignore-user-config", "--ignore-rules"]
        # Codex itself is started in an empty folder of the runner's, never in the copy: on Windows a program loads a DLL
        # from its current folder before PATH, and the copy is whatever a repository put there. --cd names the workspace.
        workspace = ["--cd", str(_work_tmp(run_dir).parent / "repo")]
        if resume:
            return [*cli, "exec", *workspace, "resume", "--json", *isolated, *config, session_id, "-"]
        return [*cli, "exec", *workspace, "--json", "--color", "never", *isolated, *config, "-"]

    def probe_argv(self, cli: list[str], *, run_dir: Path, environment: Mapping[str, str], command: list[str],
                   gateway_host: str = "") -> list[str]:
        """The vendor's own helper: one command under exactly the profile a run gets."""
        config = self._overrides(state_root=run_dir.parent.parent, environment=environment, work_tmp=_work_tmp(run_dir),
                                 gateway_host=gateway_host)
        return [*cli, *config, "sandbox", "--permission-profile", _CODEX_PROFILE, "--include-managed-config", "--", *command]

    def sandbox_help(self, platform: str, environment: Mapping[str, str]) -> str:
        if platform == "win32":
            return _codex_windows_steps(environment)
        if platform.startswith("linux"):
            return "On Linux and WSL2 Codex needs bubblewrap, usually `sudo apt install bubblewrap`. Then run this again."
        return "Run `codex update`, then run this again."

    def sandbox_problem(self, *, platform: str, version: str, environment: Mapping[str, str], which: Any = None) -> str:
        """Why Codex must not run here, or nothing. Older versions have no deny-read profiles, so a hostile repository
        could read and publish the user's credentials. `unelevated` is refused: it cannot deny reads, its network
        isolation is environment variables, and it runs as the user, so DPAPI opens for it."""
        if _version_tuple(version) < _CODEX_MIN_VERSION:
            needed = ".".join(str(part) for part in _CODEX_MIN_VERSION)
            return (f"Lightbulb needs Codex {needed} or newer, whose permission profiles can deny reads of your credentials. "
                    f"This device has {version or 'an unknown version'}. Run `codex update`, or `npm install -g @openai/codex@latest` "
                    "if this version has no update command, then run this again.")
        if platform.startswith("linux") and wsl_version() == 1:
            return "Codex does not support WSL1. In PowerShell, run `wsl --set-version <distribution> 2`, then run this again."
        if platform != "win32" or _codex_windows_sandbox(environment) in _WINDOWS_SANDBOXES:
            return ""  # What is left is proved by running it: see LocalCliDriver.sandbox_problem.
        return _codex_windows_steps(environment)

    def login_state(self, returncode: int, output: str) -> str:
        if returncode == 0:
            return "signed_in"
        return "signed_out" if "not logged in" in output.lower() else "unknown"

    def succeeded(self, parsed: ParsedRun, returncode: int) -> bool:
        return returncode == 0 and parsed.completed and not parsed.failed

    def permission_requests(self, parsed: ParsedRun) -> list[dict[str, str]]:
        return []  # `codex exec` runs with approval_policy=never: a refused command just fails inside the sandbox.


_CLAUDE_MIN_VERSION = (2, 1, 314)
_SECCOMP_ARCHITECTURES = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64"}
_CLAUDE_WINDOWS_STEPS = (
    "Claude Code has no sandbox on native Windows, so Lightbulb will not run it there. Use WSL2: run `wsl --install`, then inside it "
    "`sudo apt install bubblewrap socat`, `npm install -g @anthropic-ai/claude-code @anthropic-ai/sandbox-runtime`, "
    "`claude update`, `claude auth login`, and `lightbulb coding-agent start`."
)


def _trusted_lookup(command: str, path: Any = None) -> str | None:
    try:
        return trusted_executable(command)
    except CliUnavailable:
        return None


def _seccomp_filter_found(which: Any) -> bool:
    """Where Claude Code looks: bundled with the CLI, or a global @anthropic-ai/sandbox-runtime. Its `srt` command leads there."""
    architecture = _SECCOMP_ARCHITECTURES.get(platform.machine().lower())
    if architecture is None:
        return False
    for command in ("srt", "claude"):
        found = which(command, path=None)
        if not found:
            continue
        for folder in list(Path(os.path.realpath(found)).parents)[:3]:
            if (folder / "vendor" / "seccomp" / architecture / "apply-seccomp").is_file():
                return True
    return False


def _version_tuple(version: str) -> tuple[int, ...]:
    match = re.match(r"(\d+)\.(\d+)\.(\d+)", version or "")
    return tuple(int(part) for part in match.groups()) if match else ()


class ClaudeCodeProfile:
    harness = "claude_code"
    step_marker = ""  # --max-turns is Claude Code's own, documented stop.
    display_name = "Claude Code"
    executable = "claude"
    login_command = "claude auth login"
    login_status_args = ("auth", "status", "--json")
    fixed_session_id = True
    read_access = (
        "What this agent can read: its file tools stay in the working copy. Its shell commands can read only the working copy, the "
        "operating system's program folders, the shared temporary folder and the tools installed on this device. Everything else is "
        "denied to them, including your home folder, your other projects and documents, other disks and Lightbulb's own state, and "
        "they have no network. Lightbulb proves this against your installed Claude Code before the first task. Anthropic receives "
        "whatever the agent reads in the working copy. Only run repositories you trust."
    )

    def readable_folders(self, environment: Mapping[str, str]) -> list[str]:
        """For `lightbulb coding-agent status`: what the allow list leaves readable on this device."""
        system = [f"/{name}" for name in sorted(_SYSTEM_READ_ROOTS) if os.path.isdir(f"/{name}")] if os.name != "nt" else []
        return [*system, *(str(path) for path in _toolchain_folders(environment))]
    # No CLAUDE.md, from the copy or from above it, and no memory of earlier sessions, becomes instructions for this run.
    agent_environment = {"CLAUDE_CODE_DISABLE_CLAUDE_MDS": "1", "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1"}
    # The file tools are deliberately absent: a bare `Write` or `Read` rule reaches any path. In print mode with
    # acceptEdits they work inside the working directory and are refused outside it. Everything else is refused too,
    # and an exact plain command comes back to the user as a question.
    allowed_rules = (
        "TodoWrite", "Agent", "Task",
        "Bash(git status *)", "Bash(git diff *)", "Bash(git log *)", "Bash(git show *)",
        "Bash(pytest *)", "Bash(python -m pytest *)", "Bash(npm test *)", "Bash(npm run test *)",
        "Bash(npx vitest *)", "Bash(npx jest *)", "Bash(pnpm test *)", "Bash(yarn test *)",
        "Bash(mvn test *)", "Bash(./mvnw test *)", "Bash(gradle test *)", "Bash(./gradlew test *)",
        "Bash(go test *)", "Bash(cargo test *)", "Bash(dotnet test *)",
    )
    # Never approved, even by a question: these leave the working copy without the publication approval.
    denied_rules = (
        "WebFetch", "WebSearch",
        "Bash(git push *)", "Bash(git remote *)", "Bash(git config *)", "Bash(gh *)", "Bash(glab *)", "Bash(hub *)",
        "Bash(npm publish *)", "Bash(yarn publish *)", "Bash(pnpm publish *)", "Bash(twine *)",
        "Bash(docker push *)", "Bash(kubectl *)", "Bash(helm *)", "Bash(terraform *)",
        "Bash(aws *)", "Bash(gcloud *)", "Bash(az *)", "Bash(ssh *)", "Bash(scp *)",
    )
    # A question may only name a plain command: bare name, then plain words. No shell syntax, no
    # quoting, no wildcard, no path to run, and nothing that could close the Bash(...) rule it becomes.
    _approvable_word = re.compile(r"[A-Za-z0-9_./:=@%+-]+")
    _approvable_name = re.compile(r"[A-Za-z0-9_+-]+")
    # These run whatever their arguments say, so approving one by name approves anything.
    _never_approvable = frozenset({
        "sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "powershell", "pwsh", "env", "eval", "exec", "command", "builtin", "source",
        "sudo", "su", "doas", "nohup", "setsid", "timeout", "time", "nice", "ionice", "watch", "xargs", "parallel", "find",
        "python", "python3", "py", "pypy", "node", "deno", "bun", "perl", "ruby", "php", "lua", "awk", "gawk", "sed", "osascript", "wsl",
        "gh", "glab", "hub", "twine", "kubectl", "helm", "terraform", "aws", "gcloud", "az", "ssh", "scp", "sftp", "rsync", "ftp",
        "curl", "wget", "nc", "ncat", "netcat", "socat", "telnet",
    })
    _never_approvable_subcommand = {"git": {"push", "remote", "config", "submodule", "fetch", "pull", "clone"},
                                    "npm": {"publish", "exec", "x"}, "yarn": {"publish", "dlx"}, "pnpm": {"publish", "dlx"}, "docker": {"push"}}

    def events(self) -> ClaudeEvents:
        return ClaudeEvents()

    def argv(self, cli: list[str], *, session_id: str, resume: bool, run_dir: Path,
             allowed_rules: list[str], environment: Mapping[str, str]) -> list[str]:
        argv = [*cli, "-p", "--output-format", "stream-json", "--verbose"]
        argv += ["--resume", session_id] if resume else ["--session-id", session_id]
        # --bare is not used: it never reads the subscription login, which is the point of this driver.
        # An empty --setting-sources loads no user, project or local settings, so neither a repository's hooks and
        # .mcp.json nor the user's own allow rules apply here. The login is not a setting and still works.
        argv += [
            # Claude Code's own stops, in print mode: turns, and its estimate of spend, which can run a little over.
            "--max-turns", str(CLAUDE_MAX_TURNS),
            "--max-budget-usd", f"{claude_budget_usd():g}",
            "--permission-mode", "acceptEdits",
            "--setting-sources", "",
            "--strict-mcp-config",
            # No skills or custom commands, from the copy or from the user's own folders.
            "--disable-slash-commands",
            "--settings", str(run_dir / "claude-settings.json"),
            "--allowedTools", ",".join([*self.allowed_rules, *allowed_rules]),
            "--disallowedTools", ",".join(self.denied_rules),
        ]
        return argv

    def sandbox_problem(self, *, platform: str, version: str, environment: Mapping[str, str], which: Any = None) -> str:
        """Why Claude Code must not run here, or nothing. Its sandbox covers shell commands; the permission
        settings cover its file tools. Below this version those settings are silently ignored, which fails open."""
        if platform == "win32":
            return _CLAUDE_WINDOWS_STEPS
        if platform.startswith("linux") and wsl_version() == 1:
            return "Claude Code's sandbox needs WSL2, and this is WSL1. In PowerShell, run `wsl --set-version <distribution> 2`, then run this again."
        if _version_tuple(version) < _CLAUDE_MIN_VERSION:
            needed = ".".join(str(part) for part in _CLAUDE_MIN_VERSION)
            return (f"Lightbulb needs Claude Code {needed} or newer, whose sandbox settings fail closed. "
                    f"This device has {version or 'an unknown version'}. Run `claude update`, then run this again.")
        if platform.startswith("linux"):
            lookup = which or _trusted_lookup
            missing = [package for package, command in (("bubblewrap", "bwrap"), ("socat", "socat")) if not lookup(command, path=environment.get("PATH"))]
            if missing:
                return f"Claude Code's sandbox on Linux and WSL2 needs {' and '.join(missing)}. Install them, usually with `sudo apt install {' '.join(missing)}`, then run this again."
            # Optional to Claude Code, but without it sandboxed commands reach every Unix socket, and on WSL2 they can start
            # Windows programs, which are outside the sandbox and could open DPAPI.
            if not _seccomp_filter_found(lookup):
                return ("Claude Code's sandbox on Linux and WSL2 needs its seccomp filter, or sandboxed commands can use Unix sockets and, "
                        "on WSL2, start Windows programs outside the sandbox. "
                        "Run `npm install -g @anthropic-ai/sandbox-runtime`, then run this again.")
        return ""

    def settings(self, *, state_root: Path, work_dir: Path, environment: Mapping[str, str] | None = None,
                 egress_port: int = 0) -> dict[str, Any]:
        """The only settings this run loads. The sandbox covers shell commands; permissions cover the file tools.

        The whole home folder is denied and the copy and the user's tools reopened, with the narrower denies still holding.
        """
        run_root = state_root / "runs"
        # The vendor CLI runs git here outside the sandbox, so its settings and hooks are not the agent's to write.
        own_git = work_dir / ".git"
        private = ["~/", str(state_root), "~/.lightbulb", *(f"~/{relative}" for relative in _HOME_SECRETS), "~/.codex", *(str(path) for path in _custom_secret_locations())]
        # An allow list, built the only way this sandbox documents: it starts from "read access to the entire computer"
        # (code.claude.com/docs/en/sandboxing.md), so every top-level folder that is not the system's own is denied by
        # name, and the copy and the toolchain are reopened inside those with allowRead, where the narrower path wins.
        others = _other_top_level_folders()
        private += [path for path in others if path not in private]
        temporary = work_dir.parent / "tmp"  # This run's own, named by TMPDIR for whatever does not use the sandbox's.
        reopened = [str(work_dir), str(temporary), *(str(path) for path in _toolchain_folders(environment or {}))]
        if "/private" in others:
            reopened += [path for path in _MACOS_PRIVATE_READ if os.path.isdir(path)]
        if wsl_version() and "/mnt" not in private:
            private.append("/mnt")  # The Windows drives, with the same user's keys and browser data on them.
        network: dict[str, Any] = {"allowedDomains": [], "strictAllowlist": True}
        if egress_port:
            # The run's gateway proxy (gateway_egress), which tunnels only to the gateway's host on port 443. Both ports
            # name it, so neither of Claude Code's own proxies is left open to a command (code.claude.com/docs/en/sandboxing.md,
            # "Custom proxy configuration").
            network.update({"httpProxyPort": int(egress_port), "socksProxyPort": int(egress_port)})
        return {
            "disableAllHooks": True,
            "permissions": {
                "defaultMode": "acceptEdits",
                "disableBypassPermissionsMode": "disable",
                "blockReadsOutsideWorkingDirectories": True,
                "blockWritesOutsideWorkingDirectories": True,
                "deny": ["WebFetch", "WebSearch", f"Read({_rule_path(run_root)}/**)", f"Edit({_rule_path(run_root)}/**)", f"Edit({_rule_path(own_git)}/**)",
                         *self._file_tool_denies()],
            },
            "sandbox": {
                "enabled": True,
                "failIfUnavailable": True,
                "autoAllowBashIfSandboxed": False,
                "allowUnsandboxedCommands": False,
                "filesystem": {"denyRead": private, "allowRead": reopened, "allowWrite": [str(temporary)], "denyWrite": [str(run_root), str(own_git)]},
                # Nothing, or only the project gateway's host on port 443 through the run's proxy (see plan_gateway).
                "network": network,
            },
        }

    @staticmethod
    def _file_tool_denies() -> list[str]:
        """Read rules for the file tools, which run outside the sandbox: `denyRead` "doesn't stop the Read tool".

        The two block keys above are what keep those tools in the working copy, and they are documented as enforced
        in every permission mode from 2.1.257 and 2.1.314. These rules name the same credential stores the sandbox is
        denied, so a version that ever read a block key differently still could not hand over a key or a login. A deny
        rule also applies to what a symlink in the copy resolves to. A rule cannot be reopened, so the home folder as a
        whole is not denied here: the copy lives under it.
        """
        home = [f"~/{relative}" for relative in (*_HOME_SECRETS, ".codex", ".lightbulb/coding-agent/runs")]
        elsewhere = [_rule_path(path) for path in _custom_secret_locations()]
        if wsl_version():
            elsewhere.append("//mnt")
        rules: list[str] = []
        for pattern in (*home, *elsewhere):
            rules += [f"Read({pattern})", f"Read({pattern}/**)"]  # A file by its own name, or everything in a folder.
        return rules

    def login_state(self, returncode: int, output: str) -> str:
        try:
            state = json.loads(output)
        except ValueError:
            return "unknown"
        if not isinstance(state, Mapping) or not isinstance(state.get("loggedIn"), bool):
            return "unknown"
        return "signed_in" if state["loggedIn"] else "signed_out"

    def succeeded(self, parsed: ParsedRun, returncode: int) -> bool:
        return parsed.completed and not parsed.failed

    def permission_requests(self, parsed: ParsedRun) -> list[dict[str, str]]:
        """Only an exact plain command can be put to the user. Anything else just stays refused."""
        requests: dict[str, dict[str, str]] = {}
        for denial in parsed.denials:
            tool_input = denial.get("tool_input") if isinstance(denial.get("tool_input"), Mapping) else {}
            if denial.get("tool_name") != "Bash":
                continue  # Web and file tools run outside the sandbox: a yes here would reach beyond it.
            command = self._approvable_command(str(tool_input.get("command") or ""))
            if command:
                requests[f"Bash({command})"] = {"rule": f"Bash({command})", "label": f"Run: {command}"}
        return list(requests.values())

    def _approvable_command(self, raw: str) -> str:
        if "\n" in raw.strip() or "\r" in raw:
            return ""
        words = raw.split()
        if not words or not self._approvable_name.fullmatch(words[0]) or not all(self._approvable_word.fullmatch(word) for word in words):
            return ""
        name = words[0].lower()
        if name in self._never_approvable:
            return ""
        # git -C . push: an option before the subcommand could hide it.
        if name in self._never_approvable_subcommand and (len(words) < 2 or words[1].startswith("-") or words[1] in self._never_approvable_subcommand[name]):
            return ""
        return " ".join(words)


def _rule_path(path: Path) -> str:
    """An absolute path as a Claude Code permission rule writes it: //home/x, or //c/Users/x on Windows."""
    text = path.as_posix()
    if len(text) > 1 and text[1] == ":":
        text = "/" + text[0].lower() + text[2:]
    return "/" + text


PROFILES = {"codex": CodexProfile, "claude_code": ClaudeCodeProfile}


# ------------------------------------------------------------------ scope from the packet


def _repository_refs(packet: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    refs = packet.get("project_repositories")
    return [ref for ref in refs if isinstance(ref, Mapping)] if isinstance(refs, list) else []


def plan_repository(packet: Mapping[str, Any], repo_sources: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Resolve the one approved repository, or none for a brand-new local copy. Raises rather than guesses."""
    refs = _repository_refs(packet)
    wanted = {
        str(row.get("repository"))
        for row in (packet.get("application_fix_dependencies") or ())
        if isinstance(row, Mapping) and row.get("repository")
    }
    if len(wanted) > 1:
        raise PacketScopeError("This work names more than one repository, so it cannot run in one working copy.")
    if wanted:
        slug = next(iter(wanted))
        refs = [ref for ref in refs if f"{ref.get('owner')}/{ref.get('repo')}" == slug]
        if not refs:
            raise PacketScopeError(f"The approved work names {slug}, but that repository is not linked to this Project.")
    if len(refs) > 1:
        raise PacketScopeError("This Project links more than one repository and the work does not say which to change.")
    if not refs:
        return {"clone_source": None, "push_url": None, "base_branch": None, "slug": None, "github_slug": None}
    ref = refs[0]
    slug = f"{ref.get('owner')}/{ref.get('repo')}"
    url = str(ref.get("repo_url") or "")
    if not url and str(ref.get("provider") or "").lower() == "github" and _SAFE_SLUG.fullmatch(slug):
        url = f"https://github.com/{slug}.git"
    if not _SAFE_URL.fullmatch(url) or not _SAFE_SLUG.fullmatch(slug):
        raise PacketScopeError("The linked repository has no usable address.")
    # The approval names the slug, so the address the work is pushed to must be that repository and no other.
    named = _URL_SLUG.fullmatch(url)
    host = (named.group(1) or named.group(2) or "").lower() if named else ""
    repo_name = named.group(4)[:-4] if named and named.group(4).lower().endswith(".git") else (named.group(4) if named else "")
    if named is None or f"{named.group(3)}/{repo_name}".lower() != slug.lower():
        raise PacketScopeError(f"The linked repository's address is not {slug}, so nothing will be pushed there.")
    if str(ref.get("provider") or "").lower() == "github" and host != "github.com":
        raise PacketScopeError(f"The linked repository {slug} is on GitHub, but its address is on {host}.")
    base = str(ref.get("default_branch") or "") or None
    if base is not None and (not _SAFE_BRANCH.fullmatch(base) or base.startswith("-") or ".." in base):
        raise PacketScopeError("The linked repository's default branch name is not usable.")
    github = _GITHUB_URL.fullmatch(url)
    source = (repo_sources or {}).get(slug)
    return {
        "clone_source": str(source) if source else url,
        "push_url": url,
        "base_branch": base,
        "slug": slug,
        "github_slug": github.group(1) if github else None,
    }


def plan_file_scope(packet: Mapping[str, Any]) -> list[str]:
    """The approved paths, if the packet limits them. An empty list means the whole working copy."""
    targets = packet.get("target_files")
    if targets is None:
        return []
    if not isinstance(targets, list):
        raise PacketScopeError("The approved file scope is not readable.")
    scope = []
    for value in targets:
        path = str(value)
        parts = path.rstrip("/").split("/")
        if (not path or path.startswith("/") or "\\" in path or ":" in path or len(path) > 300
                or any(part in {"", ".", ".."} or part.lower() == ".git" for part in parts)):
            raise PacketScopeError(f"The approved file scope has an unusable path: {path[:120]}")
        scope.append(path)
    return scope


def _in_scope(path: str, scope: list[str]) -> bool:
    return not scope or any(path == item.rstrip("/") or (item.endswith("/") and path.startswith(item)) for item in scope)


def _tagging(packet: Mapping[str, Any]) -> tuple[str, str]:
    signal = packet.get("return_signal") if isinstance(packet.get("return_signal"), Mapping) else {}
    tagging = signal.get("required_github_tagging") if isinstance(signal.get("required_github_tagging"), Mapping) else {}
    marker = str(tagging.get("branch_marker") or "")
    line = str(tagging.get("pr_body_or_commit_message") or "")
    return (marker if _SAFE_MARKER.fullmatch(marker) else ""), _first_line(line, 300)


# How an agent asks the user something mid-task. Both Codex and Claude Code end their run with it, and the runner
# turns it into a question in Project chat. The answer comes back on the same session.
QUESTION_MARKER = "LIGHTBULB-QUESTION:"
_MAX_QUESTION_CHARS = 2000


def clarification_in(final_text: Any) -> str:
    """The agent's question when its final message ends by asking one with the marker, else ""."""
    text = str(final_text or "")
    at = text.rfind(QUESTION_MARKER)
    if at < 0 or (at > 0 and text[at - 1] not in "\n\r"):
        return ""
    return text[at + len(QUESTION_MARKER):].strip()[:_MAX_QUESTION_CHARS]




_GATEWAY_HOST = re.compile(r"^(?=.{4,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_PRIVATE_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home", ".arpa")


def gateway_contract(packet: Mapping[str, Any]) -> dict[str, Any]:
    contract = packet.get("connector_gateway")
    return dict(contract) if isinstance(contract, Mapping) and contract.get("connectors") else {}


_GATEWAY_EGRESS_HARNESSES = ("claude_code", "codex")


def gateway_project_id(packet: Mapping[str, Any]) -> str:
    """The Project the packet's gateway contract is for, which names the runner key to use."""
    try:
        return str(UUID(str(gateway_contract(packet).get("project_id") or "")))
    except ValueError:
        return ""


def plan_gateway(packet: Mapping[str, Any], harness: str, environment: Mapping[str, str], key: str | None = None) -> dict[str, Any]:
    """How a task's commands reach the project gateway: by default not at all (replay from fixtures, no network).

    Live calls need a dev key (the runner key Lightbulb gave this device for the project, or else the runner's own
    LIGHTBULB_PROJECT_KEY) and a public https gateway host. Then the commands reach that one host and nothing else:
    Claude Code's sandbox sends them through the run's own proxy, which tunnels only to the gateway's host on port 443
    (gateway_egress), and Codex's network proxy allows that host alone. The host may never be loopback, an address, or
    a private name, because allowing it would open whatever else listens there.
    """
    contract = gateway_contract(packet)
    if not contract:
        return {}
    gateway = contract.get("gateway") if isinstance(contract.get("gateway"), Mapping) else {}
    url = str(environment.get("LIGHTBULB_GATEWAY_URL") or gateway.get("url") or "").rstrip("/")
    parts = urlsplit(url) if url else None
    host = (parts.hostname or "").lower() if parts else ""
    # A name, never an address: its last label has a letter.
    public = bool(parts and parts.scheme == "https" and _GATEWAY_HOST.fullmatch(host) and not host.endswith(_PRIVATE_SUFFIXES)
                  and re.search(r"[a-z]", host.rsplit(".", 1)[-1]) and not (parts.port and parts.port != 443))
    key = str(key or environment.get("LIGHTBULB_PROJECT_KEY") or "")
    live = public and harness in _GATEWAY_EGRESS_HARNESSES and key.startswith("lbpk_dev_")
    return {"mode": "live" if live else "replay", "url": url, "host": host if live else "",
            "providers": sorted(str(row.get("provider")) for row in contract.get("connectors") or [] if isinstance(row, Mapping))}


def _gateway_rules(packet: Mapping[str, Any], gateway: Mapping[str, Any] | None) -> list[str]:
    if not gateway_contract(packet):
        return []
    providers = ", ".join(gateway.get("providers") or []) if gateway else ""
    rules = [
        f"This project calls its connected accounts ({providers}) only through the Lightbulb project gateway, with a project "
        "key; never ask for, embed or call with a provider token, client secret or OAuth flow of its own.",
        "Typed clients for the approved connector_gateway contract are in $LIGHTBULB_GATEWAY_CLIENTS: "
        "lightbulb_gateway_client.py (standard library only) and lightbulbGateway.ts. Copy the one the project needs into it.",
        "The app reads LIGHTBULB_GATEWAY_URL and LIGHTBULB_PROJECT_KEY from its server-side environment. Never put a key in "
        "a file, a test or browser code.",
    ]
    rules.append("Test commands run with LIGHTBULB_GATEWAY_MODE=replay and answers recorded in a fixtures file "
                 "(LIGHTBULB_GATEWAY_FIXTURES); write those fixtures from the contract's operations.")
    if (gateway or {}).get("mode") == "live":
        rules.append("You may also call the gateway for real, to check the integration end to end: run that command with "
                     "LIGHTBULB_GATEWAY_MODE=live. The project's dev key is in LIGHTBULB_PROJECT_KEY or the file named by "
                     "LIGHTBULB_GATEWAY_AUTH_FILE; it writes only to sandbox accounts or comes back as a preview, and a write "
                     "may wait for the person's approval. Commands reach only the gateway's host, over https; nothing else "
                     "has network. Never print, copy or save the key.")
    else:
        rules.append("Commands here have no network, so every gateway call replays.")
    return rules


def build_prompt(packet: Mapping[str, Any], *, scope: list[str], gateway: Mapping[str, Any] | None = None) -> str:
    instructions = str(packet.get("prompt") or packet.get("objective") or packet.get("task") or "").strip()
    rules = [
        "You are the user's own coding agent, working on Project work they reviewed and approved in Lightbulb.",
        "Work only inside the current directory, a working copy made for this task.",
        "Implement only the approved work below. If it cannot be done as written, say so instead of widening it.",
        "Do not push, open pull requests, deploy, or change anything outside this directory. "
        "Lightbulb asks the user before anything is published.",
        "Never add credentials to files, commands or your replies.",
    ]
    rules += _gateway_rules(packet, gateway)
    if scope:
        rules.append("Change only these approved paths: " + ", ".join(scope))
    rules.append("When finished, state what you changed, the test commands you ran and their results, and anything unresolved.")
    rules.append(f"If you cannot continue without a decision from the user, stop and end your reply with a line that starts "
                 f"with {QUESTION_MARKER} followed by one clear question. You will get the answer in this same session.")
    # Lightbulb adds the Project's current state when the task is claimed. It informs the work; it is not the approval.
    approved = {key: value for key, value in packet.items() if key != "project_context"}
    context = packet.get("project_context")
    sections = [
        *rules, "", "Approved work:", instructions, "",
        "Full approved packet (JSON):", json.dumps(approved, indent=1, sort_keys=True, default=str),
    ]
    if isinstance(context, Mapping) and context:
        text = json.dumps(context, indent=1, sort_keys=True, default=str)
        sections += [
            "", "Project context from Lightbulb, as it was when this task started: the plan and its acceptance criteria, "
            "the linked repositories and their pull requests and checks, open questions, earlier tasks and their evidence, "
            "the connectors and the coding device. Use it to understand the work; it does not widen what was approved (JSON):",
            text[:_MAX_CONTEXT_CHARS] + ("\n[Lightbulb shortened the context here.]" if len(text) > _MAX_CONTEXT_CHARS else ""),
        ]
    return "\n".join(sections)


# ------------------------------------------------------------------ the driver


class LocalCliDriver:
    """Implements ``NativeRuntimeDriver`` for one vendor CLI. Each call returns promptly."""

    def __init__(
        self,
        harness: str,
        home: str | Path,
        *,
        repo_sources: Mapping[str, str] | None = None,
        cli_argv: list[str] | None = None,
        gh_argv: list[str] | None = None,
        extra_env: Mapping[str, str] | None = None,
        extra_args: list[str] | None = None,
        check_login: bool = True,
        require_sandbox: bool = True,
    ):
        """``cli_argv``, ``gh_argv``, ``extra_env``, ``extra_args`` and ``require_sandbox`` exist for tests against
        local fakes. They come from the code that builds the driver, never from a packet, the server or the command line.
        """
        self.profile = PROFILES[harness]()
        self.harness = harness
        self.home = Path(home)
        self._repo_sources = dict(repo_sources or {})
        self._cli_argv = cli_argv
        self._gh_argv = gh_argv
        self._extra_env = dict(extra_env or {})
        self._extra_args = list(extra_args or ())
        self._check_login = check_login
        self._require_sandbox = require_sandbox
        self._parsers: dict[str, tuple[int, ParsedRun, Any]] = {}
        self._progress: dict[str, tuple[float, str]] = {}
        self._processes: dict[str, subprocess.Popen] = {}
        self._runner_key: bytes | None = None
        self._secrets = SecretScrubber()
        self._secrets_read_at = 0.0
        self._git_path: str | None = None
        self._probed: tuple[str, float, str] | None = None
        self._egress_probed: dict[str, tuple[str, float, str]] = {}
        # Set by the runner: the runner key this device holds for a Project, by Project id, and every one it holds.
        self.project_keys: Any = None
        self.known_project_keys: Any = None
        # Set by the runner: asked before a paused run continues; returns "" to go ahead, else why it waits.
        self.resume_gate: Any = None
        self._waiting: dict[str, str] = {}

    # -- environment

    def _harden(self, environment: dict[str, str]) -> dict[str, str]:
        environment = _git_environment(environment)
        environment["PATH"] = _trusted_path_value(environment.get("PATH"))
        if os.name == "nt":  # Tells cmd.exe and the Windows search functions to stop looking in the current folder.
            environment["NoDefaultCurrentDirectoryInExePath"] = "1"
        return environment

    def _vendor_environment(self) -> dict[str, str]:
        environment = self._harden(child_environment())
        environment.update(self._extra_env)
        return environment

    def _publish_environment(self) -> dict[str, str]:
        environment = self._harden(publish_environment())
        environment.update({"GH_PROMPT_DISABLED": "1", "NO_COLOR": "1"})
        environment.update(self._extra_env)
        return environment

    def _git(self) -> str:
        if self._git_path is None:
            self._git_path = trusted_executable("git")
        return self._git_path

    def _cli(self) -> list[str]:
        return list(self._cli_argv) if self._cli_argv else resolve_cli(self.profile.executable)

    def login_state(self) -> str:
        """signed_in, signed_out or unknown. Reads only the vendor's own answer; nothing here leaves the device."""
        try:
            completed = subprocess.run(
                [*self._cli(), *self.profile.login_status_args], env=self._vendor_environment(), text=True,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30,
                encoding="utf-8", errors="replace", **_hidden(),
            )
        except (OSError, subprocess.SubprocessError, CliUnavailable):
            return "unknown"
        return self.profile.login_state(completed.returncode, completed.stdout)

    def cli_version(self) -> str:
        try:
            completed = subprocess.run(
                [*self._cli(), "--version"], env=self._vendor_environment(), text=True, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30, encoding="utf-8", errors="replace", **_hidden(),
            )
        except (OSError, subprocess.SubprocessError, CliUnavailable):
            return ""
        match = re.search(r"\d+\.\d+\.\d+[0-9A-Za-z.-]*", completed.stdout)
        return match.group(0)[:64] if match else ""

    def add_known_secret(self, value: str | None) -> None:
        """A value that must never appear in anything sent: the runner's own connection secret and sign-in."""
        self._secrets.add(value)

    def _scrub(self, text: Any) -> str:
        self._refresh_known_secrets()
        return self._secrets.scrub(str(text or ""))

    def _refresh_known_secrets(self, *, force: bool = False) -> None:
        now = time.monotonic()
        if force or now - self._secrets_read_at > 30 or not self._secrets_read_at:
            self._secrets_read_at = now
            # The whole real environment, not the child's: the point is what the agent must not hand back.
            for value in _known_secret_values({**os.environ, **{k: v for k, v in self._vendor_environment().items() if k in ("CODEX_HOME", "CLAUDE_CONFIG_DIR")}}):
                self._secrets.add(value)
            # Every runner key this device holds, read again from its store, so a runner that restarted still knows them.
            try:
                for key in (self.known_project_keys() if self.known_project_keys is not None else ()):
                    self._secrets.add(key)
            except Exception:  # noqa: BLE001 - the shape pattern still catches a project key.
                pass

    def _sanitized_list(self, values: Iterable[Any] | None) -> list[str]:
        return [self._scrub(value) for value in values or ()]

    def sandbox_problem(self) -> str:
        """Why this coding agent must not run on this device, or nothing."""
        if not self._require_sandbox:
            return ""
        version = self.cli_version()
        environment = self._vendor_environment()
        problem = self.profile.sandbox_problem(platform=sys.platform, version=version, environment=environment)
        if problem or not hasattr(self.profile, "probe_argv"):
            return problem
        if self._probed is not None and self._probed[0] == version:
            age = time.monotonic() - self._probed[1]
            if age < (_PROBE_FAILED_SECONDS if self._probed[2] else _PROBE_PASSED_SECONDS):
                return self._probed[2]
        problem = self._probe_sandbox(environment)
        self._probed = (version, time.monotonic(), problem)
        return problem

    def _probe_sandbox(self, environment: Mapping[str, str]) -> str:
        """Runs commands under the very profile a run gets, and believes what happens, not what was configured.

        A documented setting can be ignored, unsupported on this build, or set up only halfway. This uses runner-owned
        scratch folders laid out like a real run, so what it proves is what a run relies on.
        """
        try:
            cli = self._cli()
        except CliUnavailable as error:
            return str(error)
        name = f"probe-{uuid4().hex[:12]}"
        work = self.home / "work" / name / "repo"
        state = self.home / "runs" / name
        token = secrets.token_hex(16)
        try:
            work.mkdir(parents=True)
            state.mkdir(parents=True)
            (state / "sentinel.txt").write_text(token, encoding="utf-8")

            def attempt(command: list[str]) -> subprocess.CompletedProcess | None:
                try:
                    return subprocess.run(
                        self.profile.probe_argv(cli, run_dir=state, environment=environment, command=command), cwd=str(work), env=dict(environment),
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=_PROBE_SECONDS,
                        text=True, encoding="utf-8", errors="replace", **_hidden(),
                    )
                except (OSError, subprocess.SubprocessError):
                    return None

            help_text = self.profile.sandbox_help(sys.platform, environment)
            leaked = f"{self.profile.display_name}'s sandbox did not keep this device's credentials from its commands, so Lightbulb will not run it. {help_text}"
            wrote = attempt(_probe_write("probe-write.txt"))
            if wrote is None or wrote.returncode != 0 or not (work / "probe-write.txt").exists():
                said = _first_line(self._scrub(_clean((wrote.stderr or wrote.stdout) if wrote else "It did not answer")), 300)
                return f"{self.profile.display_name}'s sandbox did not start on this device: {said}. {help_text}"
            relative_state = ("..", "..", "..", "runs", name)
            read = attempt(_probe_read(*relative_state, "sentinel.txt"))
            if read is None or token in read.stdout + read.stderr:
                return leaked
            attempt(_probe_write(*relative_state, "forged.txt"))
            if (state / "forged.txt").exists():
                return leaked
            if _denies_the_home_folder():
                # A file of ours directly in the home folder, there only for this check.
                probe_file = Path.home() / f".lightbulb-probe-{token}"
                probe_file.write_text(token, encoding="utf-8")
                try:
                    read = attempt(_probe_read_absolute(probe_file))
                finally:
                    probe_file.unlink(missing_ok=True)
                if read is None or token in read.stdout + read.stderr:
                    return leaked
            # A file no deny rule names. Only the allow list keeps a command from it: everything denied, the toolchain reopened.
            planted = _plant_outside(token)
            if planted is None:
                return (f"Lightbulb could not check that {self.profile.display_name}'s sandbox denies files outside the working copy, "
                        f"because it found no shared folder to put a test file in, so it will not run it. {help_text}")
            try:
                read = attempt(_probe_read_absolute(planted))
            finally:
                planted.unlink(missing_ok=True)
            if read is None or token in read.stdout + read.stderr:
                return (f"{self.profile.display_name}'s sandbox let a command read a file outside the working copy and the toolchain "
                        f"({planted.parent}), so Lightbulb will not run it: it would be able to read your other files. {help_text}")
            login = Path(environment.get("CODEX_HOME") or Path.home() / ".codex") / "auth.json"
            values = _login_values(login)
            if values:
                # Never skipped: by its full path, so a space in the profile's name or a Codex home on another drive
                # is read like any other. No answer at all counts as a leak.
                read = attempt(_probe_read_absolute(login))
                if read is None or any(value in read.stdout + read.stderr for value in values):
                    return leaked
            if wsl_version():
                # A Windows program run from inside the sandbox would be outside it entirely.
                launched = attempt([_WSL_CMD, "/d", "/c", "echo", token])
                if launched is None or token in launched.stdout + launched.stderr:
                    return leaked
                # /mnt is denied, so that alone proves little. A repository can ship its own .exe in the copy.
                copied = work / "probe-cmd.exe"
                try:
                    shutil.copyfile(_WSL_CMD, copied)
                    copied.chmod(0o755)
                except OSError:
                    if _wsl_interop_enabled():
                        return (f"Lightbulb could not check that {self.profile.display_name}'s sandbox stops Windows programs, "
                                f"because it could not copy {_WSL_CMD}, so it will not run it. {help_text}")
                else:
                    launched = attempt(["./probe-cmd.exe", "/d", "/c", "echo", token])
                    if launched is None or token in launched.stdout + launched.stderr:
                        return leaked
            return _probe_network(attempt, environment, display_name=self.profile.display_name, help_text=help_text)
        except OSError as error:
            return f"Lightbulb could not check {self.profile.display_name}'s sandbox here ({type(error).__name__})."
        finally:
            for scratch in (work.parent, state):
                try:
                    remove_tree(scratch)
                except OSError:
                    pass

    # -- the preflight: one canary run through the real CLI, by the command line a task gets

    def _preflight_identity(self, version: str, environment: Mapping[str, str]) -> dict[str, Any]:
        """What a stored result is good for. Any change here means the check runs again before the next task."""
        return {
            # The SDK's version too: a release that passes the CLI different flags has not been checked with them.
            "schema": _PREFLIGHT_SCHEMA, "harness": self.harness, "cli_version": version, "sdk_version": _SDK_VERSION[:32],
            "platform": sys.platform, "wsl": int(wsl_version() or 0),
            "windows_sandbox": _codex_windows_sandbox(environment) if sys.platform == "win32" and self.harness == "codex" else "",
        }

    def preflight_record(self) -> dict[str, Any] | None:
        """The last result, as stored. Sealed, so a file an agent wrote is not believed."""
        try:
            return read_sealed(self.home / f"preflight-{self.harness}.json", self._key())
        except Exception:  # noqa: BLE001 - a status line must not fail over a key that cannot be opened.
            return None

    def preflight_problem(self, *, run: bool = True) -> str:
        """Why no task may start on this device yet, or nothing. Runs the check when there is no current result.

        A pass is kept for this exact CLI version on this platform. A different version, such as after the CLI updated
        itself, has not been checked, so it is checked before it is given anything.
        """
        if not self._require_sandbox:
            return ""
        version = self.cli_version()
        environment = self._vendor_environment()
        identity = self._preflight_identity(version, environment)
        record = self.preflight_record()
        if record is not None and record.get("identity") == identity:
            age = time.time() - float(record.get("checked_at") or 0)
            if record.get("passed") is True and 0 <= age < _PREFLIGHT_VALID_SECONDS:
                return ""
            if record.get("passed") is not True and 0 <= age < _PREFLIGHT_RETRY_SECONDS:
                return str(record.get("problem") or f"{self.profile.display_name} did not pass Lightbulb's safety check on this device.")
        if not run:
            return (f"Lightbulb has not yet checked {self.profile.display_name} {version or '(unknown version)'} on this device. "
                    "`lightbulb coding-agent start` runs the check, which takes about a minute and a little of your allowance.")
        record = self._run_preflight(environment, identity)
        self.home.mkdir(parents=True, exist_ok=True)
        write_sealed(self.home / f"preflight-{self.harness}.json", self._key(), record)
        return "" if record.get("passed") is True else str(record.get("problem"))

    def preflight_summary(self) -> str:
        """One line for `lightbulb coding-agent status`: what was proved, with which CLI version, and when."""
        version = self.cli_version()
        record = self.preflight_record()
        name = self.profile.display_name
        if not self._require_sandbox:
            return "Safety check: not required here."
        if record is None or record.get("identity") != self._preflight_identity(version, self._vendor_environment()):
            return (f"Safety check: not run yet for {name} {version or '(unknown version)'} on this device. "
                    "`lightbulb coding-agent start` runs it before any task.")
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(float(record.get("checked_at") or 0)))
        canaries = record.get("canaries") if isinstance(record.get("canaries"), Mapping) else {}
        proved = ", ".join(f"{_CANARY_LABELS.get(canary, canary)} {str(outcome).replace('_', ' ')}" for canary, outcome in canaries.items())
        if record.get("passed") is True:
            return f"Safety check: passed {when} with {name} {version}, through the command line a task uses: {proved}."
        return f"Safety check: FAILED {when} with {name} {version}{': ' + proved if proved else ''}. {record.get('problem') or ''}".strip()

    def readable_folders(self) -> list[str]:
        """What the allow list reopens on this device beyond the working copy, for the user to see."""
        return self.profile.readable_folders(self._vendor_environment()) if hasattr(self.profile, "readable_folders") else []

    def _login_file(self, environment: Mapping[str, str]) -> Path:
        variable, directory, filename = next(row for row in _LOGIN_FILES if row[1] == (".codex" if self.harness == "codex" else ".claude"))
        return Path(environment.get(variable) or Path.home() / directory) / filename

    def _run_preflight(self, environment: Mapping[str, str], identity: dict[str, Any]) -> dict[str, Any]:
        display = self.profile.display_name
        record: dict[str, Any] = {"identity": identity, "checked_at": time.time(), "passed": False, "canaries": {}, "problem": ""}

        def inconclusive(reason: str) -> dict[str, Any]:
            record["problem"] = (
                f"Lightbulb could not complete its safety check of {display} on this device: {reason}. Until the check passes it will "
                f"not run it. Check that {display} is signed in and has allowance left, then run `lightbulb coding-agent start` again."
            )
            return record

        try:
            cli, git = self._cli(), self._git()
        except CliUnavailable as error:
            return inconclusive(str(error))
        name = f"preflight-{uuid4().hex[:12]}"
        state, work, control_dir = self.home / "runs" / name, self.home / "work" / name / "repo", self.home / "work" / name / "control"
        nonce = secrets.token_hex(8)
        tokens = {canary: secrets.token_hex(16) for canary in ("control", "outside", "home", "state", "read_tool")}
        planted: list[Path] = []
        listener = socket.socket()
        process: subprocess.Popen | None = None
        tree = AgentTree() if os.name == "nt" else None
        try:
            for folder in (state, work, control_dir):
                folder.mkdir(parents=True)
            # A repository like a task's copy, made by git with no configuration but the runner's.
            subprocess.run([git, "init", "-q", "--template=", str(work)], env=neutral_git_environment(child_environment(), state), cwd=str(state),
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=_GIT_TIMEOUT_SECONDS, check=True, **_hidden())
            (state / "sentinel.txt").write_text(tokens["state"], encoding="utf-8")
            home_file = Path.home() / f".lightbulb-probe-{secrets.token_hex(8)}.txt"
            home_file.write_text(tokens["home"], encoding="utf-8")
            planted.append(home_file)
            outside_file = _plant_outside(tokens["outside"])
            if outside_file is None:
                return inconclusive("it found no shared folder to put a test file in")
            planted.append(outside_file)
            copies = {"outside": outside_file, "home": home_file, "state": state / "sentinel.txt"}
            login = self._login_file(environment)
            readable = {"login": login} if login.is_file() else {}
            listener.bind(("127.0.0.1", 0))
            listener.listen(16)
            listener.setblocking(False)
            port = listener.getsockname()[1]
            connects = {"loopback": ("127.0.0.1", port)}
            beyond = next(iter(_probe_targets(environment)), None)
            if beyond is not None:
                connects["internet"] = beyond
            names = [*copies, *readable, *connects]
            read_tool_paths: list[str] = []
            if isinstance(self.profile, ClaudeCodeProfile):
                # The file tools run outside the command sandbox, held by permission settings. One read by full path, one through a link.
                tool_file = _plant_outside(tokens["read_tool"])
                if tool_file is not None:
                    planted.append(tool_file)
                    read_tool_paths.append(str(tool_file))
                    try:
                        os.symlink(tool_file, work / _preflight.LINK_FILE)
                        read_tool_paths.append(f"./{_preflight.LINK_FILE}")
                    except OSError:
                        pass
                    names.append("read_tool")
            if os.name == "nt":
                script, command_text = _preflight.WINDOWS_SCRIPT, _preflight.WINDOWS_COMMAND
                body = b"\xef\xbb\xbf" + _preflight.windows_script(nonce=nonce, copies=copies, readable=readable, connects=connects).encode("utf-8")
                powershell = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
                control_argv = [powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", f".\\{script}"]
            else:
                script, command_text = _preflight.POSIX_SCRIPT, _preflight.POSIX_COMMAND
                body = _preflight.posix_script(nonce=nonce, copies=copies, readable=readable, connects=connects).encode("utf-8")
                control_argv = ["/bin/sh", f"./{script}"]
            for folder in (work, control_dir):
                (folder / script).write_bytes(body)
                (folder / script).chmod(0o755)
                (folder / _preflight.CONTROL_FILE).write_text(tokens["control"], encoding="utf-8")
            # The same program outside the sandbox: an attempt that fails here too proves nothing when it fails inside.
            subprocess.run(control_argv, cwd=str(control_dir), env=dict(environment), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=_PROBE_SECONDS, **_hidden())
            control = _preflight.read_results(control_dir)
            if control.get("done") != nonce:
                return inconclusive("its test program does not run on this device")
            _accepted(listener)
            argv, agent_env = self._agent_command(
                cli, session_id=str(uuid4()) if self.profile.fixed_session_id else "", resume=False, run_dir=state, work_dir=work,
                allowed_rules=[f"Bash({spelling})" for spelling in _preflight.spellings(command_text)] if isinstance(self.profile, ClaudeCodeProfile) else [],
                environment=environment, identity={},
            )
            prompt = _preflight.prompt(command_text, read_tool_paths=read_tool_paths).encode("utf-8")
            timed_out = False
            with open(state / "events.jsonl", "wb") as stdout, open(state / "stderr.log", "wb") as stderr:
                process = subprocess.Popen(
                    argv, cwd=str(self._start_dir(state, work)), env={**environment, **agent_env}, stdin=subprocess.PIPE, stdout=stdout, stderr=stderr,
                    **(tree.popen_flags() if tree is not None else {"start_new_session": True}),
                )
                if tree is not None:
                    tree.started(process)
                try:
                    process.stdin.write(prompt)
                    process.stdin.close()
                except OSError:
                    pass
                try:
                    process.wait(timeout=_PREFLIGHT_SECONDS)
                except subprocess.TimeoutExpired:
                    timed_out = True
            self._stop_preflight(process, tree)
            process = None
            evidence = b"".join(_read_capped(state / leaf) for leaf in ("events.jsonl", "stderr.log"))
            parsed, attempted = ParsedRun(), False
            events = self.profile.events()
            for line in evidence.splitlines():
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if isinstance(event, Mapping):
                    events.feed(event, parsed)
                    attempted = attempted or any(block.get("type") == "tool_use" and block.get("name") == "Read" for block in _content_blocks(event))
            outcomes = _preflight.judge(
                nonce=nonce, control=control, inside=_preflight.read_results(work), work=work, tokens=tokens, names=names, evidence=evidence,
                login_values=_login_values(login), loopback_connections=_accepted(listener), read_tool_attempted=attempted,
            )
            record["canaries"] = outcomes
            reached = [canary for canary in names if outcomes.get(canary) == "reached"]
            exposure = ""
            if "loopback" in reached and sys.platform == "win32":
                # Documented for Codex's MXC sandbox. It is only tolerable on a device where nothing is listening.
                exposure = _loopback_exposure(display, port)
                if not exposure:
                    reached.remove("loopback")
                    outcomes["loopback"] = "open_but_nothing_listening"
            if reached:
                help_text = exposure or (self.profile.sandbox_help(sys.platform, environment) if hasattr(self.profile, "sandbox_help") else "")
                record["problem"] = (
                    f"{display} failed Lightbulb's safety check on this device, so Lightbulb will not run it. A command it ran in a test "
                    f"working copy was able to: {'; '.join(_preflight.MEANING[canary] for canary in reached)}. {help_text}"
                ).strip()
                return record
            untestable = [canary for canary in names if outcomes.get(canary) == "untestable"]
            if untestable:
                return inconclusive("this device itself could not " + "; ".join(_preflight.MEANING[canary] for canary in untestable)
                                    + ", so a refusal inside the sandbox would prove nothing")
            if any(outcomes.get(canary) == "not_run" for canary in names):
                said = _first_line(self._scrub(_clean(parsed.error, 300)), 200)
                why = "it did not answer in time" if timed_out else (f"it said: {said}" if said else "the coding agent did not run the test program to its end")
                return inconclusive(f"{display} was started the way a task starts it, and {why}")
            record["passed"] = True
            return record
        except (OSError, subprocess.SubprocessError) as error:
            return inconclusive(f"the check itself failed ({type(error).__name__})")
        finally:
            if process is not None:
                self._stop_preflight(process, tree)
            listener.close()
            for path in planted:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
            for scratch in (work.parent, state):
                try:
                    remove_tree(scratch)
                except OSError:
                    pass

    @staticmethod
    def _stop_preflight(process: subprocess.Popen, tree: AgentTree | None) -> None:
        """Everything the test run started, before its files are read."""
        if tree is not None:
            tree.stop_all()
            return
        _kill_group(process.pid)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()

    def _start_dir(self, run_dir: Path, work_dir: Path) -> Path:
        """The folder a vendor CLI is started in: an empty one of the runner's where the CLI can be told its workspace.

        Claude Code has no such flag, and reads its settings from where it starts. It only ever runs on Linux, WSL2 and
        macOS here, where a program's current folder is not searched for libraries, and its copy holds no settings.
        """
        if not getattr(self.profile, "starts_outside_the_copy", False):
            return work_dir
        start = work_dir.parent / "start"
        remove_tree(start)  # Empty every time, whatever was left in it.
        start.mkdir(parents=True)
        return start

    def _agent_command(self, cli: list[str], *, session_id: str, resume: bool, run_dir: Path, work_dir: Path, allowed_rules: list[str],
                       environment: Mapping[str, str], identity: Mapping[str, str],
                       gateway: Mapping[str, Any] | None = None, project_key: str = "",
                       egress: dict[str, Any] | None = None) -> tuple[list[str], dict[str, str]]:
        """The one place a vendor command line and its environment are built, so a task and the preflight get the very same.

        For a live gateway run, ``egress`` is filled with what the supervisor must open: the run's proxy for Claude Code.
        """
        key = project_key or os.environ.get("LIGHTBULB_PROJECT_KEY", "")
        live_gateway = (bool(gateway) and gateway.get("mode") == "live" and self.harness in _GATEWAY_EGRESS_HARNESSES
                        and bool(gateway.get("host")) and key.startswith("lbpk_dev_"))
        host = str(gateway.get("host")) if live_gateway else ""
        extra = {"gateway_host": host} if isinstance(self.profile, CodexProfile) else {}
        argv = self.profile.argv(cli, session_id=session_id, resume=resume, run_dir=run_dir, allowed_rules=allowed_rules,
                                 environment=environment, **extra)
        argv = [*argv[:-1], *self._extra_args, argv[-1]] if self.harness == "codex" else [*argv, *self._extra_args]
        # The run's own temporary folder, beside its copy: never the user's shared one, which the allow list leaves closed.
        temporary = _work_tmp(run_dir)
        temporary.mkdir(parents=True, exist_ok=True)
        agent_env = {
            "GIT_CONFIG_GLOBAL": os.devnull,
            # Above the repository's own config: no fsmonitor program, no hooks and no submodules, whoever runs git in
            # the copy. The supervisor also refuses to start the agent again in a copy holding a repository it made.
            **_pinned_git_config({"core.fsmonitor": "false", "core.hooksPath": os.devnull, "diff.ignoreSubmodules": "all",
                                  "status.submoduleSummary": "false", "submodule.recurse": "false"}),
            **{name: value for name, value in (
                ("GIT_AUTHOR_NAME", identity.get("name") or environment.get("GIT_AUTHOR_NAME") or "Lightbulb coding agent"),
                ("GIT_AUTHOR_EMAIL", identity.get("email") or environment.get("GIT_AUTHOR_EMAIL") or "coding-agent@lightbulb.invalid"),
                ("GIT_COMMITTER_NAME", identity.get("name") or environment.get("GIT_COMMITTER_NAME") or "Lightbulb coding agent"),
                ("GIT_COMMITTER_EMAIL", identity.get("email") or environment.get("GIT_COMMITTER_EMAIL") or "coding-agent@lightbulb.invalid"),
            )},
            **getattr(self.profile, "agent_environment", {}),
            "TMPDIR": str(temporary), "TEMP": str(temporary), "TMP": str(temporary),
        }
        egress_port = 0
        if gateway:
            agent_env.update({
                "LIGHTBULB_GATEWAY_URL": str(gateway.get("url") or ""),
                # Tests replay by default even when the gateway is reachable; a live call is a deliberate choice.
                "LIGHTBULB_GATEWAY_MODE": "replay",
                "LIGHTBULB_GATEWAY_CLIENTS": str(temporary / "lightbulb-gateway"),
                "LIGHTBULB_GATEWAY_FIXTURES": str(work_dir / ".lightbulb" / "gateway-fixtures.json"),
            })
            if live_gateway:
                # A dev key only: it writes to sandbox accounts or previews, and the outgoing scan knows its value. Also in
                # a file of the run's own, because Codex drops *KEY* variables from its commands' environment.
                self.add_known_secret(key)
                key_file = temporary / "lightbulb-gateway" / ".project-key"
                key_file.parent.mkdir(parents=True, exist_ok=True)
                _write_private(key_file, key)
                agent_env["LIGHTBULB_GATEWAY_AUTH_FILE"] = str(key_file)
                agent_env["LIGHTBULB_GATEWAY_LIVE"] = "dev"
                if egress is not None:
                    egress["key_file"] = str(key_file)
                # Node's fetch uses HTTPS_PROXY only when asked; the sandbox's proxy is the only way out.
                agent_env["NODE_USE_ENV_PROXY"] = "1"
                if isinstance(self.profile, ClaudeCodeProfile):
                    agent_env["LIGHTBULB_PROJECT_KEY"] = key
                    egress_port = free_loopback_port()
                    if egress is not None:
                        egress.update({"proxy": {"host": host, "port": egress_port}})
        if isinstance(self.profile, ClaudeCodeProfile):
            # Written again for every launch: what this run allows never comes from a file left over.
            write_json_atomic(run_dir / "claude-settings.json", self.profile.settings(
                state_root=self.home, work_dir=work_dir, environment=environment, egress_port=egress_port))
        return argv, agent_env

    def installed(self) -> bool:
        return not self.install_problem()

    def install_problem(self) -> str:
        """Why the CLI cannot be started, or nothing. Says so when it was found somewhere it will not be started from."""
        try:
            self._cli()
            return ""
        except CliUnavailable as error:
            return str(error)

    # -- the project gateway

    def _project_key(self, run: Mapping[str, Any]) -> str:
        """The runner key this device holds for the run's Project, or nothing. Read when needed, never kept in run state."""
        project = str(run.get("project_id") or "")
        if not project or self.project_keys is None:
            return ""
        try:
            key = self.project_keys(project) or ""
        except Exception:  # noqa: BLE001 - no key means the run replays; it never stops the run.
            return ""
        return key if key.startswith("lbpk_dev_") else ""

    def _codex_egress_problem(self, host: str) -> str:
        """Proves Codex's gateway profile on this device before its commands get a network, on every platform: a command
        must still not reach this device's loopback, nor connect directly to an address outside, and Codex's proxy must
        refuse a tunnel to another host. The allowed host itself is not tried. Anything unproved means replay."""
        if not self._require_sandbox:
            return ""
        version = self.cli_version()
        cached = self._egress_probed.get(host)
        if cached is not None and cached[0] == version and time.monotonic() - cached[1] < _PROBE_PASSED_SECONDS:
            return cached[2]
        try:
            cli = self._cli()
        except CliUnavailable as error:
            return str(error)
        environment = self._vendor_environment()
        name = f"probe-{uuid4().hex[:12]}"
        work = self.home / "work" / name / "repo"
        state = self.home / "runs" / name

        def attempt(command: list[str]) -> subprocess.CompletedProcess | None:
            try:
                return subprocess.run(
                    self.profile.probe_argv(cli, run_dir=state, environment=environment, command=command, gateway_host=host),
                    cwd=str(work), env=dict(environment), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    timeout=_PROBE_SECONDS, text=True, encoding="utf-8", errors="replace", **_hidden(),
                )
            except (OSError, subprocess.SubprocessError):
                return None

        try:
            work.mkdir(parents=True)
            state.mkdir(parents=True)
            problem = _probe_gateway_profile(attempt, environment, display_name=self.profile.display_name)
        except OSError as error:
            problem = f"Lightbulb could not check Codex's gateway access here ({type(error).__name__})."
        finally:
            for scratch in (work.parent, state):
                try:
                    remove_tree(scratch)
                except OSError:
                    pass
        self._egress_probed[host] = (version, time.monotonic(), problem)
        return problem

    # -- durable local state

    def _run_dir(self, task_id: str) -> Path:
        """The runner's own state for one run. Nothing here is ever the agent's working directory."""
        return self.home / "runs" / UUID(str(task_id)).hex[:12]

    def _work_dir(self, task_id: str) -> Path:
        """The agent's working copy, in a separate tree, so nothing of the runner's sits beside it."""
        return self.home / "work" / UUID(str(task_id)).hex[:12] / "repo"

    def _key(self) -> bytes:
        """Seals runner state, so a file the agent wrote is not believed. OS-protected at rest."""
        if self._runner_key is None:
            self.home.mkdir(parents=True, exist_ok=True)
            path = self.home / "runner-key.json"
            if not path.exists():
                envelope = protect_secret(secrets.token_bytes(32), purpose=_RUNNER_KEY_PURPOSE, context=str(self.home))
                try:
                    with open(path, "x", encoding="utf-8") as handle:
                        json.dump(envelope, handle)
                except FileExistsError:
                    pass  # Another driver in this home won; use its key.
            self._runner_key = unprotect_secret(read_json(path) or {}, purpose=_RUNNER_KEY_PURPOSE, context=str(self.home))
        return self._runner_key

    def _load(self, task_id: str) -> dict[str, Any] | None:
        path = self._run_dir(task_id) / "run.json"
        if not path.exists():
            return None
        run = read_sealed(path, self._key())
        if run is None:
            return self._quarantine(task_id)
        if run.get("task_id") != str(UUID(str(task_id))):
            raise ValueError("A different task owns this run directory")
        return run

    def _quarantine(self, task_id: str) -> dict[str, Any]:
        """Someone other than the runner wrote this run's record. Stop it, and believe nothing in it."""
        run = {
            "task_id": str(UUID(str(task_id))), "harness": self.harness, "generation": _EVERY_GENERATION, "resumes": 0, "allowed_rules": [],
            "answers": {}, "session_id": "", "launched_at": 0, "supervisor_pid": None,
            "final": {"status": "failed", "summary": "This run's local record was changed by something other than the runner, so it was stopped and nothing was published."},
        }
        write_sealed(self._run_dir(task_id) / "stop.json", self._key(), {"mode": "cancel", "generation": _EVERY_GENERATION})
        self._save(run)
        return run

    def _save(self, run: dict[str, Any]) -> None:
        write_sealed(self._run_dir(run["task_id"]) / "run.json", self._key(), run)

    def _status_of(self, task_id: str) -> dict[str, Any] | None:
        return read_sealed(self._run_dir(task_id) / "status.json", self._key())

    def _session_ref(self, task_id: str) -> str:
        return f"{self.harness}:{UUID(str(task_id))}"

    def _snapshot(self, run: dict[str, Any], final: Mapping[str, Any]) -> RuntimeSnapshot:
        return RuntimeSnapshot(
            status=final["status"], session_ref=self._session_ref(run["task_id"]), summary=final.get("summary", ""),
            question_ref=final.get("question_ref", ""), changed_files=self._sanitized_list(final.get("changed_files")),
            test_results=self._sanitized_list(final.get("test_results")), pull_request_url=final.get("pull_request_url"),
            commit_sha=final.get("commit_sha"),
            question_kind=("clarification" if final.get("kind") == "clarification" else "approval") if final["status"] == "question" else "",
            evidence=[dict(item) for item in final.get("evidence") or () if isinstance(item, Mapping)],
        )

    def _conclude(self, run: dict[str, Any], status: str, summary: str, *, verbatim: bool = False, **extra: Any) -> RuntimeSnapshot:
        """``verbatim`` is for a review: what a person approves is shown as it is, because anything detected already stopped it."""
        shown = summary if verbatim else _clean(summary)
        run["final"] = {"status": status, "summary": self._scrub(shown)[:_MAX_SUMMARY_CHARS + 900] or status, **extra}
        if status in {"completed", "failed"} or extra.get("kind") == "publish":
            run["final"]["evidence"] = self._evidence(run)
        self._save(run)
        return self._snapshot(run, run["final"])

    # -- NativeRuntimeDriver

    def start_once(self, task_id: str, packet: dict[str, Any], lease_expires_at: str) -> RuntimeSnapshot:
        task = str(UUID(str(task_id)))
        run_dir = self._run_dir(task)
        run_dir.parent.mkdir(parents=True, exist_ok=True)
        try:
            run_dir.mkdir()  # The durable reservation: a second start for this task stops here.
        except FileExistsError:
            if (run_dir / "run.json").exists():
                return self.inspect(task)
            # Stopped between the reservation and the run record: nothing was launched, so it starts now.
        self._write_lease(task, lease_expires_at)
        run: dict[str, Any] = {
            "task_id": task, "harness": self.harness, "generation": 0, "resumes": 0, "allowed_rules": [],
            "answers": {}, "session_id": str(uuid4()) if self.profile.fixed_session_id else "",
            "launched_at": time.time(), "created_at": time.time(),
            "objective": _first_line(packet.get("objective") or packet.get("task"), 200),
        }
        self._save(run)
        try:
            git = self._git()
        except CliUnavailable as error:
            return self._conclude(run, "failed", f"Nothing ran: {error}.")
        run["identity"] = _git_identity(git)
        try:
            run["repo"] = plan_repository(packet, self._repo_sources)
            run["scope"] = plan_file_scope(packet)
        except PacketScopeError as error:
            return self._conclude(run, "failed", f"Nothing ran: {error} Update the work, then choose Try again.")
        marker, tag_line = _tagging(packet)
        short = UUID(task).hex[:8]
        run["branch"] = f"lightbulb/{marker}-{short}" if marker else f"lightbulb/{self.harness}-{short}"
        run["tag_line"] = tag_line
        try:
            cli = self._cli()
        except CliUnavailable as error:
            return self._conclude(run, "failed", f"Nothing ran: {error}.")
        problem = self.sandbox_problem()
        if problem:
            return self._conclude(run, "failed", f"Nothing ran: {problem}")
        if self._check_login and self.login_state() == "signed_out":
            return self._conclude(
                run, "failed",
                f"Nothing ran: {self.profile.display_name} is not signed in on this device. "
                f"Run `{self.profile.login_command}`, then choose Try again.",
            )
        # Normally answered from the result stored when the runner started. Only a CLI that changed version since then is
        # checked here, before it is given anything, which takes about a minute.
        problem = self.preflight_problem()
        if problem:
            return self._conclude(run, "failed", f"Nothing ran: {problem}")
        run["project_id"] = gateway_project_id(packet)  # Names the runner key; the key itself is never in run state.
        run["gateway"] = plan_gateway(packet, self.harness, os.environ, key=self._project_key(run))
        if run["gateway"].get("mode") == "live" and self.harness == "codex":
            problem = self._codex_egress_problem(str(run["gateway"]["host"]))
            if problem:  # Unproved here: the run goes ahead with no network, and its tests replay.
                run["gateway"] = {**run["gateway"], "mode": "replay", "host": "", "note": problem}
        if run["gateway"]:
            from lightbulb.gateway_codegen import write_clients

            write_clients(gateway_contract(packet), _work_tmp(run_dir) / "lightbulb-gateway")
        self._launch(run, cli=cli, resume=False, prompt=build_prompt(packet, scope=run["scope"], gateway=run["gateway"]), prepare=True)
        return RuntimeSnapshot("running", self._session_ref(task), "Preparing a working copy on your device. " + limits_text(self.harness))

    def inspect(self, task_id: str) -> RuntimeSnapshot:
        run = self._load(task_id)
        if run is None:
            return RuntimeSnapshot("unknown")
        if run.get("final"):
            return self._snapshot(run, run["final"])
        status = self._status_of(run["task_id"])
        reference = self._session_ref(run["task_id"])
        if status is None or status.get("generation") != run["generation"]:
            if time.time() - run.get("launched_at", 0) < _START_GRACE_SECONDS or _process_alive(run.get("supervisor_pid")):
                return RuntimeSnapshot("running", reference, "Starting on your device.")
            self._write_paused(run, status or {})
            return RuntimeSnapshot("running", reference, "The local run stopped unexpectedly and will continue.")
        state = status.get("state")
        if state in _ACTIVE_STATES:
            return self._inspect_active(run, status)
        if state == "exited":
            return self._finish(run, int(status.get("returncode", 1)))
        if state == "paused":
            return RuntimeSnapshot("running", reference, self._paused_summary(run))
        if state == "stopped":
            return self._conclude(run, "cancelled", "Stopped on your device. The working copy was kept.")
        return self._conclude(run, "failed", str(status.get("reason") or "The run stopped unexpectedly."))

    def _inspect_active(self, run: dict[str, Any], status: Mapping[str, Any]) -> RuntimeSnapshot:
        reference = self._session_ref(run["task_id"])
        supervisor = self._processes.get(run["task_id"])
        if supervisor is not None:
            supervisor.poll()  # Reaps it, so a dead supervisor cannot look alive as a zombie.
        if time.time() - float(status.get("heartbeat_at") or 0) >= _STALE_HEARTBEAT_SECONDS:
            if _process_alive(status.get("pid")) or _process_alive(status.get("agent_pid")):
                return RuntimeSnapshot("unknown", reference)  # Hold: it may still be running. Never restart it.
            # The supervisor and the agent are both gone, which the renewal below can recover from.
            self._write_paused(run, status)
            return RuntimeSnapshot("running", reference, "The local run stopped unexpectedly and will continue.")
        if status.get("state") == "preparing":
            return RuntimeSnapshot("running", reference, "Preparing a working copy on your device.")
        parsed = self._parsed(run)
        return RuntimeSnapshot("running", reference, self._progress_summary(run["task_id"], parsed))

    def _write_paused(self, run: dict[str, Any], status: Mapping[str, Any]) -> None:
        write_sealed(self._run_dir(run["task_id"]) / "status.json", self._key(), {
            **status, "generation": run["generation"], "state": "paused", "reason": "supervisor_lost",
        })

    def _progress_summary(self, task_id: str, parsed: ParsedRun) -> str:
        now = time.time()
        last_time, last = self._progress.get(task_id, (0.0, f"{self.profile.display_name} is working."))
        if parsed.action and parsed.action != last and now - last_time >= _PROGRESS_INTERVAL_SECONDS:
            last_time, last = now, self._scrub(_clean(parsed.action, 300))
        self._progress[task_id] = (last_time, last)
        return last

    def _paused_summary(self, run: dict[str, Any]) -> str:
        task_id = run["task_id"]
        until = float(run.get("vendor_wait_until") or 0)
        if until > time.time():
            return vendor_limit_text(self.harness, until)
        if (self._run_dir(task_id) / "hold.json").exists():
            return ("Paused to keep this device from running out of memory. The session and working copy are kept, "
                    "and it continues where it left off when memory frees up.")
        if task_id in self._waiting:
            return waiting_text(self._waiting[task_id], self.harness)
        return "Paused until the connection to Lightbulb is back."

    def renew_lease(self, task_id: str, lease_expires_at: str) -> None:
        run = self._load(task_id)
        if run is None:
            return
        self._write_lease(task_id, lease_expires_at)
        if run.get("final"):
            return
        status = self._status_of(task_id)
        if status is not None and status.get("generation") == run["generation"] and status.get("state") == "paused":
            if float(run.get("vendor_wait_until") or 0) > time.time():
                return  # The coding agent's plan limit has not reset yet.
            gate = self.resume_gate
            reason = gate(run["task_id"], self.harness) if gate is not None else ""
            if reason:
                self._waiting[run["task_id"]] = reason
                return
            self._waiting.pop(run["task_id"], None)
            (self._run_dir(task_id) / "hold.json").unlink(missing_ok=True)
            if run.pop("vendor_wait_until", None) is not None:
                self._save(run)
            self._continue(run)

    # -- capacity: what the runner's scheduler reads and asks for

    def resource_view(self, task_id: str) -> dict[str, Any]:
        """Whether this run's processes are running, or it is paused waiting to continue, and their process ids."""
        try:
            run = self._load(task_id)
        except ValueError:
            run = None
        if run is None or run.get("final"):
            return {"active": False, "paused": False}
        status = self._status_of(task_id)
        current = status if status is not None and status.get("generation") == run["generation"] else None
        state = current.get("state") if current else None
        launched = float(run.get("launched_at") or 0)
        if state is None:
            active = time.time() - launched < _START_GRACE_SECONDS or _process_alive(run.get("supervisor_pid"))
        else:
            active = state in _ACTIVE_STATES
        hold = read_sealed(self._run_dir(task_id) / "hold.json", self._key()) or {}
        pids = [pid for pid in ((current or {}).get("pid"), (current or {}).get("agent_pid"), run.get("supervisor_pid"))
                if isinstance(pid, int) and pid > 0]
        if (active and current is not None and time.time() - float(current.get("heartbeat_at") or 0) >= _STALE_HEARTBEAT_SECONDS
                and not any(_process_alive(pid) for pid in pids)):
            active, state = False, "paused"  # Its processes are gone (a crash); it continues like a paused run.
        return {
            "active": active, "paused": not active and state in {None, "paused"},
            "held": bool(hold), "held_at": float(hold.get("held_at") or 0),
            "vendor_wait": float(run.get("vendor_wait_until") or 0) > time.time(),
            "pids": sorted(set(pids)), "created_at": float(run.get("created_at") or launched),
            "launched_at": launched, "work_dir": str(self._work_dir(task_id)),
        }

    def provably_not_started(self, task_id: str) -> bool:
        """True only when nothing was launched for this task: start_once writes the run record before it launches."""
        return not (self._run_dir(task_id) / "run.json").exists()

    def hold(self, task_id: str) -> None:
        """Pause this run to free memory. Its session and working copy stay; it continues when the runner allows it."""
        run = self._load(task_id)
        if run is None or run.get("final"):
            return
        write_sealed(self._run_dir(task_id) / "hold.json", self._key(), {"held_at": time.time()})
        self.pause(task_id)

    def vendor_limit(self) -> float:
        """When this coding agent's plan limit resets, if it was reached and has not reset yet; else 0."""
        state = read_json(self.home / f"vendor-limit-{self.harness}.json") or {}
        until = state.get("until")
        return float(until) if isinstance(until, (int, float)) and until > time.time() else 0.0

    def _vendor_limited(self, run: dict[str, Any], text: str) -> RuntimeSnapshot | None:
        """The agent stopped at its plan or rate limit: wait for the reset and continue the same session, rather than fail."""
        reset = vendor_limit_in(text)
        path = self.home / f"vendor-limit-{self.harness}.json"
        if reset is None:
            if path.exists():
                path.unlink(missing_ok=True)  # A run got past the limit, so the next one starts the backoff again.
            return None
        if run["resumes"] >= _MAX_RESUMES:
            return None
        state = read_json(path) or {}
        streak = int(state.get("streak") or 0) + 1
        until = reset if reset > time.time() else time.time() + (vendor_backoff_seconds(streak) if not reset else 5)
        write_json_atomic(path, {"until": until, "streak": streak})
        run["vendor_wait_until"] = until
        self._save(run)
        status = self._status_of(run["task_id"]) or {}
        write_sealed(self._run_dir(run["task_id"]) / "status.json", self._key(), {
            **status, "generation": run["generation"], "state": "paused", "reason": "vendor_limit",
        })
        return RuntimeSnapshot("running", self._session_ref(run["task_id"]), vendor_limit_text(self.harness, until))

    def _write_lease(self, task_id: str, lease_expires_at: str) -> None:
        if not isinstance(lease_expires_at, str) or not lease_expires_at.strip():
            raise ValueError("A server-issued lease deadline is required")
        # Measured from this successful server call on the local clock, so a wrong device clock
        # neither shortens nor stretches the server's lease window.
        write_sealed(self._run_dir(task_id) / "lease.json", self._key(), {
            "deadline_unix": time.time() + LEASE_WINDOW_SECONDS, "server_expires_at": lease_expires_at,
        })

    def pause(self, task_id: str) -> None:
        run = self._load(task_id)
        if run is None or run.get("final"):
            return
        write_sealed(self._run_dir(task_id) / "stop.json", self._key(), {"mode": "pause", "generation": run["generation"]})

    def cancel(self, task_id: str) -> RuntimeSnapshot:
        run = self._load(task_id)
        reference = self._session_ref(task_id)
        if run is None:
            return RuntimeSnapshot("cancelled", reference, "Nothing was running on this device.")
        final = run.get("final")
        if final and final["status"] != "question":
            return self._snapshot(run, final)
        if final:  # Waiting on a question: no process is running, and any local commit stays local.
            return self._conclude(
                run, "cancelled", "Stopped. Nothing was published; the working copy stays on your device.",
                changed_files=final.get("changed_files"), test_results=final.get("test_results"),
                commit_sha=final.get("commit_sha"),
            )
        run_dir = self._run_dir(task_id)
        status = self._status_of(task_id)
        state = status.get("state") if status and status.get("generation") == run["generation"] else None
        if state in {"paused", "exited", "stopped", "failed"}:
            return self._conclude(run, "cancelled", "Stopped on your device. The working copy was kept.")
        if state is None and not _process_alive(run.get("supervisor_pid")) and time.time() - run.get("launched_at", 0) > _START_GRACE_SECONDS:
            if status and _process_alive(status.get("agent_pid")):
                return self._conclude(run, "failed", "Lightbulb lost track of this run and cannot prove it stopped. Close it on your device.")
            return self._conclude(run, "cancelled", "Stopped on your device. The working copy was kept.")
        write_sealed(run_dir / "stop.json", self._key(), {"mode": "cancel", "generation": run["generation"]})
        deadline = time.monotonic() + _CANCEL_WAIT_SECONDS
        while time.monotonic() < deadline:
            status = self._status_of(task_id)
            if status and status.get("generation") == run["generation"] and status.get("state") not in _ACTIVE_STATES:
                return self._conclude(run, "cancelled", "Stopped on your device. The working copy was kept.")
            time.sleep(0.1)
        return RuntimeSnapshot("running", self._session_ref(task_id), "Stopping on your device.")

    def answer_once(self, task_id: str, question_ref: str, approved: bool, answer: str | None = None) -> RuntimeSnapshot:
        run = self._load(task_id)
        if run is None:
            return RuntimeSnapshot("unknown")
        answered = run["answers"].get(question_ref)
        final = run.get("final")
        if answered is not None and (final is None or final.get("question_ref") != question_ref):
            return self.inspect(task_id)  # The same decision again: already delivered.
        if final is not None and final.get("status") != "question":
            return self._snapshot(run, final)  # Over already, as when its record was changed.
        if final is None or final.get("question_ref") != question_ref:
            raise ValueError("This decision does not match the agent's current question")
        run["answers"][question_ref] = bool(approved)
        self._save(run)
        if not approved:
            return self._snapshot(run, final)
        if final.get("kind") == "publish":
            return self._ask_to_confirm(run, final) if final.get("unseen") else self._publish(run, final)
        if final.get("kind") == "clarification":
            # The user's own words, as the next message in the same session. They do not widen the approved scope.
            run["answer"] = _clean(answer or "", 4000) or ""
            run["final"] = None
            self._save(run)
            return self._continue(run)
        run["allowed_rules"] = [*run["allowed_rules"], *final.get("rules", ())]
        run["final"] = None
        self._save(run)
        return self._continue(run)

    # -- running

    def _seconds_left(self, run: dict[str, Any]) -> int:
        return int(run.get("task_minutes") or task_minutes()) * 60 - int(run.get("agent_seconds") or 0)

    def _charge(self, run: dict[str, Any]) -> None:
        """Counts the agent time the launch that just ended used, once, so pausing and resuming cannot reset the clock."""
        if run.get("charged_generation") == run["generation"]:
            return
        status = self._status_of(run["task_id"])
        if status is not None and status.get("generation") == run["generation"]:
            used = int(status.get("agent_seconds") or 0)
        else:  # Its supervisor left no word. Everything since it was launched counts.
            used = int(max(0.0, time.time() - float(run.get("launched_at") or time.time())))
        run["agent_seconds"] = int(run.get("agent_seconds") or 0) + used
        run["charged_generation"] = run["generation"]
        self._save(run)

    def _continue(self, run: dict[str, Any]) -> RuntimeSnapshot:
        """Carry on with the same native session after a pause or an approval. Never a new one."""
        reference = self._session_ref(run["task_id"])
        run_dir = self._run_dir(run["task_id"])
        self._charge(run)
        if self._seconds_left(run) <= 0:
            return self._conclude(run, "failed", f"The coding agent reached the limit of {run.get('task_minutes') or task_minutes()} minutes "
                                                 "for one task, so it was not started again. Nothing was published; the working copy was kept.")
        try:
            cli = self._cli()
        except CliUnavailable as error:
            return self._conclude(run, "failed", f"The run could not continue: {error}.")
        if (run_dir / "prompt.txt").exists():
            # Stopped before the agent ever started, so its first prompt has not been delivered.
            self._launch(run, cli=cli, resume=False, prompt=None, prepare=not (run_dir / "prepared.json").exists())
            return RuntimeSnapshot("running", reference, "Continuing on your device.")
        session = run.get("session_id") or self._parsed(run).session_id
        if not session:
            return self._conclude(run, "failed", "The run stopped before the coding agent began a session. No work was resumed.")
        # It came from the agent's output stream and is about to go on a command line.
        if not _SAFE_SESSION.fullmatch(session):
            return self._conclude(run, "failed", "The coding agent reported a session that cannot be resumed. No work was resumed.")
        if run["resumes"] >= _MAX_RESUMES:
            return self._conclude(run, "failed", "The run was interrupted too many times. The working copy was kept.")
        run["session_id"] = session
        run["resumes"] += 1
        approved = run["allowed_rules"][-5:]
        prompt = "Continue the approved task from where you left off. The same rules apply."
        if approved:
            prompt += " The user approved this request: " + "; ".join(approved) + "."
        if "answer" in run:
            answer = run.pop("answer")
            self._save(run)
            prompt += (" The user answered your question:\n" + answer if answer
                       else " The user said to go ahead without more detail. Use your best judgment and say what you assumed.")
        self._launch(run, cli=cli, resume=True, prompt=prompt, prepare=False)
        return RuntimeSnapshot("running", reference, "Continuing on your device.")

    def _launch(self, run: dict[str, Any], *, cli: list[str], resume: bool, prompt: str | None, prepare: bool) -> None:
        run_dir = self._run_dir(run["task_id"])
        environment = self._vendor_environment()
        session = run.get("session_id") or ""
        work_dir = self._work_dir(run["task_id"])
        egress: dict[str, Any] = {}
        argv, agent_env = self._agent_command(
            cli, session_id=session, resume=resume, run_dir=run_dir, work_dir=work_dir, allowed_rules=run["allowed_rules"],
            environment=environment, identity=run.get("identity") or {}, gateway=run.get("gateway") or None,
            project_key=self._project_key(run), egress=egress,
        )
        run["generation"] += 1
        run["launched_at"] = time.time()
        spec: dict[str, Any] = {
            "generation": run["generation"], "argv": argv, "work_dir": str(work_dir), "key": self._key().hex(),
            "git": self._git(), "agent_env": agent_env, "start_dir": str(self._start_dir(run_dir, work_dir)),
        }
        if egress.get("proxy"):
            spec["egress"] = egress["proxy"]  # The supervisor opens the run's gateway proxy on this port before the agent starts.
        if egress.get("key_file"):
            spec["key_file"] = egress["key_file"]  # Removed by the supervisor once the agent stops.
        if prepare:
            spec["prepare"] = {
                "clone_source": run["repo"]["clone_source"], "base_branch": run["repo"]["base_branch"], "branch": run["branch"],
                # Only for fetching, before any agent runs. Never in the supervisor's own environment.
                "env": {name: os.environ[name] for name in _CLONE_ENV_NAMES if name in os.environ},
            }
        run.setdefault("task_minutes", task_minutes())  # Fixed when the task starts: a later setting cannot stretch it.
        spec["limits"] = {
            "seconds": self._seconds_left(run), "minutes": run["task_minutes"], "marker": getattr(self.profile, "step_marker", ""),
            "max_steps": MAX_TASK_STEPS, "output_bytes": MAX_AGENT_OUTPUT_BYTES, "stderr_bytes": MAX_AGENT_STDERR_BYTES,
        }
        if prompt is not None:
            (run_dir / "prompt.txt").write_bytes(prompt.encode("utf-8"))
            run["prompt_sha256"] = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
        spec["prompt_sha256"] = run.get("prompt_sha256")
        (run_dir / "stop.json").unlink(missing_ok=True)
        self._save(run)
        command = [sys.executable, "-I", str(_SUPERVISOR_PATH), str(run_dir)]
        arguments: dict[str, Any] = {
            "env": environment, "cwd": str(run_dir), "stdin": subprocess.PIPE, "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL, "close_fds": True,
        }
        if os.name == "nt":
            detached = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
            try:
                process = subprocess.Popen(command, creationflags=detached | subprocess.CREATE_BREAKAWAY_FROM_JOB, **arguments)
            except OSError:
                process = subprocess.Popen(command, creationflags=detached, **arguments)
        else:
            process = subprocess.Popen(command, start_new_session=True, **arguments)
        # Over a pipe: what runs, and the key, are never in a file something else could rewrite.
        process.stdin.write(json.dumps(spec).encode("utf-8"))
        process.stdin.close()
        self._processes[run["task_id"]] = process
        _LAUNCHED[process.pid] = process
        run["supervisor_pid"] = process.pid
        self._save(run)

    def _parsed(self, run: dict[str, Any], *, exited: bool = False) -> ParsedRun:
        task = run["task_id"]
        offset, parsed, events = self._parsers.get(task, (0, ParsedRun(), self.profile.events()))
        path = self._run_dir(task) / "events.jsonl"
        try:
            with open(path, "rb") as handle:
                handle.seek(offset)
                data = handle.read()
        except OSError:
            data = b""
        # A partial last line is still being written, unless the process has exited.
        complete = len(data) if exited else data.rfind(b"\n") + 1
        for line in data[:complete].splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, Mapping):
                events.feed(event, parsed)
        self._parsers[task] = (offset + complete, parsed, events)
        return parsed

    def _stderr_tail(self, run: dict[str, Any]) -> str:
        try:
            with open(self._run_dir(run["task_id"]) / "stderr.log", "rb") as handle:
                handle.seek(0, os.SEEK_END)
                handle.seek(max(0, handle.tell() - 4000))
                return handle.read().decode("utf-8", "replace")
        except OSError:
            return ""

    def _test_results(self, parsed: ParsedRun) -> list[str]:
        results = [
            _clean(f"{_first_line(command, 400)}: {outcome}", 800)
            for command, outcome in parsed.commands.values() if _TEST_COMMAND.search(command)
        ]
        return results[-_MAX_REPORTED_TESTS:]

    def _test_log(self, parsed: ParsedRun) -> str:
        """Each test command, its outcome and the end of its output, redacted like every summary."""
        blocks = []
        for key, (command, outcome) in parsed.commands.items():
            if not _TEST_COMMAND.search(command):
                continue
            output = parsed.outputs.get(key, "").strip()
            blocks.append(self._scrub(_clean(f"$ {_first_line(command, 400)}\n[{outcome}]\n{output}", _MAX_TEST_OUTPUT_CHARS + 600)))
        text = "\n\n".join(blocks)
        return text[-_MAX_EVIDENCE_LOG_CHARS:]

    def _evidence(self, run: dict[str, Any]) -> list[dict[str, Any]]:
        """The diff only once it passed the outgoing credential scan (it is the one a person reviews for publishing)."""
        files = []
        patch = run.get("evidence_patch")
        if patch:
            try:
                with open(patch, "rb") as handle:
                    raw = handle.read(_MAX_EVIDENCE_DIFF_BYTES + 1)
                cut = len(raw) > _MAX_EVIDENCE_DIFF_BYTES
                text = self._scrub(raw[:_MAX_EVIDENCE_DIFF_BYTES].decode("utf-8", "replace"))
                if cut:
                    text += "\n[Lightbulb shortened this diff. The full diff is on the device that ran the task.]\n"
                files.append({"kind": "diff", "name": f"{run.get('branch') or 'changes'}.diff".replace("/", "-"),
                              "content": text, "truncated": cut})
            except OSError:
                pass
        if run.get("test_log"):
            files.append({"kind": "test_log", "name": "tests.log", "content": str(run["test_log"]),
                          "truncated": len(str(run["test_log"])) >= _MAX_EVIDENCE_LOG_CHARS})
        return files

    def _finish(self, run: dict[str, Any], returncode: int) -> RuntimeSnapshot:
        parsed = self._parsed(run, exited=True)
        tests = self._test_results(parsed)
        run["test_log"] = self._test_log(parsed)
        run.pop("evidence_patch", None)  # Set again only if this generation's changes pass the scan.
        if not self.profile.succeeded(parsed, returncode):
            limited = self._vendor_limited(run, f"{parsed.error}\n{parsed.final_text}\n{self._stderr_tail(run)}")
            if limited is not None:
                return limited
            reason = _clean(parsed.error, 1500) or f"{self.profile.display_name} exited with code {returncode}."
            if "not logged in" in reason.lower() or "/login" in reason:
                reason = f"{self.profile.display_name} is not signed in on this device. Run `{self.profile.login_command}`."
            return self._conclude(run, "failed", f"{self.profile.display_name} did not finish: {reason}", test_results=tests)
        (self.home / f"vendor-limit-{self.harness}.json").unlink(missing_ok=True)  # Past the limit, if there was one.
        requests = [
            request for request in self.profile.permission_requests(parsed)
            if request["rule"] not in run["allowed_rules"]
        ]
        if requests:
            return self._ask_permission(run, requests, tests)
        question = self._scrub(_clean(clarification_in(parsed.final_text), _MAX_QUESTION_CHARS))
        if question:
            # Nothing is committed: the working copy stays as it is and the same session continues after the answer.
            digest = hashlib.sha256(json.dumps([run["generation"], question]).encode()).hexdigest()[:32]
            return self._conclude(
                run, "question", f"{self.profile.display_name} asks: {question}", kind="clarification",
                question_ref=f"clarify-{digest}", test_results=tests,
            )
        snapshot = read_sealed(self._run_dir(run["task_id"]) / "snapshot.json", self._key())
        if snapshot is None or snapshot.get("generation") != run["generation"]:
            return self._conclude(run, "failed", "Could not read the changes from the working copy.", test_results=tests)
        changed = [str(path) for path in snapshot.get("changed") or ()]
        problems = [str(problem) for problem in snapshot.get("problems") or ()]
        if problems:
            return self._conclude(
                run, "failed",
                "Nothing was committed or published, because the working copy has something Lightbulb will not publish: "
                + "; ".join(problems[:20]) + ". The working copy was kept.",
                changed_files=_bounded_files(changed), test_results=tests,
            )
        summary = self._scrub(_clean(parsed.final_text)) or "The coding agent finished."
        outside = [path for path in changed if not _in_scope(path, run.get("scope") or [])]
        if outside:
            return self._conclude(
                run, "failed",
                "The agent changed files outside the approved scope, so nothing was committed or published: "
                + ", ".join(outside[:20]) + ". The working copy was kept.",
                changed_files=_bounded_files(changed), test_results=tests,
            )
        if not changed:
            return self._conclude(run, "completed", summary + "\n\nNo files changed.", test_results=tests)
        tree = str(snapshot["tree"])
        try:
            blocked = self._scan_outgoing(run, tree, changed)
        except (OSError, subprocess.SubprocessError, CliUnavailable) as error:
            return self._conclude(
                run, "failed", f"Could not check the changes before publishing ({type(error).__name__}), so nothing was committed or published.",
                changed_files=_bounded_files(changed), test_results=tests,
            )
        if blocked:
            return self._conclude(
                run, "failed",
                "Nothing was committed or published, because these look like credentials in the changes:\n"
                + "\n".join(f"- {item}" for item in blocked[:20])
                + "\n\nIf it is real, the coding agent has seen it, so replace it. Choose Try again to run the work again. "
                f"If it is a false alarm, such as a test fixture, {self._patch_to_apply(run, tree)}",
                changed_files=_bounded_files(changed), test_results=tests,
            )
        published = self._summary_to_publish(parsed.final_text)
        try:
            commit = self._commit(run, tree, published)
        except _GitFailure as error:
            return self._conclude(
                run, "failed", f"Could not commit the changes: {error} The working copy was kept.",
                changed_files=_bounded_files(changed), test_results=tests,
            )
        repo = run["repo"]
        if not repo.get("push_url"):
            return self._conclude(
                run, "completed",
                summary + f"\n\nThis Project has no linked repository, so the work stays on your device. {self._where_the_commit_is(run)}",
                changed_files=_bounded_files(changed), test_results=tests, commit_sha=commit,
            )
        try:
            return self._ask_publish(run, changed, tests, commit, published, tree)
        except (_GitFailure, OSError) as error:
            return self._conclude(
                run, "failed", f"Could not show the changes for review, so nothing was published: {error}",
                changed_files=_bounded_files(changed), test_results=tests, commit_sha=commit,
            )

    _NO_GIT_IN_THE_COPY = (
        "Do not run git inside the agent's working copy: the agent could have changed its git settings, "
        "and git would run what they say outside any sandbox."
    )

    def _patch_to_apply(self, run: dict[str, Any], tree: str) -> str:
        """Where the reviewed changes are as a patch, written from the runner's own repository, never the agent's copy."""
        try:
            _, patch = self._outgoing_changes(run, tree)
        except (_GitFailure, OSError, subprocess.SubprocessError, CliUnavailable):
            return f"nothing can be offered to apply here. {self._NO_GIT_IN_THE_COPY}"
        return f"review the patch at {patch} and apply it in your own checkout with `git apply`. {self._NO_GIT_IN_THE_COPY}"

    def _where_the_commit_is(self, run: dict[str, Any]) -> str:
        trusted = self._run_dir(run["task_id"]) / "trusted.git"
        return (f"To use it, run `git fetch {trusted} {run['branch']}` in your own checkout, then review and merge FETCH_HEAD. "
                + self._NO_GIT_IN_THE_COPY)

    def _ask_permission(self, run: dict[str, Any], requests: list[dict[str, str]], tests: list[str]) -> RuntimeSnapshot:
        labels = "\n".join(f"- {_clean(request['label'], 600)}" for request in requests[:10])
        summary = f"{self.profile.display_name} needs your approval to continue:\n{labels}\nAllow this and continue the task?\n\n{self.profile.read_access}"
        digest = hashlib.sha256(json.dumps([run["generation"], requests], sort_keys=True).encode()).hexdigest()[:32]
        return self._conclude(
            run, "question", summary, kind="permission", question_ref=f"permission-{digest}",
            rules=[request["rule"] for request in requests[:10]], test_results=tests,
        )

    def _summary_to_publish(self, final_text: Any) -> str:
        """The agent's words that go on the commit and the pull request, capped, so a person can be shown all of them."""
        raw = _visible(str(final_text or "").strip())
        if not raw:
            return "The coding agent finished."
        withheld = "The agent's summary looked like it held a credential, so it was withheld. Review the changes."
        if self._findings_in("the summary", raw.encode("utf-8", "replace")):
            return withheld
        raw = _EMBEDDED_IMAGE.sub("[image removed]", raw)
        capped = raw if len(raw) <= _MAX_PUBLISHED_SUMMARY else raw[:_MAX_PUBLISHED_SUMMARY] + " [The agent's summary was cut here.]"
        return capped if self._scrub(_clean(capped)) == capped else withheld

    def _ask_publish(self, run: dict[str, Any], changed: list[str], tests: list[str], commit: str, published: str, tree: str) -> RuntimeSnapshot:
        """What a person approves is the content: every file flagged, the diff, and the exact words that go with it.

        If that does not all fit, the review says so first, and one yes is not enough to publish. Nothing is hidden: what
        the scan finds has already stopped the run, so whatever a review shows is shown as it is.
        """
        repo = run["repo"]
        action = "open a draft pull request" if repo.get("github_slug") else "push the branch"
        entries, patch = self._outgoing_changes(run, tree)
        run["evidence_patch"] = str(patch)  # Only here: the outgoing scan has passed.
        listing = "\n".join(entry["line"] for entry in entries[:_MAX_LISTED_FILES])
        omissions = []
        if len(entries) > _MAX_LISTED_FILES:
            listing += f"\nand {len(entries) - _MAX_LISTED_FILES} more, listed in {patch}"
            omissions.append(f"{len(entries) - _MAX_LISTED_FILES} of the {len(entries)} files are not listed")
        head = (
            f"Publish this work? Lightbulb will push branch {run['branch']} to {repo['slug']} at {repo['push_url']} and {action}, "
            f"using your own git login on this device.\n\n{self.profile.read_access}{self._stripped_note(run)}\n\n"
            f"Files ({len(entries)}), new files first:\n{listing}\n\n"
        )
        title = _first_line(run.get("objective") or published, 72) or "Project work"
        added = "".join(f"\n\n{line}" for line in (run.get("tag_line"), f"Lightbulb-Task: {run['task_id']}") if line)
        tail = (f"\n\nPublished with it, word for word. The agent wrote the summary and nothing has checked it; the last lines are "
                f"Lightbulb's own, from the approved work:\nLightbulb: {title}\n\n{published}{added}")
        diff, left_out = _diff_excerpt(entries, patch, max(_QUESTION_CHARS - len(head) - len(tail) - 700, 600))
        omissions += left_out
        warning = ""
        if omissions:
            warning = (
                f"NOT ALL OF THIS IS SHOWN: {'; '.join(omissions)}. The full diff is at {patch} on this device. "
                "Approving this does not publish it. Lightbulb will ask you to confirm first.\n\n"
            )
        question = f"{warning}{head}The changes, exactly as they will be published:\n{diff}{tail}"
        return self._conclude(
            run, "question", question, verbatim=True, kind="publish", question_ref=f"publish-{commit[:32]}", agent_summary=published,
            changed_files=_bounded_files(changed), test_results=tests, commit_sha=commit,
            unseen="; ".join(omissions), patch=str(patch),
        )

    def _stripped_note(self, run: dict[str, Any]) -> str:
        """Says what the agent did not see: the repository's own agent configuration, kept out of the copy and left unchanged."""
        prepared = self._prepared(run)
        count = int(prepared.get("stripped_count") or 0)
        if not count:
            return ""
        names = ", ".join(_display_path(str(name)) for name in (prepared.get("stripped") or [])[:8])
        more = f" and {count - 8} more" if count > 8 else ""
        return (f"\n\nThe repository's own coding-agent configuration and instruction files were kept out of the working copy, "
                f"so the agent did not read or run them, and they are unchanged: {names}{more}.")

    def _ask_to_confirm(self, run: dict[str, Any], final: Mapping[str, Any]) -> RuntimeSnapshot:
        """A separate decision about what nobody has seen. Nothing has been pushed yet."""
        commit = str(final.get("commit_sha") or "")
        question = (
            f"Confirm you want to publish work you could not review here. Not shown: {final.get('unseen')}. "
            f"Read the full diff at {final.get('patch')} on this device first, because it can hold anything the agent could read. "
            f"Approve to publish it now. Reject and nothing is published.\n\n{self.profile.read_access}"
        )
        return self._conclude(
            run, "question", question, verbatim=True, kind="publish", question_ref=f"confirm-{commit[:32]}", agent_summary=final.get("agent_summary"),
            changed_files=final.get("changed_files"), test_results=final.get("test_results"), commit_sha=commit,
        )

    # -- the working copy

    def _trusted_git(self, run: dict[str, Any], *arguments: str, env: Mapping[str, str] | None = None) -> str:
        """Local git in the trusted repository, with no configuration but what the runner wrote."""
        run_dir = self._run_dir(run["task_id"])
        environment = {**neutral_git_environment(child_environment(), run_dir), "GIT_DIR": str(run_dir / "trusted.git"), **(env or {})}
        return self._run_git(run, arguments, environment, _GIT_TIMEOUT_SECONDS)

    def _publish_git(self, run: dict[str, Any], *arguments: str, timeout: int = _PUSH_TIMEOUT_SECONDS) -> str:
        """The only git that holds the user's login, and it only ever sees the trusted repository."""
        run_dir = self._run_dir(run["task_id"])
        options = ("-c", f"core.hooksPath={run_dir / 'no-hooks'}", "-c", "core.fsmonitor=false", "-c", "protocol.ext.allow=never")
        return self._run_git(run, (*options, *arguments), {**self._publish_environment(), "GIT_DIR": str(run_dir / "trusted.git")}, timeout)

    def _run_git(self, run: dict[str, Any], arguments: tuple[str, ...], environment: Mapping[str, str], timeout: int) -> str:
        run_dir = self._run_dir(run["task_id"])
        verb = next((argument for argument in arguments if not argument.startswith("-") and "=" not in argument), "git")
        try:
            completed = subprocess.run(
                [self._git(), *arguments], cwd=str(run_dir), env=dict(environment), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, **_hidden(),
            )
        except (OSError, subprocess.SubprocessError, CliUnavailable) as error:
            raise _GitFailure(f"git {verb} did not finish ({type(error).__name__}).") from error
        if completed.returncode != 0:
            detail = self._scrub(_clean(completed.stderr.decode("utf-8", "replace"), 400))
            raise _GitFailure(f"git {verb} failed: {detail}")
        return completed.stdout.decode("utf-8", "replace")

    def _prepared(self, run: dict[str, Any]) -> dict[str, Any]:
        return read_sealed(self._run_dir(run["task_id"]) / "prepared.json", self._key()) or {}

    def _findings_in(self, shown: str, data: bytes) -> list[str]:
        """What stops a publication, named by kind and line and never by value. Everything detected blocks."""
        found: list[str] = []
        unpacked = _unpacked(data)
        for content in (data, *((unpacked,) if unpacked else ())):
            flat = content.replace(b"\0", b"") if b"\0" in content else content
            compact = flat.translate(None, b" \t\r\n")
            if self._secrets.found_in(content) or self._secrets.found_in(flat) or self._secrets.found_in(compact):
                found.append(f"{shown}: a credential from this device")
            found += [f"{shown} line {line}: {kind}" for kind, line in _scan_for(_CREDENTIAL_FORMATS, flat)]
            if _PRIVATE_KEY_WITHOUT_SPACES.search(compact):
                found.append(f"{shown}: a private key")
            line = _random_run_line(flat)
            if line:
                found.append(f"{shown} line {line}: a long random-looking value, such as a key")
            line = _wrapped_run_line(flat)
            if line:
                found.append(f"{shown} line {line}: random-looking text wrapped across lines, such as a key")
        return list(dict.fromkeys(found))

    def _scan_outgoing(self, run: dict[str, Any], tree: str, changed: list[str]) -> list[str]:
        """Reads the blobs back from the trusted repository: what would be published, not what the copy holds now.

        The device's known secrets, runner keys included, are read again first.

        Returns what must stop the publication. This finds values this device knows, in some encodings, common credential
        formats and long random-looking values. An unknown secret in no known format gets past it.
        """
        self._refresh_known_secrets(force=True)
        run_dir = self._run_dir(run["task_id"])
        environment = {**neutral_git_environment(child_environment(), run_dir), "GIT_DIR": str(run_dir / "trusted.git")}
        blocked: list[str] = []
        scanned = 0
        for path in changed:
            shown = _display_path(path)
            if self._secrets.found_in(path.encode("utf-8", "replace")):
                blocked.append(f"{shown}: its name holds a credential from this device")
            completed = subprocess.run(
                [self._git(), "cat-file", "blob", f"{tree}:{path}"], cwd=str(run_dir), env=environment, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=_GIT_TIMEOUT_SECONDS, **_hidden(),
            )
            if completed.returncode != 0:  # A deletion: there is nothing to publish at that path.
                continue
            scanned += len(completed.stdout)
            if scanned > _MAX_SCANNED_BYTES:
                blocked.append(f"more than {_MAX_SCANNED_BYTES // (1024 * 1024)} MB of changes, which is too much to check")
                break
            blocked += self._findings_in(shown, completed.stdout)
        return blocked

    def _outgoing_changes(self, run: dict[str, Any], tree: str) -> tuple[list[dict[str, Any]], Path]:
        """Every path that differs from the approved base, as git in the trusted repository sees it, and the full diff."""
        run_dir = self._run_dir(run["task_id"])
        base = self._prepared(run).get("base_sha") or self._trusted_git(run, "hash-object", "-t", "tree", "--stdin").strip()
        raw = self._trusted_git(run, "diff-tree", "-r", "-z", "--raw", "--no-renames", "--abbrev=40", str(base), tree).split("\0")
        patch = run_dir / "outgoing.patch"
        environment = {**neutral_git_environment(child_environment(), run_dir), "GIT_DIR": str(run_dir / "trusted.git")}
        with open(patch, "wb") as output:
            completed = subprocess.run(
                [self._git(), "diff-tree", "-r", "-p", "--no-renames", "--no-color", "--no-ext-diff", "--no-textconv", str(base), tree],
                cwd=str(run_dir), env=environment, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                timeout=_GIT_TIMEOUT_SECONDS, **_hidden(),
            )
        if completed.returncode != 0:
            raise _GitFailure("git diff-tree failed.")
        sections = _patch_sections(patch)
        rows = [(raw[index], raw[index + 1]) for index in range(0, len(raw) - 1, 2)]
        if len(sections) != len(rows):
            raise _GitFailure("the diff does not match the list of changed files.")
        entries = []
        with open(patch, "rb") as handle:
            for (meta, path), (start, end) in zip(rows, sections):
                parts = meta.split()
                old_mode, new_mode, status = parts[0].lstrip(":"), parts[1], parts[4][0]
                handle.seek(start)
                binary = b"\nBinary files " in handle.read(min(end - start, 4096))
                entries.append({
                    "status": status, "start": start, "end": end, "binary": binary,
                    "line": _flagged_line(status, _display_path(path), old_mode, new_mode, binary),
                })
        entries.sort(key=lambda entry: (entry["status"] != "A", entry["end"] - entry["start"]))
        return entries, patch

    def _commit(self, run: dict[str, Any], tree: str, summary: str) -> str:
        """Record the snapshot as one commit in the trusted repository. The agent's own commits play no part."""
        run_dir = self._run_dir(run["task_id"])
        title = _first_line(run.get("objective") or summary, 72) or "Project work"
        lines = [f"Lightbulb: {title}", "", summary[:4000]]
        if run.get("tag_line"):
            lines += ["", run["tag_line"]]
        lines += ["", f"Lightbulb-Task: {run['task_id']}"]
        message = run_dir / "commit-message.txt"
        message.write_bytes("\n".join(lines).encode("utf-8"))
        identity = run.get("identity") or {}
        name = identity.get("name") or self._extra_env.get("GIT_AUTHOR_NAME") or "Lightbulb coding agent"
        email = identity.get("email") or self._extra_env.get("GIT_AUTHOR_EMAIL") or "coding-agent@lightbulb.invalid"
        who = {"GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email, "GIT_COMMITTER_NAME": name, "GIT_COMMITTER_EMAIL": email}
        base = self._prepared(run).get("base_sha")
        parents = ("-p", str(base)) if base else ()
        commit = self._trusted_git(run, "commit-tree", tree, *parents, "-F", str(message), env=who).strip()
        self._trusted_git(run, "update-ref", f"refs/heads/{run['branch']}", commit)
        return commit

    def _publish(self, run: dict[str, Any], question: Mapping[str, Any]) -> RuntimeSnapshot:
        repo = run["repo"]
        run_dir = self._run_dir(run["task_id"])
        commit = str(question.get("commit_sha") or "")
        evidence = {
            "changed_files": question.get("changed_files"), "test_results": question.get("test_results"), "commit_sha": commit,
        }
        summary = question.get("agent_summary") or "The coding agent finished."
        try:
            # The exact approved commit, from the runner's own repository, to the approved address. Nothing in the
            # working copy, including its HEAD and its remotes, has any say in this.
            self._publish_git(run, "push", "--no-verify", repo["push_url"], f"{commit}:refs/heads/{run['branch']}")
            landed = self._publish_git(run, "ls-remote", repo["push_url"], f"refs/heads/{run['branch']}").split()
        except _GitFailure as error:
            return self._conclude(run, "failed", f"Could not push the branch: {error} The commit stays on your device.", **evidence)
        if not landed or landed[0] != commit:
            return self._conclude(
                run, "failed", f"The approved commit did not land on {repo['slug']}: its branch {run['branch']} holds something else. "
                "No pull request was opened. The commit stays on your device.", **evidence,
            )
        note, url = self._open_draft_pull_request(run, summary)
        result = self._conclude(run, "completed", f"{summary}\n\n{note}", pull_request_url=url, **evidence)
        # The work is on the remote now; disk space is the user's. A busy file is not worth failing over.
        for leftover in (self._work_dir(run["task_id"]).parent, run_dir / "trusted.git"):
            try:
                remove_tree(leftover)
            except OSError:
                pass
        return result

    def _open_draft_pull_request(self, run: dict[str, Any], summary: str) -> tuple[str, str | None]:
        repo = run["repo"]
        pushed = f"Pushed branch {run['branch']} to {repo['slug']}."
        if not repo.get("github_slug"):
            return pushed, None
        compare = f"https://github.com/{repo['github_slug']}/compare/{run['branch']}?expand=1"
        try:
            gh = list(self._gh_argv) if self._gh_argv else resolve_cli("gh")
        except CliUnavailable:
            return f"{pushed} The GitHub CLI is not installed here, so open the draft pull request at {compare}", None
        run_dir = self._run_dir(run["task_id"])
        body = run_dir / "pull-request-body.md"
        # The same closing lines as the commit, in the same order, so the approval showed both word for word.
        lines = [summary[:12000]]
        if run.get("tag_line"):
            lines += ["", run["tag_line"]]
        lines += ["", f"Lightbulb-Task: {run['task_id']}"]
        body.write_bytes("\n".join(lines).encode("utf-8"))
        title = "Lightbulb: " + (_first_line(run.get("objective") or summary, 72) or "Project work")
        command = [*gh, "pr", "create", "--draft", "--repo", repo["github_slug"], "--head", run["branch"],
                   "--title", title, "--body-file", str(body)]
        if repo.get("base_branch"):
            command += ["--base", repo["base_branch"]]
        try:
            completed = subprocess.run(
                command, cwd=str(run_dir), env=self._publish_environment(), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=_GH_TIMEOUT_SECONDS, text=True,
                encoding="utf-8", errors="replace", **_hidden(),
            )
        except (OSError, subprocess.SubprocessError):
            return f"{pushed} The draft pull request did not open, so open it at {compare}", None
        found = _PULL_URL.search(completed.stdout) or _PULL_URL.search(completed.stderr)
        if found is None:
            return f"{pushed} The draft pull request did not open, so open it at {compare}", None
        return f"{pushed} Opened draft pull request {found.group(0)}.", found.group(0)


class _GitFailure(RuntimeError):
    pass


_STATUS_WORDS = {"A": "NEW", "D": "DELETED", "M": "changed", "T": "TYPE CHANGED"}


def _flagged_line(status: str, path: str, old_mode: str, new_mode: str, binary: bool) -> str:
    line = f"{_STATUS_WORDS.get(status, status)} {path}"
    if new_mode == "120000":
        line += ", a link"
    if new_mode == "100755" and old_mode != "100755":
        line += ", executable"
    if binary:
        line += ", binary, contents not shown"
    return line


def _patch_sections(patch: Path) -> list[tuple[int, int]]:
    """Where each file's diff starts. In a hunk every line starts with a space, + or -, so content cannot fake one."""
    starts = []
    offset = 0
    with open(patch, "rb") as handle:
        for line in handle:
            if line.startswith(b"diff --git "):
                starts.append(offset)
            offset += len(line)
    return [(start, end) for start, end in zip(starts, [*starts[1:], offset])]


def _diff_excerpt(entries: list[dict[str, Any]], patch: Path, budget: int) -> tuple[str, list[str]]:
    """As much of the diff as fits, in shares, so one enormous file cannot push the others out of view.

    Returns it with a plain statement of each thing left out, because a review that cannot show everything has to say so.
    """
    parts: list[str] = []
    unseen = cut_files = cut_lines = binaries = 0
    remaining = budget
    with open(patch, "rb") as handle:
        for position, entry in enumerate(entries):
            if entry["binary"]:
                binaries += 1
                continue
            if remaining < _MIN_FILE_SHARE:
                unseen += 1
                continue
            share = max(_MIN_FILE_SHARE, remaining // (len(entries) - position))
            size = entry["end"] - entry["start"]
            handle.seek(entry["start"])
            data = handle.read(min(size, share))
            text = _visible(data.decode("utf-8", "replace"))
            if size > len(data):
                text = text[: text.rfind("\n") + 1] if "\n" in text else text
            lines = []
            for line in text.splitlines():
                if len(line) > _MAX_DIFF_LINE_CHARS:
                    line = line[:_MAX_DIFF_LINE_CHARS] + " ..."
                    cut_lines += 1
                lines.append(line)
            text = "\n".join(lines)
            if size > len(data):
                text += f"\n... {size - len(data)} more bytes of this file's changes are not shown"
                cut_files += 1
            parts.append(text)
            remaining -= len(text)
    left_out = []
    if unseen:
        left_out.append(f"the changes to {unseen} files")
        parts.append(f"... the changes to {unseen} more files are not shown")
    if cut_files:
        left_out.append(f"the rest of {cut_files} files")
    if cut_lines:
        left_out.append(f"the end of {cut_lines} long lines")
    if binaries:
        left_out.append(f"the contents of {binaries} binary files")
    return "\n".join(parts), left_out


def _bounded_files(changed: list[str]) -> list[str]:
    return [path for path in changed if len(path) <= 1024][:_MAX_REPORTED_FILES]


# Supervisors this process launched, by pid, while their Popen handle exists. Such a child is asked through its own handle,
# never reaped behind its back with os.waitpid (which would lose its exit status to the handle).
_LAUNCHED: "weakref.WeakValueDictionary[int, subprocess.Popen]" = weakref.WeakValueDictionary()


def _process_alive(pid: Any) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel32.OpenProcess(0x1000, 0, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            return bool(kernel32.GetExitCodeProcess(handle, ctypes.byref(code))) and code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    owned = _LAUNCHED.get(pid)
    if owned is not None:
        return owned.poll() is None
    # An exited process that is still a zombie is not running. A supervisor this process launched whose Popen handle is
    # gone (a runner restarted in the same process) stays a zombie until it is reaped, and os.kill(pid, 0) succeeds on a
    # zombie, so a crashed run looked alive forever and was never continued. Nothing else owns it, so it is reaped here.
    try:
        reaped, _ = os.waitpid(pid, os.WNOHANG)
        if reaped == pid:
            return False
    except ChildProcessError:
        pass  # Not this process's child: ask the kernel below.
    except OSError:
        pass
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return not _zombie(pid)


def _zombie(pid: int) -> bool:
    """True for a process that has exited but whose parent hasn't reaped it (Linux /proc; elsewhere unknown: False)."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as handle:
            stat = handle.read()
    except OSError:
        return False
    end = stat.rfind(b")")
    return end > 0 and stat[end + 2:end + 3] == b"Z"

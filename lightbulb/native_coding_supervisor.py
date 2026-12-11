"""Keeps one local coding-agent process inside its lease, apart from the runner.

``LocalCliDriver`` starts this module as a detached process for each run. It
prepares the scoped working copy, starts the vendor CLI, and stops it when the
lease lapses, so execution pauses at the lease deadline even if the runner has
died. It reads no secret and never sends anything over the network itself; git
may, using the user's own git credentials, to clone the approved repository. For a live
gateway run it holds the run's gateway proxy (``gateway_egress``), which only tunnels the
agent's commands to the project gateway's host on port 443.

Everything it knows arrives over a pipe from the driver, never from the work packet
or a file: the argv is the driver's own. Runner state on disk is sealed with a key that
also only travels over that pipe, so a file the agent wrote is simply not believed.

Git and the agent's files. The working copy, its ``.git`` included, is the agent's
and is hostile: a filter, hook or fsmonitor planted there would otherwise run here,
outside the agent's sandbox. So no git command ever runs against that ``.git``. The
approved history lives in ``trusted.git`` beside this run's state, and after the agent has
stopped its files are read by plain Python and hashed into that repository with no filters,
the only way work gets from one to the other.

What the agent can do to this state depends on its sandbox. The driver refuses a run unless
the sandbox denies its commands both reading and writing it. Under one that cannot deny reads,
such as Codex's ``unelevated``, they could read all of it. Sealing stops a forged file being
believed. It does not stop a file being read.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from typing import Any

POLL_SECONDS = 1.0
HEARTBEAT_SECONDS = 5.0
MAX_EVENT_LOG_BYTES = 512 * 1024 * 1024
MAX_SNAPSHOT_FILE_BYTES = 100 * 1024 * 1024
MAX_SNAPSHOT_CHANGES = 20000
_TERMINATE_GRACE_SECONDS = 5.0
_READ_RETRIES = 20
# Above any in-tree .gitattributes: what is in the working copy is byte for byte what is in the repository.
_NO_CONVERSIONS = "* -text -filter -ident -working-tree-encoding -eol -crlf -binary\n"
_GIT = "git"  # Replaced by use_git before a run: the runner resolves it by absolute path.
_NEUTRAL_GIT_CONFIG = ("-c", "core.fsmonitor=false", "-c", "core.protectNTFS=true", "-c", "core.protectHFS=true", "-c", "core.longpaths=true")
_MAX_LINK_TARGET_BYTES = 4096


def start_gateway_egress(egress: dict[str, Any] | None) -> Any:
    """The run's gateway proxy, on the port the driver named in the sandbox settings, or None when the run has no network.

    Loaded by path: this process runs isolated, and the proxy is standard library only.
    """
    if not egress:
        return None
    import importlib.util

    spec = importlib.util.spec_from_file_location("lightbulb_gateway_egress", Path(__file__).with_name("gateway_egress.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.GatewayEgressProxy(str(egress["host"]), port=int(egress["port"])).start()


class _Halt(Exception):
    def __init__(self, state: str, reason: str):
        super().__init__(reason)
        self.state, self.reason = state, reason


def write_json_atomic(path: Path, value: Any) -> None:
    # Unique per writer so the driver and supervisor can never rename each other's file away.
    temporary = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    with open(temporary, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle)
        handle.flush()
        os.fsync(handle.fileno())
    for attempt in range(_READ_RETRIES):
        try:
            os.replace(temporary, path)
            return
        except PermissionError:
            # Windows refuses to replace a file another process has open for a moment.
            if attempt == _READ_RETRIES - 1:
                raise
            time.sleep(0.05)


def read_json(path: Path) -> dict[str, Any] | None:
    for attempt in range(_READ_RETRIES):
        try:
            with open(path, encoding="utf-8") as handle:
                value = json.load(handle)
            return value if isinstance(value, dict) else None
        except FileNotFoundError:
            return None
        except (PermissionError, json.JSONDecodeError):
            if attempt == _READ_RETRIES - 1:
                return None
            time.sleep(0.05)
    return None


def _seal_mac(key: bytes, body: str) -> str:
    return hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()


def write_sealed(path: Path, key: bytes, value: Any) -> None:
    """Runner state: readable, but only the runner can write something ``read_sealed`` will accept."""
    body = json.dumps(value, sort_keys=True)
    write_json_atomic(path, {"body": body, "mac": _seal_mac(key, body)})


def read_sealed(path: Path, key: bytes) -> dict[str, Any] | None:
    """None when missing or not written by the runner. A bad seal is never an error to act on, only absence."""
    sealed = read_json(path)
    if sealed is None or not isinstance(sealed.get("body"), str) or not isinstance(sealed.get("mac"), str):
        return None
    if not hmac.compare_digest(sealed["mac"], _seal_mac(key, sealed["body"])):
        return None
    try:
        value = json.loads(sealed["body"])
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def hidden_process_flags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)


def _extended(path: str) -> str:
    """On Windows, the form of a path with no 260-character limit. A repository from elsewhere can hold deeper paths."""
    if os.name != "nt" or path.startswith("\\\\?\\"):
        return path
    absolute = os.path.abspath(path)
    return "\\\\?\\UNC\\" + absolute[2:] if absolute.startswith("\\\\") else "\\\\?\\" + absolute


def remove_tree(path: Path) -> None:
    def clear_read_only(function, target, _excinfo):
        os.chmod(target, stat.S_IWRITE)
        function(target)

    path = Path(_extended(str(path)))
    if not path.exists():
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=clear_read_only)
    else:
        shutil.rmtree(path, onerror=clear_read_only)


class _WindowsJob:
    """A job holding the agent and everything it starts, detached or not. No breakaway is permitted.

    If this supervisor dies, Windows closes the job and kills what is in it.
    """

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        class Basic(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                        ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t), ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", wintypes.DWORD), ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class Counters(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in ("r", "w", "o", "rb", "wb", "ob")]

        class Extended(ctypes.Structure):
            _fields_ = [("Basic", Basic), ("Io", Counters), ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

        self._ctypes = ctypes
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._ntdll = ctypes.WinDLL("ntdll")
        handle_type = wintypes.HANDLE
        self._kernel32.CreateJobObjectW.restype = handle_type
        self._kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        self._kernel32.SetInformationJobObject.argtypes = [handle_type, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        self._kernel32.AssignProcessToJobObject.argtypes = [handle_type, handle_type]
        self._kernel32.TerminateJobObject.argtypes = [handle_type, wintypes.UINT]
        self._ntdll.NtResumeProcess.argtypes = [handle_type]
        self._handle = self._kernel32.CreateJobObjectW(None, None)
        if not self._handle:
            raise OSError("Could not create a job for the coding agent")
        limits = Extended()
        limits.Basic.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not self._kernel32.SetInformationJobObject(self._handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            raise OSError("Could not limit the job for the coding agent")

    def adopt_and_resume(self, process: subprocess.Popen) -> None:
        handle = int(process._handle)  # noqa: SLF001 - the handle CreateProcess returned; no public accessor exists.
        if not self._kernel32.AssignProcessToJobObject(self._handle, handle):
            process.kill()
            raise OSError("Could not contain the coding agent in a job")
        self._ntdll.NtResumeProcess(handle)

    def terminate(self) -> None:
        self._kernel32.TerminateJobObject(self._handle, 1)


class AgentTree:
    """Everything the agent started, so all of it can be stopped before its work is reviewed."""

    def __init__(self) -> None:
        self._job = _WindowsJob() if os.name == "nt" else None
        self._process: subprocess.Popen | None = None
        if sys.platform.startswith("linux"):
            _become_subreaper()

    def popen_flags(self) -> dict[str, Any]:
        if self._job is not None:
            return {"creationflags": hidden_process_flags() | 0x4}  # CREATE_SUSPENDED, until it is in the job.
        return {"start_new_session": True}

    def started(self, process: subprocess.Popen) -> None:
        self._process = process
        if self._job is not None:
            self._job.adopt_and_resume(process)

    def stop_all(self) -> None:
        """Also for after a normal exit: a background process it left behind must not outlive the review."""
        if self._job is not None:
            self._job.terminate()
        elif self._process is not None:
            _kill_group(self._process.pid)
            if sys.platform.startswith("linux"):
                _kill_orphans()
        if self._process is not None:
            try:
                self._process.wait(timeout=_TERMINATE_GRACE_SECONDS)
            except subprocess.TimeoutExpired:
                self._process.kill()


def _kill_group(group: int) -> None:
    for signal_number in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(group, signal_number)
        except (ProcessLookupError, PermissionError):
            return
        time.sleep(0.2)


def _become_subreaper() -> None:
    """Linux: whatever the agent detaches is re-parented to this process, so it can still be found."""
    import ctypes

    try:
        ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0)  # PR_SET_CHILD_SUBREAPER
    except OSError:
        pass


def _kill_orphans() -> None:
    me = os.getpid()
    for _ in range(5):
        found = False
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            try:
                with open(f"/proc/{name}/stat", encoding="ascii", errors="replace") as handle:
                    parent = int(handle.read().rsplit(")", 1)[1].split()[1])
            except (OSError, ValueError, IndexError):
                continue
            if parent == me:
                found = True
                try:
                    os.kill(int(name), signal.SIGKILL)
                    os.waitpid(int(name), os.WNOHANG)
                except (OSError, ChildProcessError):
                    pass
        if not found:
            return
        time.sleep(0.2)


def terminate_tree(process: subprocess.Popen) -> None:
    """Stop a git step and anything it started. The agent itself is stopped through its AgentTree."""
    if process.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(process.pid)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), check=False,
        )
    else:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
    try:
        process.wait(timeout=_TERMINATE_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            process.kill()
        else:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        process.wait(timeout=_TERMINATE_GRACE_SECONDS)


def use_git(path: str) -> None:
    """The runner found git by absolute path. CreateProcess would otherwise try the current folder first."""
    global _GIT
    if not os.path.isabs(path):
        raise ValueError("git must be an absolute path")
    _GIT = path


def neutral_git_environment(environment: dict[str, str], run_dir: Path) -> dict[str, str]:
    """For local git work: no system or user configuration, no hooks, nothing but what the runner wrote."""
    empty = run_dir / "empty.gitconfig"
    if not empty.exists():
        empty.write_bytes(b"")
    neutral = {name: value for name, value in environment.items() if not name.upper().startswith("GIT_")}
    neutral.update({
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": str(empty), "GIT_TERMINAL_PROMPT": "0", "GIT_ATTR_NOSYSTEM": "1",
        "HOME": str(run_dir), "XDG_CONFIG_HOME": str(run_dir),
    })
    return neutral


def _run_git(arguments: list[str], *, env: dict[str, str], cwd: Path, input_bytes: bytes | None = None,
             stdin_file: Any = None, check: bool = True) -> subprocess.CompletedProcess:
    completed = subprocess.run(
        [_GIT, *_NEUTRAL_GIT_CONFIG, *arguments], cwd=str(cwd), env=env, input=input_bytes,
        stdin=stdin_file if stdin_file is not None else (None if input_bytes is not None else subprocess.DEVNULL),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if check and completed.returncode != 0:
        said = completed.stderr.decode("utf-8", "replace").strip().splitlines()
        raise _Halt("failed", f"git {arguments[0]} exited with {completed.returncode}. {said[-1][:300] if said else ''}".strip())
    return completed


def _git_path(relative: str) -> bytes:
    return os.fsencode(relative)


def _is_git_name(name: str) -> bool:
    """.git, and what NTFS or HFS would treat as the same name. Git itself refuses these when writing the index."""
    lowered = name.lower().rstrip(". ")
    return lowered == ".git" or lowered == "git~1"


def _is_link(path: str, mode: int, attributes: int) -> bool:
    return stat.S_ISLNK(mode) or bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _read_link(path: str) -> str:
    return os.readlink(path)


def _link_problem(relative: str, target: str) -> str:
    """Why a link cannot be published, or nothing. Reads only its text, so a target need not exist yet."""
    outside = "a link that points outside the working copy"
    text = target.replace("\\", "/")
    if not text or text.startswith("/") or re.match(r"[A-Za-z]:", text):
        return outside
    depth = relative.split("/")[:-1]
    for part in text.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            if not depth:
                return outside
            depth.pop()
            continue
        if _is_git_name(part):
            return "a link into the repository's own .git"
        depth.append(part)
    return ""


def _within(path: str, parent: str) -> bool:
    path, parent = os.path.normcase(path).rstrip(os.sep), os.path.normcase(parent).rstrip(os.sep)
    return path == parent or path.startswith(parent + os.sep)


class _ChangedWhileReading(Exception):
    pass


def _open_regular(path: str, expected: os.stat_result) -> Any:
    """Opens the file that was looked at, not whatever has been put at that path since."""
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
    opened = os.fstat(descriptor)
    if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (expected.st_dev, expected.st_ino):
        os.close(descriptor)
        raise _ChangedWhileReading
    return os.fdopen(descriptor, "rb")


def _tracked_link_text(path: str, info: os.stat_result) -> str | None:
    """Windows checks a tracked symlink out as a plain file holding its target. None if this is no longer that."""
    if info.st_size == 0 or info.st_size > _MAX_LINK_TARGET_BYTES:
        return None
    with _open_regular(path, info) as handle:
        data = handle.read(_MAX_LINK_TARGET_BYTES + 1)
    return None if b"\n" in data or b"\0" in data else data.decode("utf-8", "replace")


def take_snapshot(trusted: Path, work: Path, base_sha: str, run_dir: Path, env: dict[str, str]) -> dict[str, Any]:
    """Hash the working copy into the trusted repository without running git on anything the agent wrote.

    The tree is walked here, links are never followed, and a gitlink's directory is never opened, so a
    nested repository's configuration is not even read. Only ``.gitignore`` text reaches git, as data.
    A link is recorded as a link if it resolves inside the copy. A file with a hard link to somewhere else is not
    read at all: the runner can read what the agent's sandbox denied, and it would publish that as the agent's work.
    """
    git_env = {**neutral_git_environment(env, run_dir), "GIT_DIR": str(trusted)}
    base: dict[str, tuple[str, str]] = {}
    if base_sha:
        listing = _run_git(["ls-tree", "-r", "-z", base_sha], env=git_env, cwd=run_dir).stdout
        for row in listing.split(b"\0"):
            if row:
                meta, _, name = row.partition(b"\t")
                mode, _, sha = meta.decode().split(" ")
                base[os.fsdecode(name)] = (mode, sha)
    gitlinks = {path for path, (mode, _) in base.items() if mode == "160000"}
    # Removed from the copy before the agent ran. They stay as the approved base has them: not deleted, not changed.
    withheld = {path for path in base if holds_agent_config(path)}
    tracked_dirs = set()
    for path in base:
        parts = path.split("/")
        tracked_dirs.update("/".join(parts[:index]) for index in range(1, len(parts)))
    object_format = _run_git(["rev-parse", "--show-object-format"], env=git_env, cwd=run_dir).stdout.decode().strip() or "sha1"
    problems: list[str] = []
    seen: set[str] = set()
    updates: list[tuple[str, str, str]] = []
    changed: list[str] = []
    root = _extended(str(work))
    real_root = os.path.realpath(root)
    shared: dict[tuple[int, int], list[tuple[str, str, os.stat_result]]] = {}

    def record(relative: str, absolute: str, info: os.stat_result) -> None:
        if info.st_size > MAX_SNAPSHOT_FILE_BYTES:
            problems.append(f"{relative}: larger than {MAX_SNAPSHOT_FILE_BYTES // (1024 * 1024)} MB")
            return
        previous = base.get(relative)
        try:
            if os.name == "nt" and previous is not None and previous[0] == "120000":
                text = _tracked_link_text(absolute, info)
                if text is None:
                    previous = ("100644", previous[1])  # Written over with real content: no longer a link.
                else:
                    problem = _link_problem(relative, text)
                    if problem:
                        problems.append(f"{relative}: {problem}")
                        return
            digest = _blob_digest(absolute, info, object_format)
            mode = _file_mode(info, previous)
            if previous is None or base[relative][1] != digest or base[relative][0] != mode:
                written = _write_blob(absolute, info, env=git_env, cwd=run_dir)
                if written != digest:
                    problems.append(f"{relative}: changed while it was being read")
                    return
                updates.append((mode, digest, relative))
                changed.append(relative)
        except _ChangedWhileReading:
            problems.append(f"{relative}: changed while it was being read")

    level = [""]
    while level:
        files: list[tuple[str, str, os.stat_result]] = []
        directories: list[str] = []
        links: list[tuple[str, str]] = []
        made: list[str] = []
        for parent in level:
            absolute_parent = os.path.join(root, *parent.split("/")) if parent else root
            with os.scandir(absolute_parent) as entries:
                for entry in entries:
                    relative = f"{parent}/{entry.name}" if parent else entry.name
                    if relative in gitlinks:
                        seen.add(relative)
                        continue
                    if _is_git_name(entry.name):
                        if parent:
                            problems.append(f"{parent}: a nested git repository")
                        elif entry.name != ".git":
                            problems.append(f"{relative}: a name git treats as .git")
                        continue
                    if is_agent_config_name(entry.name):
                        made.append(relative)
                        continue
                    info = os.lstat(entry.path)
                    if _is_link(entry.path, info.st_mode, getattr(info, "st_file_attributes", 0)):
                        links.append((relative, entry.path))
                    elif stat.S_ISDIR(info.st_mode):
                        directories.append(relative)
                    elif stat.S_ISREG(info.st_mode):
                        files.append((relative, entry.path, info))
                    else:
                        problems.append(f"{relative}: a special file")
        ignored = _ignored_paths([*(path for path, _, _ in files if path not in base), *(path for path in directories if path not in tracked_dirs),
                                  *(path for path, _ in links if path not in base), *made],
                                 directories=set(directories), work=work, env=git_env)
        # Never published, and never loaded: the copy is stripped again before an agent is started in it.
        problems.extend(f"{relative}: coding-agent configuration or instructions, which a run may not add or change"
                        for relative in made if relative not in ignored)
        for relative, absolute in links:
            if relative in ignored:
                continue
            seen.add(relative)
            try:
                target = _read_link(absolute)
            except (OSError, ValueError):
                problems.append(f"{relative}: a link that could not be read")
                continue
            problem = _link_problem(relative, target)
            if not problem and not _within(os.path.realpath(absolute), real_root):
                problem = "a link that points outside the working copy"  # Only when followed: a chain of links can climb out.
            if problem:
                problems.append(f"{relative}: {problem}")
                continue
            data = os.fsencode(target.replace("\\", "/"))
            digest = _bytes_digest(data, object_format)
            if base.get(relative) != ("120000", digest):
                _run_git(["hash-object", "-w", "--no-filters", "--stdin"], env=git_env, cwd=run_dir, input_bytes=data)
                updates.append(("120000", digest, relative))
                changed.append(relative)
        for relative, absolute, info in files:
            if relative in ignored:
                continue
            seen.add(relative)
            if info.st_nlink > 1:  # Decided after the walk, when every link in the copy has been counted.
                shared.setdefault((info.st_dev, info.st_ino), []).append((relative, absolute, info))
            else:
                record(relative, absolute, info)
        level = [path for path in directories if path not in ignored]
    for names in shared.values():
        if len(names) < names[0][2].st_nlink:
            problems.extend(f"{relative}: a hard link to a file outside the working copy" for relative, _, _ in names)
        else:
            for relative, absolute, info in names:
                record(relative, absolute, info)
    removals = [path for path in base if path not in seen and path not in gitlinks and path not in withheld]
    changed.extend(removals)
    if len(changed) > MAX_SNAPSHOT_CHANGES:
        problems.append(f"more than {MAX_SNAPSHOT_CHANGES} changed files")
    if problems:
        return {"tree": "", "changed": sorted(set(changed)), "problems": sorted(set(problems))}
    index_env = {**git_env, "GIT_INDEX_FILE": str(run_dir / "snapshot.index")}
    (run_dir / "snapshot.index").unlink(missing_ok=True)
    if base_sha:
        _run_git(["read-tree", base_sha], env=index_env, cwd=run_dir)
    null = "0" * (64 if object_format == "sha256" else 40)
    rows = [f"0 {null}\t".encode() + _git_path(path) + b"\0" for path in removals]
    rows += [f"{mode} {digest}\t".encode() + _git_path(path) + b"\0" for mode, digest, path in updates]
    if rows:
        result = _run_git(["update-index", "-z", "--index-info"], env=index_env, cwd=run_dir, input_bytes=b"".join(rows), check=False)
        if result.returncode != 0:
            return {"tree": "", "changed": sorted(set(changed)), "problems": ["a changed path git refuses to record"]}
    tree = _run_git(["write-tree"], env=index_env, cwd=run_dir).stdout.decode().strip()
    (run_dir / "snapshot.index").unlink(missing_ok=True)
    return {"tree": tree, "changed": sorted(set(changed)), "problems": []}


def _ignored_paths(paths: list[str], *, directories: set[str], work: Path, env: dict[str, str]) -> set[str]:
    """Only reads .gitignore text. GIT_DIR is the trusted repository, so the agent's .git plays no part."""
    if not paths:
        return set()
    feed = b"".join(_git_path(path + ("/" if path in directories else "")) + b"\0" for path in paths)
    result = _run_git(["check-ignore", "--no-index", "-z", "--stdin"], env={**env, "GIT_WORK_TREE": str(work)}, cwd=work, input_bytes=feed, check=False)
    if result.returncode not in (0, 1):
        raise _Halt("failed", "Could not read the working copy's ignore rules.")
    return {os.fsdecode(row).rstrip("/") for row in result.stdout.split(b"\0") if row}


def _blob_digest(path: str, info: os.stat_result, object_format: str) -> str:
    digest = hashlib.new("sha256" if object_format == "sha256" else "sha1")
    digest.update(f"blob {info.st_size}\0".encode())
    with _open_regular(path, info) as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _bytes_digest(data: bytes, object_format: str) -> str:
    digest = hashlib.new("sha256" if object_format == "sha256" else "sha1")
    digest.update(f"blob {len(data)}\0".encode())
    digest.update(data)
    return digest.hexdigest()


def _file_mode(info: os.stat_result, previous: tuple[str, str] | None) -> str:
    if os.name == "nt":  # Windows has no executable bit, and a repository's symlink checks out as a plain file.
        return previous[0] if previous is not None else "100644"
    if previous is not None and previous[0] == "120000":
        return "100644"
    return "100755" if info.st_mode & stat.S_IXUSR else "100644"


def _write_blob(path: str, info: os.stat_result, *, env: dict[str, str], cwd: Path) -> str:
    with _open_regular(path, info) as handle:
        result = _run_git(["hash-object", "-w", "--no-filters", "--stdin"], env=env, cwd=cwd, stdin_file=handle)
    return result.stdout.decode().strip()


def nested_repository(work: Path) -> str:
    """What in the copy could hold a repository of the agent's own, described, or nothing. Links are never followed.

    The vendor CLI runs outside the sandbox, and git it starts in the copy goes into a submodule's
    directory and honours that repository's filters. A checkout never holds one, so only the agent made it.
    A folder that cannot be listed could hide one, so it counts too.
    """
    root = _extended(str(work))
    pending = [""]
    while pending:
        parent = pending.pop()
        absolute = os.path.join(root, *parent.split("/")) if parent else root
        try:
            entries = list(os.scandir(absolute))
        except OSError:
            return f"a folder Lightbulb cannot read at {parent or '.'}"
        for entry in entries:
            relative = f"{parent}/{entry.name}" if parent else entry.name
            if not parent and entry.name == ".git":
                continue  # The copy's own, checked by git_control_fingerprint.
            if _is_git_name(entry.name):
                return f"a git repository at {relative}"
            try:
                info = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue  # Gone since it was listed: nothing there to hide anything.
            except OSError:
                return f"a folder Lightbulb cannot read at {relative}"
            # A link or junction is never entered: it could loop, or lead out of the copy.
            if stat.S_ISDIR(info.st_mode) and not _is_link(entry.path, info.st_mode, getattr(info, "st_file_attributes", 0)):
                pending.append(relative)
    return ""


# What a vendor CLI loads from the folder it works in as its own configuration, extensions or standing instructions.
# Claude Code in print mode runs a repository's hooks, connects its .mcp.json servers and uses its settings' env and helper
# commands without asking (code.claude.com/docs/en/permissions.md, "What runs before you trust a folder"). Codex loads
# .codex/ for a trusted project and .agents/skills from the repository (learn.chatgpt.com/docs/config-file/config-advanced,
# /docs/build-skills). So none of these is ever in the copy an agent runs in, whatever a flag promises. Compared in lower case.
AGENT_CONFIG_NAMES = frozenset({
    ".codex", ".claude", ".agents", ".mcp.json", "agents.md", "agents.override.md", "claude.md", "claude.local.md",
})


def is_agent_config_name(name: str) -> bool:
    """NTFS and HFS treat a different case, and NTFS a trailing dot or space, as the same name."""
    return name.lower().rstrip(". ") in AGENT_CONFIG_NAMES


def holds_agent_config(relative: str) -> bool:
    return any(is_agent_config_name(part) for part in relative.split("/"))


def strip_agent_configuration(work: Path) -> list[str]:
    """Removes every agent configuration entry from the copy, at any depth, and says what went. Links are never followed.

    The approved base still holds them, and ``take_snapshot`` leaves them as they were, so they are neither lost nor
    reported as deleted. Raises OSError if one cannot be removed: the run must not start beside it.
    """
    root = _extended(str(work))
    removed: list[str] = []
    pending = [""]
    while pending:
        parent = pending.pop()
        absolute = os.path.join(root, *parent.split("/")) if parent else root
        for entry in list(os.scandir(absolute)):
            relative = f"{parent}/{entry.name}" if parent else entry.name
            if not parent and _is_git_name(entry.name):
                continue
            info = os.lstat(entry.path)
            link = _is_link(entry.path, info.st_mode, getattr(info, "st_file_attributes", 0))
            if is_agent_config_name(entry.name):
                if stat.S_ISDIR(info.st_mode) and not link:
                    remove_tree(Path(entry.path))
                elif stat.S_ISDIR(info.st_mode):
                    os.rmdir(entry.path)  # A junction or a directory link: the link goes, not what it points at.
                else:
                    if os.name == "nt" and not link:
                        os.chmod(entry.path, stat.S_IWRITE)
                    os.unlink(entry.path)
                if os.path.lexists(entry.path):
                    raise OSError(f"could not remove {relative}")
                removed.append(relative)
            elif stat.S_ISDIR(info.st_mode) and not link:
                pending.append(relative)
    return sorted(removed)


# What in the copy's own .git decides what git runs there: settings, hooks and attributes.
_GIT_CONTROL = ("config", "config.worktree", "commondir", "info", "hooks", "objects/info/alternates")
# What in the copy itself a vendor CLI could load as its own project configuration when it starts again.
_VENDOR_CONTROL = (".codex",)


def git_control_fingerprint(work: Path) -> str:
    """A digest of what in the copy's .git could make git run a program. Links are recorded, never followed."""
    digest = hashlib.sha256()
    root = Path(_extended(str(work)))
    git_dir = root / ".git"
    try:
        top = os.lstat(git_dir)
    except OSError:
        return "missing"
    if not stat.S_ISDIR(top.st_mode) or _is_link(str(git_dir), top.st_mode, getattr(top, "st_file_attributes", 0)):
        return "not-a-folder"
    try:
        vendor = sorted(name for name in os.listdir(root) if name.lower() in _VENDOR_CONTROL)
    except OSError:
        return "unlistable"
    for base, name in [*((git_dir, name) for name in _GIT_CONTROL), *((root, name) for name in vendor)]:
        pending = [name]
        while pending:
            relative = pending.pop()
            path = base / relative
            try:
                info = os.lstat(path)
            except FileNotFoundError:
                digest.update(f"{relative}\0absent\n".encode())
                continue
            except OSError:
                digest.update(f"{relative}\0unreadable\n".encode())
                continue
            if _is_link(str(path), info.st_mode, getattr(info, "st_file_attributes", 0)):
                try:
                    target = os.readlink(path)
                except (OSError, ValueError):
                    target = "\0unreadable"
                digest.update(f"{relative}\0link\0{target}\n".encode("utf-8", "surrogateescape"))
            elif stat.S_ISDIR(info.st_mode):
                digest.update(f"{relative}\0dir\n".encode())
                try:
                    pending.extend(sorted(f"{relative}/{entry}" for entry in os.listdir(path)))
                except OSError:
                    digest.update(f"{relative}\0unlistable\n".encode())
            elif stat.S_ISREG(info.st_mode):
                try:
                    content = path.read_bytes()
                except OSError:
                    content = b"\0unreadable"
                digest.update(f"{relative}\0file\0{info.st_mode & 0o777}\0".encode() + hashlib.sha256(content).digest() + b"\n")
            else:
                digest.update(f"{relative}\0other\0{stat.S_IFMT(info.st_mode)}\n".encode())
    return digest.hexdigest()


class Supervisor:
    def __init__(self, run_dir: Path, spec: dict[str, Any]):
        self.run_dir, self.spec = run_dir, spec
        self.key = bytes.fromhex(spec["key"])
        self.generation = spec["generation"]
        use_git(spec["git"])
        self.work = Path(spec["work_dir"])
        self.trusted = run_dir / "trusted.git"
        self.state = "starting"
        self._extra: dict[str, Any] = {}
        self._last_heartbeat = 0.0

    def _status(self, state: str, **extra: Any) -> None:
        self.state = state
        self._extra.update(extra)
        self._last_heartbeat = time.time()
        write_sealed(self.run_dir / "status.json", self.key, {
            "generation": self.generation, "state": state, "pid": os.getpid(),
            "heartbeat_at": self._last_heartbeat, **self._extra,
        })

    def _check(self) -> None:
        now = time.time()
        if now - self._last_heartbeat >= HEARTBEAT_SECONDS:
            self._status(self.state)
        stop = read_sealed(self.run_dir / "stop.json", self.key)
        if stop is not None and stop.get("generation", self.generation) >= self.generation:
            mode = stop.get("mode")
            raise _Halt("stopped" if mode == "cancel" else "paused", str(mode or "pause"))
        lease = read_sealed(self.run_dir / "lease.json", self.key)
        # A missing, unreadable or forged lease is an expired lease.
        if lease is None or not isinstance(lease.get("deadline_unix"), (int, float)) or now >= lease["deadline_unix"]:
            raise _Halt("paused", "lease_expired")

    def _step(self, argv: list[str], *, cwd: Path, env: dict[str, str], log) -> int:
        process = subprocess.Popen(
            argv, cwd=str(cwd), env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
            creationflags=hidden_process_flags(), start_new_session=os.name != "nt",
        )
        return self._watch(process)

    def _watch(self, process: subprocess.Popen, *, size_limited: Path | None = None, tree: AgentTree | None = None,
               limits: dict[str, Any] | None = None) -> int:
        """``limits`` are the hard caps on one task: agent time, steps and output. Reaching one stops the agent for good."""
        limits = limits or {}
        kept = "Lightbulb stopped it. Nothing was published; the working copy was kept."
        started = time.monotonic()
        marker = str(limits.get("marker") or "").encode()
        scanned = size_limited.stat().st_size if size_limited is not None and size_limited.exists() else 0
        steps = 0
        try:
            while True:
                code = process.poll()
                if code is not None:
                    return code
                self._check()
                if limits:
                    elapsed = time.monotonic() - started
                    self._extra["agent_seconds"] = int(elapsed)
                    if elapsed >= float(limits.get("seconds", 0)):
                        raise _Halt("failed", f"The coding agent reached the limit of {limits.get('minutes')} minutes for one task, so {kept}")
                    try:
                        stderr_size = (self.run_dir / "stderr.log").stat().st_size
                    except OSError:
                        stderr_size = 0
                    if stderr_size > int(limits.get("stderr_bytes", MAX_EVENT_LOG_BYTES)):
                        raise _Halt("failed", f"The coding agent produced too much error output, so {kept}")
                if size_limited is not None:
                    size = size_limited.stat().st_size
                    if size > int(limits.get("output_bytes", MAX_EVENT_LOG_BYTES)):
                        raise _Halt("failed", f"The coding agent produced too much output, so {kept}")
                    if marker and size > scanned:
                        with open(size_limited, "rb") as handle:
                            handle.seek(max(0, scanned - len(marker) + 1))
                            steps += handle.read(size - max(0, scanned - len(marker) + 1)).count(marker)
                        scanned = size
                        if steps > int(limits.get("max_steps", 1 << 30)):
                            raise _Halt("failed", f"The coding agent reached the limit of {limits.get('max_steps')} steps for one task, so {kept}")
                time.sleep(POLL_SECONDS)
        except BaseException:
            if tree is not None:
                tree.stop_all()
            else:
                terminate_tree(process)
            raise

    def _network_git(self, *arguments: str, env: dict[str, str], log) -> None:
        """The one git step that may use the user's own git settings, before any agent has run."""
        argv = [_GIT, "-c", f"core.hooksPath={self.run_dir / 'no-hooks'}", "-c", "protocol.ext.allow=never", *arguments]
        code = self._step(argv, cwd=self.run_dir, env={**env, "GIT_TERMINAL_PROMPT": "0"}, log=log)
        if code != 0:
            raise _Halt("failed", f"Could not fetch the approved repository: git {arguments[0]} exited with {code}.")

    def _prepare(self, env: dict[str, str]) -> None:
        plan = self.spec["prepare"]
        neutral = neutral_git_environment(env, self.run_dir)
        remove_tree(self.trusted)
        remove_tree(self.work)
        self.work.parent.mkdir(parents=True, exist_ok=True)
        (self.run_dir / "prepared.json").unlink(missing_ok=True)
        with open(self.run_dir / "stderr.log", "ab") as log:
            if plan.get("clone_source"):
                arguments = ["clone", "--bare", "--single-branch", "--no-tags", "--template="]
                if plan.get("base_branch"):
                    arguments += ["--branch", plan["base_branch"]]
                self._network_git(*arguments, "--", plan["clone_source"], str(self.trusted), env={**env, **plan.get("env", {})}, log=log)
            else:
                _run_git(["init", "-q", "--bare", "--template=", str(self.trusted)], env=neutral, cwd=self.run_dir)
        (self.trusted / "info").mkdir(exist_ok=True)
        (self.trusted / "info" / "attributes").write_text(_NO_CONVERSIONS, encoding="utf-8")
        trusted_env = {**neutral, "GIT_DIR": str(self.trusted)}
        head = _run_git(["rev-parse", "--verify", "-q", "HEAD^{commit}"], env=trusted_env, cwd=self.run_dir, check=False)
        base_sha = head.stdout.decode().strip() if head.returncode == 0 else ""
        # The agent's copy shares nothing with the trusted repository: no hardlinks, no alternates, no remote.
        if base_sha:
            _run_git(["clone", "-q", "--no-hardlinks", "--no-checkout", "--template=", "--", str(self.trusted), str(self.work)], env=neutral, cwd=self.run_dir)
        else:
            self.work.mkdir(parents=True)
            _run_git(["init", "-q", "--template="], env=neutral, cwd=self.work)
        (self.work / ".git" / "info").mkdir(exist_ok=True)
        (self.work / ".git" / "info" / "attributes").write_text(_NO_CONVERSIONS, encoding="utf-8")
        if base_sha:
            _run_git(["remote", "remove", "origin"], env=neutral, cwd=self.work)
            _run_git(["checkout", "-q", "-b", plan["branch"], base_sha], env=neutral, cwd=self.work)
        else:
            _run_git(["checkout", "-q", "-b", plan["branch"]], env=neutral, cwd=self.work)
        try:
            stripped = strip_agent_configuration(self.work)
        except OSError as error:
            raise _Halt("failed", "Lightbulb could not remove the repository's own coding-agent configuration from the working copy "
                                  f"({type(error).__name__}), so it will not start an agent there.") from error
        write_sealed(self.run_dir / "prepared.json", self.key, {
            "base_sha": base_sha, "git_control": git_control_fingerprint(self.work), "stripped": stripped[:50], "stripped_count": len(stripped),
        })

    def _agent(self, env: dict[str, str]) -> None:
        # Only the agent's: the clone before it, and the snapshot after it, have their own settings.
        env = {**env, **self.spec.get("agent_env", {})}
        nested = nested_repository(self.work)
        if nested:
            raise _Halt("failed", f"The working copy now holds {nested[:200]}, which only the coding agent could have made. "
                                  "Lightbulb will not start the agent there again. Nothing was published.")
        prepared = read_sealed(self.run_dir / "prepared.json", self.key) or {}
        if git_control_fingerprint(self.work) != prepared.get("git_control"):
            raise _Halt("failed", "The working copy's git settings, hooks or attributes were changed, which only the coding agent "
                                  "could have done. Lightbulb will not start the agent there again. Nothing was published.")
        try:  # Whatever an earlier launch left behind: a vendor CLI would load it as it starts.
            strip_agent_configuration(self.work)
        except OSError as error:
            raise _Halt("failed", "The working copy holds coding-agent configuration that Lightbulb could not remove "
                                  f"({type(error).__name__}), so it will not start the agent there again. Nothing was published.") from error
        prompt_path = self.run_dir / "prompt.txt"
        prompt = prompt_path.read_bytes()
        if hashlib.sha256(prompt).hexdigest() != self.spec.get("prompt_sha256"):
            raise _Halt("failed", "The prompt for this run was changed before it started.")
        events = self.run_dir / "events.jsonl"
        tree = AgentTree()
        try:  # Before the agent starts, so its commands never find the port taken by something else.
            egress = start_gateway_egress(self.spec.get("egress"))
        except (OSError, ValueError) as error:
            raise _Halt("failed", "Lightbulb could not open this run's access to the project gateway "
                                  f"({type(error).__name__}). Nothing ran. Choose Try again.") from error
        try:
            code = self._run_agent(env, events, prompt, prompt_path, tree)
        finally:
            if egress is not None:
                egress.stop()
            # The run's copy of the project key: only the agent's commands needed it, and they have stopped.
            if self.spec.get("key_file"):
                try:
                    Path(self.spec["key_file"]).unlink(missing_ok=True)
                except OSError:
                    pass
        # Before anything is reviewed: nothing the agent left running may touch what gets looked at.
        tree.stop_all()
        self._finish_agent(code, env)

    def _run_agent(self, env: dict[str, str], events: Path, prompt: bytes, prompt_path: Path, tree: "AgentTree") -> int:
        with open(events, "ab") as stdout, open(self.run_dir / "stderr.log", "ab") as stderr:
            process = subprocess.Popen(
                # Where a vendor CLI can be told its workspace, it starts in an empty folder of the runner's, not in the copy.
                self.spec["argv"], cwd=str(self.spec.get("start_dir") or self.work), env=env,
                stdin=subprocess.PIPE, stdout=stdout, stderr=stderr, **tree.popen_flags(),
            )
            tree.started(process)
            # Prompts go over stdin: never on a command line another local process could read.
            feeder = threading.Thread(target=self._feed, args=(process, prompt), daemon=True)
            feeder.start()
            prompt_path.unlink(missing_ok=True)
            self._status("running", agent_pid=process.pid)
            return self._watch(process, size_limited=events, tree=tree, limits=self.spec.get("limits"))

    def _finish_agent(self, code: int, env: dict[str, str]) -> None:
        self._status("snapshotting")
        prepared = read_sealed(self.run_dir / "prepared.json", self.key) or {}
        try:
            snapshot = take_snapshot(self.trusted, self.work, str(prepared.get("base_sha") or ""), self.run_dir, env)
        except OSError as error:
            snapshot = {"tree": "", "changed": [], "problems": [f"the working copy could not be read ({type(error).__name__})"]}
        write_sealed(self.run_dir / "snapshot.json", self.key, {"generation": self.generation, **snapshot})
        self._status("exited", returncode=code)

    @staticmethod
    def _feed(process: subprocess.Popen, prompt: bytes) -> None:
        try:
            process.stdin.write(prompt)
            process.stdin.close()
        except OSError:
            pass  # The process exited first; its exit code tells the story.

    def run(self) -> int:
        env = dict(os.environ)
        try:
            if self.spec.get("prepare"):
                self._status("preparing")
                self._check()
                self._prepare(env)
            self._status("starting_agent")
            self._check()
            self._agent(env)
        except _Halt as halt:
            self._status(halt.state, reason=halt.reason)
        except Exception as error:  # Reported as a failed run; a traceback here reaches nobody.
            self._status("failed", reason=f"The local supervisor stopped: {type(error).__name__}.")
        return 0


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    run_dir = Path(arguments[0])
    try:
        spec = json.loads(sys.stdin.buffer.read())
    except ValueError:
        return 2
    return Supervisor(run_dir, spec).run()


if __name__ == "__main__":
    sys.exit(main())

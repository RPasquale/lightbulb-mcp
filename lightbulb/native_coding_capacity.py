"""How many coding tasks this device runs at once.

Lightbulb does no coding itself, so a device can run many tasks. How many is set by what the device has free, not
by a fixed number: a task starts only when free memory stays above a floor after reserving what a task of that
coding agent is expected to use, CPU load is under a threshold, and the disk has room for another working copy.
What a task uses is learned from the peak memory of each task's processes (an exponentially weighted average per
coding agent), starting from 1.5 GB.

While tasks run, the runner measures them on every pass. When memory gets tight no new task starts; when it gets
critical the newest task is paused (its session and working copy are kept) and continues later, so the system never
has to kill one. The oldest task is never the one paused. A vendor plan limit holds new work for that coding agent
until the limit resets.

``psutil`` is used when it is installed. Without it the numbers come from the platform: ``/proc`` on Linux,
``vm_stat`` and ``ps`` on a Mac, and ``GlobalMemoryStatusEx`` / ``GetSystemTimes`` on Windows. A number that cannot
be read never blocks work on its own.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from typing import Any, Callable, Iterable

from lightbulb.native_coding_supervisor import read_json, write_json_atomic

MIB = 1024 * 1024
GIB = 1024 * MIB
DEFAULT_TASK_BYTES = int(1.5 * GIB)
SYSTEM_FLOOR_BYTES = 2 * GIB  # Left free for the person and the system, after every reservation.
CRITICAL_FLOOR_BYTES = 1 * GIB  # Below this the newest task is paused.
RESUME_MARGIN_BYTES = 512 * MIB  # A paused task waits for a little more than it needs, so it does not flap.
MIN_TASK_BYTES = 256 * MIB
MAX_TASK_BYTES = 16 * GIB
CPU_THRESHOLD = 0.85
DEFAULT_WORK_COPY_BYTES = 1 * GIB
DISK_FLOOR_BYTES = 2 * GIB
AUTO_CAP = 20  # The most at once when the target is auto.
MAX_CAP = 32  # The most a person can ask for.
EWMA_ALPHA = 0.3
STARTS_PER_PASS = 3  # Load shows up after a start, so a pass starts a few and the next pass looks again.
HOLD_COOLDOWN_SECONDS = 60.0
MIN_HELD_SECONDS = 60.0
RAMP_SECONDS = 600.0  # A task's clone and first steps: its reservation holds until it is measured.
_MEASURE_ENTRIES = 200_000
REASONS = ("memory", "cpu", "disk", "vendor_limit", "cap", "starting")


def parse_target(value: Any) -> int | None:
    """``auto`` (or nothing) is None; a number is kept between 1 and 32."""
    if value is None or str(value).strip().lower() in {"", "auto"}:
        return None
    number = int(str(value).strip())
    return max(1, min(number, MAX_CAP))


# ------------------------------------------------------------------ reading the device


def _read_text(path: str) -> str:
    try:
        with open(path, encoding="ascii", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def _run(argv: list[str]) -> str:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=5, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


class SystemProbe:
    """Free memory, CPU load, free disk and the memory of a process tree, on this device."""

    def __init__(self) -> None:
        try:
            import psutil  # type: ignore[import-not-found]
        except ImportError:
            psutil = None
        self._psutil = psutil
        self._windows_times: tuple[int, int] | None = None
        if psutil is not None:
            try:
                psutil.cpu_percent(interval=None)  # The first reading only starts the clock.
            except Exception:  # noqa: BLE001
                pass

    def memory(self) -> tuple[int, int] | None:
        """(available, total) bytes."""
        try:
            if self._psutil is not None:
                vm = self._psutil.virtual_memory()
                return int(vm.available), int(vm.total)
            if sys.platform.startswith("linux"):
                return _linux_memory(_read_text("/proc/meminfo"))
            if sys.platform == "darwin":
                return _mac_memory(_run(["/usr/bin/vm_stat"]), _run(["/usr/sbin/sysctl", "-n", "hw.memsize"]))
            if os.name == "nt":
                return _windows_memory()
        except Exception:  # noqa: BLE001 - an unreadable number never blocks work
            return None
        return None

    def cpu_load(self) -> float | None:
        """Busy share of all CPUs, 0 to 1."""
        try:
            if self._psutil is not None:
                return float(self._psutil.cpu_percent(interval=None)) / 100.0
            if os.name == "nt":
                return self._windows_cpu()
            if hasattr(os, "getloadavg"):
                return os.getloadavg()[0] / max(1, os.cpu_count() or 1)
        except Exception:  # noqa: BLE001
            return None
        return None

    def free_disk(self, path: Path) -> int | None:
        target = Path(path)
        while not target.exists() and target.parent != target:
            target = target.parent
        try:
            return int(shutil.disk_usage(target).free)
        except OSError:
            return None

    def tree_rss(self, pids: Iterable[int]) -> int | None:
        """Resident memory of these processes and everything under them, each process counted once."""
        roots = {int(pid) for pid in pids if isinstance(pid, int) and pid > 0}
        if not roots:
            return None
        try:
            if self._psutil is not None:
                return self._psutil_tree(roots)
            if sys.platform.startswith("linux"):
                return _tree_total(_linux_processes(), roots)
            if sys.platform == "darwin":
                return _tree_total(_ps_processes(_run(["/bin/ps", "-A", "-o", "pid=,ppid=,rss="])), roots)
        except Exception:  # noqa: BLE001
            return None
        return None

    def _psutil_tree(self, roots: set[int]) -> int | None:
        seen: dict[int, int] = {}
        for pid in roots:
            try:
                process = self._psutil.Process(pid)
                for member in [process, *process.children(recursive=True)]:
                    if member.pid not in seen:
                        seen[member.pid] = int(member.memory_info().rss)
            except Exception:  # noqa: BLE001 - it ended between the listing and the reading
                continue
        return sum(seen.values()) if seen else None

    def _windows_cpu(self) -> float | None:
        import ctypes
        from ctypes import wintypes

        idle, kernel, user = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
        if not ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
            return None
        value = lambda ft: (ft.dwHighDateTime << 32) | ft.dwLowDateTime  # noqa: E731
        idle_now, total_now = value(idle), value(kernel) + value(user)  # Kernel time includes idle time.
        previous, self._windows_times = self._windows_times, (idle_now, total_now)
        if previous is None or total_now <= previous[1]:
            return None
        return max(0.0, min(1.0, 1.0 - (idle_now - previous[0]) / (total_now - previous[1])))


def _linux_memory(text: str) -> tuple[int, int] | None:
    values = {}
    for line in text.splitlines():
        name, _, rest = line.partition(":")
        parts = rest.split()
        if parts and parts[0].isdigit():
            values[name] = int(parts[0]) * 1024
    if "MemAvailable" not in values or "MemTotal" not in values:
        return None
    return values["MemAvailable"], values["MemTotal"]


def _mac_memory(vm_stat: str, memsize: str) -> tuple[int, int] | None:
    page = re.search(r"page size of (\d+) bytes", vm_stat)
    if page is None or not memsize.strip().isdigit():
        return None
    pages = {}
    for line in vm_stat.splitlines():
        match = re.match(r"Pages ([a-z ]+):\s+(\d+)", line.strip())
        if match:
            pages[match.group(1)] = int(match.group(2))
    available = sum(pages.get(name, 0) for name in ("free", "inactive", "speculative")) * int(page.group(1))
    return available, int(memsize.strip())


def _windows_memory() -> tuple[int, int] | None:
    import ctypes

    class MemoryStatus(ctypes.Structure):
        _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong)] + [
            (name, ctypes.c_ulonglong) for name in ("total", "available", "total_page", "available_page", "total_virtual",
                                                    "available_virtual", "available_extended")]

    status = MemoryStatus()
    status.dwLength = ctypes.sizeof(MemoryStatus)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        return None
    return int(status.available), int(status.total)


def _linux_processes() -> dict[int, tuple[int, int]]:
    """pid -> (parent, resident bytes), from /proc."""
    page = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
    processes = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        stat = _read_text(f"/proc/{name}/stat")
        statm = _read_text(f"/proc/{name}/statm").split()
        try:
            parent = int(stat.rsplit(")", 1)[1].split()[1])
            processes[int(name)] = (parent, int(statm[1]) * page)
        except (IndexError, ValueError):
            continue
    return processes


def _ps_processes(text: str) -> dict[int, tuple[int, int]]:
    processes = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 3 and all(part.isdigit() for part in parts):
            processes[int(parts[0])] = (int(parts[1]), int(parts[2]) * 1024)
    return processes


def _tree_total(processes: dict[int, tuple[int, int]], roots: set[int]) -> int | None:
    children: dict[int, list[int]] = {}
    for pid, (parent, _) in processes.items():
        children.setdefault(parent, []).append(pid)
    seen: set[int] = set()
    pending = [pid for pid in roots if pid in processes]
    while pending:
        pid = pending.pop()
        if pid in seen:
            continue
        seen.add(pid)
        pending.extend(children.get(pid, ()))
    return sum(processes[pid][1] for pid in seen) if seen else None


def folder_size(path: Path, limit: int = _MEASURE_ENTRIES) -> int | None:
    """Bytes under a folder, stopping after ``limit`` entries. Links are not followed."""
    total, count, pending = 0, 0, [str(path)]
    while pending:
        try:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    count += 1
                    if count > limit:
                        return total
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            pending.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total if count else None


# ------------------------------------------------------------------ deciding


@dataclass
class TaskLoad:
    """What the runner knows about one claimed task on this pass."""
    task_id: str
    harness: str
    active: bool = False  # Its processes are running (or starting).
    paused: bool = False  # Stopped, waiting to continue the same session.
    held: bool = False  # Paused by this scheduler to free memory.
    held_at: float = 0.0
    vendor_wait: bool = False  # Waiting for the coding agent's plan limit to reset.
    pids: list[int] = field(default_factory=list)
    created_at: float = 0.0  # When the task first started on this device: the newest is paused first.
    launched_at: float = 0.0  # Its latest launch.
    work_dir: str = ""


class CapacityScheduler:
    """One device's admission decisions. ``begin_pass`` measures, then each start or resume asks, then ``end_pass``."""

    def __init__(self, state_path: Path | None = None, *, target: Any = "auto", probe: SystemProbe | None = None,
                 clock: Callable[[], float] = time.time, work_root: Path | None = None):
        self.target = parse_target(target)
        self.cap = self.target if self.target is not None else AUTO_CAP
        self._path = Path(state_path) if state_path is not None else None
        self._probe = probe or SystemProbe()
        self._clock = clock
        self._work_root = Path(work_root) if work_root is not None else (self._path.parent if self._path else Path.home())
        saved = (read_json(self._path) if self._path is not None and self._path.exists() else None) or {}
        self._memory_cost: dict[str, float] = {str(k): float(v) for k, v in (saved.get("memory") or {}).items()
                                              if isinstance(v, (int, float))}
        self._disk_cost: dict[str, float] = {str(k): float(v) for k, v in (saved.get("work_copy") or {}).items()
                                            if isinstance(v, (int, float))}
        self._peaks: dict[str, tuple[str, int, str]] = {}  # task -> (harness, peak rss, work dir), while it runs
        self._vendor: dict[str, float] = {}
        self._last_hold = 0.0
        self._report: dict[str, Any] = {}
        self._reset_pass()

    # -- learning

    def expected_memory(self, harness: str) -> int:
        return int(min(max(self._memory_cost.get(harness, DEFAULT_TASK_BYTES), MIN_TASK_BYTES), MAX_TASK_BYTES))

    def expected_work_copy(self, harness: str) -> int:
        return int(max(self._disk_cost.get(harness, DEFAULT_WORK_COPY_BYTES), 64 * MIB))

    def learn(self, harness: str, peak_rss: int) -> None:
        if peak_rss <= 0:
            return
        old = self._memory_cost.get(harness, DEFAULT_TASK_BYTES)
        self._memory_cost[harness] = EWMA_ALPHA * peak_rss + (1 - EWMA_ALPHA) * old
        self._save()

    def learn_work_copy(self, harness: str, size: int) -> None:
        if size <= 0:
            return
        old = self._disk_cost.get(harness, DEFAULT_WORK_COPY_BYTES)
        self._disk_cost[harness] = EWMA_ALPHA * size + (1 - EWMA_ALPHA) * old
        self._save()

    def _save(self) -> None:
        if self._path is None:
            return
        try:
            write_json_atomic(self._path, {"memory": self._memory_cost, "work_copy": self._disk_cost})
        except OSError:
            pass

    # -- one pass

    def _reset_pass(self) -> None:
        self._count = 0
        self._starts = 0
        self._reserved = 0
        self._disk_reserved = 0
        self._available: int | None = None
        self._total: int | None = None
        self._cpu: float | None = None
        self._disk: int | None = None
        self._resume_ok: set[str] = set()
        self._active_ids: set[str] = set()
        self._deferred: dict[str, str] = {}  # Paused tasks this pass decided must wait, and why.
        self._blocked = ""  # Why an older paused task could not continue: new work waits behind it.
        self._waiting = 0
        self._reasons: list[str] = []

    def begin_pass(self, tasks: list[TaskLoad], vendor_limits: dict[str, float] | None = None) -> list[str]:
        """Measure, and decide which paused tasks continue. Returns the tasks to pause now for memory."""
        now = self._clock()
        self._reset_pass()
        self._vendor = {harness: until for harness, until in (vendor_limits or {}).items() if until > now}
        memory = self._probe.memory()
        if memory is not None:
            self._available, self._total = memory
        self._cpu = self._probe.cpu_load()
        self._disk = self._probe.free_disk(self._work_root)
        active = [task for task in tasks if task.active]
        for task in active:
            rss = self._probe.tree_rss(task.pids)
            expected = self.expected_memory(task.harness)
            if rss is not None:
                _, peak, _ = self._peaks.get(task.task_id, (task.harness, 0, task.work_dir))
                self._peaks[task.task_id] = (task.harness, max(peak, rss), task.work_dir)
                self._reserved += max(0, expected - rss)
            elif now - task.launched_at < RAMP_SECONDS:
                self._reserved += expected  # Not measurable here: reserve it while it ramps up.
            else:
                self._peaks.setdefault(task.task_id, (task.harness, 0, task.work_dir))
            if now - task.launched_at < RAMP_SECONDS:
                self._disk_reserved += self.expected_work_copy(task.harness)
        # What stopped running since the last pass teaches what a task costs.
        running = {task.task_id for task in active}
        for task_id in [task_id for task_id in self._peaks if task_id not in running]:
            harness, peak, work_dir = self._peaks.pop(task_id)
            self.learn(harness, peak)
            if work_dir:
                size = folder_size(Path(work_dir))
                if size:
                    self.learn_work_copy(harness, size)
        self._count = len(active)
        self._active_ids = {task.task_id for task in active}
        holds: list[str] = []
        if (self._available is not None and self._available < CRITICAL_FLOOR_BYTES and len(active) > 1
                and now - self._last_hold >= HOLD_COOLDOWN_SECONDS):
            newest = max(active, key=lambda task: (task.created_at, task.task_id))
            holds.append(newest.task_id)
            self._active_ids.discard(newest.task_id)
            self._deferred[newest.task_id] = "memory"
            self._last_hold = now
            self._count -= 1
            self._reasons.append("memory")
        # Paused work continues before new work starts, oldest first, while it fits.
        waiting = sorted((task for task in tasks if task.paused and not task.active and not task.vendor_wait
                          and task.task_id not in holds), key=lambda task: (task.created_at, task.task_id))
        for task in waiting:
            reason = ""
            if task.held and now - task.held_at < MIN_HELD_SECONDS:
                reason = "memory"
            elif self._count > 0:
                reason = self._fits(task.harness, margin=RESUME_MARGIN_BYTES if task.held else 0)
            if reason:
                self._deferred[task.task_id] = reason
                self._blocked = self._blocked or reason
                self._reasons.append(reason)
                self._waiting += 1
                continue
            self._take(task.harness)
            self._resume_ok.add(task.task_id)
        self._waiting += sum(1 for task in tasks if task.vendor_wait)
        return holds

    def _fits(self, harness: str, *, margin: int = 0) -> str:
        if self._count >= self.cap:
            return "cap"
        if harness in self._vendor:
            return "vendor_limit"
        if self._starts >= STARTS_PER_PASS:
            return "starting"
        need_disk = self.expected_work_copy(harness)
        if self._disk is not None:
            floor = DISK_FLOOR_BYTES if self._count > 0 else 512 * MIB
            if self._disk - self._disk_reserved - need_disk < floor:
                return "disk"
        if self._count == 0:
            return ""  # One task always runs: a small device still makes progress.
        if self._available is not None:
            if self._available - self._reserved - self.expected_memory(harness) < SYSTEM_FLOOR_BYTES + margin:
                return "memory"
        if self._cpu is not None and self._cpu >= CPU_THRESHOLD:
            return "cpu"
        return ""

    def _take(self, harness: str) -> None:
        self._count += 1
        self._starts += 1
        self._reserved += self.expected_memory(harness)
        self._disk_reserved += self.expected_work_copy(harness)

    def admit(self, harness: str) -> str:
        """For a queued task: "" when it may start now, else why it waits."""
        reason = self._blocked or self._fits(harness)
        if reason:
            self._waiting += 1
            self._reasons.append(reason)
            return reason
        self._take(harness)
        return ""

    def may_resume(self, task_id: str, harness: str) -> str:
        """For a paused task about to continue: "" when it may, else why it waits."""
        if task_id in self._resume_ok or task_id in self._active_ids:
            return ""  # Already counted on this pass.
        if task_id in self._deferred:
            return self._deferred[task_id]
        reason = self._fits(harness, margin=RESUME_MARGIN_BYTES)
        if reason:
            return reason
        self._take(harness)
        self._resume_ok.add(task_id)
        return ""

    def end_pass(self) -> dict[str, Any]:
        reason = next((name for name in ("vendor_limit", "memory", "disk", "cpu", "cap", "starting") if name in self._reasons), "none")
        report: dict[str, Any] = {
            "running": min(self._count, 999), "queued": min(self._waiting, 9999), "limit": self.cap,
            "target": "auto" if self.target is None else "manual", "limit_reason": reason,
        }
        if self._available is not None:
            report["free_memory_mb"] = int(self._available // MIB)
        if self._total is not None:
            report["total_memory_mb"] = int(self._total // MIB)
        if self._vendor:
            report["vendor_limits"] = {harness: datetime.fromtimestamp(until, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                                       for harness, until in sorted(self._vendor.items())}
        self._report = report
        return report

    def report(self) -> dict[str, Any]:
        """The last pass, for the next check-in."""
        return dict(self._report)


WAITING_TEXT = {
    "memory": "Waiting for memory to free up on this device.",
    "cpu": "Waiting while this device is busy.",
    "disk": "Waiting for disk space on this device.",
    "cap": "Waiting for a free slot on this device.",
    "starting": "Waiting while other tasks start on this device.",
}


def waiting_text(reason: str, harness: str = "", until: float = 0.0) -> str:
    if reason == "vendor_limit":
        return vendor_limit_text(harness, until)
    return WAITING_TEXT.get(reason, "Waiting for room on this device.") + " It continues where it left off."


def vendor_limit_text(harness: str, until: float = 0.0) -> str:
    plan = "Claude plan" if harness == "claude_code" else "Codex usage" if harness == "codex" else "plan"
    when = f" (about {time.strftime('%H:%M', time.localtime(until))} on this device)" if until else ""
    return f"Waiting for your {plan} limit to reset{when}. It continues where it left off."


# ------------------------------------------------------------------ vendor limits

_LIMIT = re.compile(
    r"usage limit|rate[ _-]?limit|limit reached|hit your (?:usage |plan )?limit|too many requests|"
    r"(?:5|five)-hour limit|weekly limit|usage_limit|out of (?:extra )?usage", re.IGNORECASE)
_EPOCH = re.compile(r"\|(\d{10})\b")
_SECONDS = re.compile(r"resets?_in_seconds[\"']?\s*[:=]\s*(\d+)", re.IGNORECASE)
_RELATIVE = re.compile(r"(?:try again|retry|resets?)(?: again)? in (\d+(?:\.\d+)?)\s*(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h)\b",
                       re.IGNORECASE)
_CLOCK = re.compile(r"(?:resets?|try again)(?: at)?\b[^0-9\n]{0,40}?(?:\d{4}\s+)?(\d{1,2})(?::(\d{2}))?\s*([ap])\.?m\.?",
                    re.IGNORECASE)


def vendor_limit_in(text: str, now: float | None = None) -> float | None:
    """When a coding agent's output says its plan or rate limit was reached: the reset time (0 when not said).

    None when it is not a limit at all.
    """
    if not text or not _LIMIT.search(text):
        return None
    now = time.time() if now is None else now
    match = _EPOCH.search(text)
    if match:
        return float(match.group(1))
    match = _SECONDS.search(text)
    if match:
        return now + float(match.group(1))
    match = _RELATIVE.search(text)
    if match:
        unit = match.group(2).lower()[0]
        return now + float(match.group(1)) * {"s": 1, "m": 60, "h": 3600}[unit]
    match = _CLOCK.search(text)
    if match:
        hour = int(match.group(1)) % 12 + (12 if match.group(3).lower() == "p" else 0)
        minute = int(match.group(2) or 0)
        if hour < 24 and minute < 60:
            local = time.localtime(now)
            candidate = time.mktime((local.tm_year, local.tm_mon, local.tm_mday, hour, minute, 0, 0, 0, -1))
            return candidate if candidate > now else candidate + 86400
    return 0.0


def vendor_backoff_seconds(streak: int) -> float:
    """When the reset time was not said: 20 minutes, doubling for each limit in a row, at most 2 hours."""
    return float(min(20 * 60 * (2 ** max(0, streak - 1)), 2 * 3600))

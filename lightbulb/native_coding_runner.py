"""The ``lightbulb coding-agent`` runner: the user's coding agent, on their own device.

It holds one outbound connection to the user's Lightbulb, by polling, and needs no
inbound port. It claims only work the user approved for this device, and runs it with
the drivers in ``native_coding_drivers`` through the existing governed worker. The
connection is per account: one sign-in here serves every Project the user can edit,
and Lightbulb re-checks tenant, company and Project access on every call.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import platform
import sys
from urllib.parse import urlsplit
import threading
import time
from typing import Any, Callable
from uuid import UUID, uuid4

import httpx
from pydantic import SecretStr

from lightbulb._version import __version__
from lightbulb.coding_relay import ApplianceOffline
from lightbulb.errors import AuthenticationError, LightbulbError, NotFoundError, PermissionDenied, RateLimitedError, ServerError
from lightbulb.local_secret_store import protect_secret, unprotect_secret
from lightbulb.native_coding import PROTOCOL_REVISION, AccountConnection, NativeCodingAccountClient, NativeCodingClient, RuntimeConnection
from lightbulb.native_coding_capacity import CapacityScheduler, TaskLoad
from lightbulb.native_coding_drivers import LocalCliDriver, PROFILES
from lightbulb.native_coding_runtime import (
    ClaudeCodeRuntimeAdapter,
    CodexRuntimeAdapter,
    NativeCodingBusyError,
    NativeCodingJournal,
    NativeCodingWorker,
)
from lightbulb.native_coding_supervisor import read_json, write_json_atomic

DEFAULT_POLL_SECONDS = 10.0
MAX_BACKOFF_SECONDS = 60.0
_LOGIN_CHECK_SECONDS = 300.0
_PROTOCOL = "lightbulb.native_coding_runtime.v1"
_SECRET_PURPOSE = "native-coding-connection"
_PROJECT_KEY_PURPOSE = "native-coding-project-key"
_ADAPTERS = {"codex": CodexRuntimeAdapter, "claude_code": ClaudeCodeRuntimeAdapter}
# Server states in which this device holds the task: it may have processes running, or be paused and continue.
_HELD_HERE = {"claimed", "running", "waiting_for_user", "cancel_requested"}


def default_home() -> Path:
    configured = os.environ.get("LIGHTBULB_CODING_AGENT_HOME")
    return Path(configured) if configured else Path.home() / ".lightbulb" / "coding-agent"


def default_label(harness: str) -> str:
    return f"{PROFILES[harness].display_name} on {platform.node() or 'this device'}"[:120]


def device_facts(server_url: str) -> dict[str, Any]:
    """What Lightbulb shows when a person picks a device: its name, and whether it is the Lightbulb computer itself.

    ``appliance_host`` only says this runner reaches Lightbulb on loopback. It is a label, never an access decision.
    """
    host = (urlsplit(server_url).hostname or "").lower()
    return {
        "device_name": (platform.node() or "this device")[:120],
        "appliance_host": host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".localhost"),
        "protocol_revision": PROTOCOL_REVISION,
    }


@dataclass(frozen=True)
class ProjectKeys:
    """One connection's runner key for one Project, as the worker sees it: what it holds, and keeping a new one."""
    store: "DeviceStore"
    connection_id: UUID
    project_id: UUID

    def held(self) -> str:
        return self.store.project_key_prefix(self.connection_id, self.project_id)

    def save(self, key: str) -> None:
        self.store.save_project_key(self.connection_id, self.project_id, key)


@dataclass(frozen=True)
class DeviceConnection:
    id: UUID
    harness: str
    label: str
    secret: SecretStr = field(repr=False)


class DeviceStore:
    """This device's identity and connection secrets for one Lightbulb. Secrets stay OS-protected at rest."""

    def __init__(self, home: str | Path, server_url: str):
        self.server_url = server_url.rstrip("/")
        self.root = Path(home) / hashlib.sha256(self.server_url.encode()).hexdigest()[:16]
        self.root.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(self.root, 0o700)
        self._path = self.root / "connections.json"

    @property
    def journal_path(self) -> Path:
        return self.root / "journal.db"

    def _read(self) -> dict[str, Any]:
        return read_json(self._path) or {"device_id": "", "connections": []}

    def device_id(self) -> str:
        state = self._read()
        if not state.get("device_id"):
            state["device_id"] = uuid4().hex
            write_json_atomic(self._path, state)
        return state["device_id"]

    def connections(self) -> list[DeviceConnection]:
        return [
            DeviceConnection(
                id=UUID(row["id"]), harness=row["harness"], label=row["label"],
                secret=SecretStr(unprotect_secret(row["secret"], purpose=_SECRET_PURPOSE, context=self._context(row["id"])).decode()),
            )
            for row in self._read().get("connections", ())
        ]

    def save(self, connection: AccountConnection) -> DeviceConnection:
        if connection.connection_secret is None:
            raise ValueError("Lightbulb did not return a connection secret")
        secret = connection.connection_secret.get_secret_value()
        state = self._read()
        state["connections"] = [row for row in state.get("connections", ()) if row["harness"] != connection.harness]
        state["connections"].append({
            "id": str(connection.id), "harness": connection.harness, "label": connection.label,
            "secret": protect_secret(secret.encode(), purpose=_SECRET_PURPOSE, context=self._context(str(connection.id))),
        })
        write_json_atomic(self._path, state)
        return DeviceConnection(connection.id, connection.harness, connection.label, SecretStr(secret))

    def remove(self, connection_id: UUID) -> None:
        state = self._read()
        state["connections"] = [row for row in state.get("connections", ()) if row["id"] != str(connection_id)]
        # Its runner keys went with the connection on Lightbulb's side too.
        state["project_keys"] = [row for row in state.get("project_keys", ()) if row["connection"] != str(connection_id)]
        write_json_atomic(self._path, state)

    # -- runner keys: the dev project key Lightbulb gave this device's coding agent for one Project, kept until revoked

    def project_key(self, connection_id: UUID, project_id: UUID) -> str | None:
        for row in self._read().get("project_keys", ()):
            if row["connection"] == str(connection_id) and row["project"] == str(project_id):
                try:
                    return unprotect_secret(row["key"], purpose=_PROJECT_KEY_PURPOSE,
                                            context=self._key_context(connection_id, project_id)).decode()
                except Exception:  # noqa: BLE001 - a key that cannot be opened is no key; the next claim gets a new one.
                    return None
        return None

    def held_project_keys(self, connection_id: UUID) -> list[str]:
        """Every runner key this connection holds, for the outgoing scan."""
        keys = []
        for row in self._read().get("project_keys", ()):
            if row["connection"] == str(connection_id):
                key = self.project_key(connection_id, UUID(row["project"]))
                if key:
                    keys.append(key)
        return keys

    def project_key_prefix(self, connection_id: UUID, project_id: UUID) -> str:
        """What a claim says this device holds: the key's prefix, never the key."""
        key = self.project_key(connection_id, project_id)
        return key[:18] if key else ""

    def save_project_key(self, connection_id: UUID, project_id: UUID, key: str) -> None:
        if not key.startswith("lbpk_dev_"):
            raise ValueError("Only a dev project key is kept for the coding agent")
        state = self._read()
        rows = [row for row in state.get("project_keys", ())
                if not (row["connection"] == str(connection_id) and row["project"] == str(project_id))]
        rows.append({"connection": str(connection_id), "project": str(project_id), "prefix": key[:18],
                     "key": protect_secret(key.encode(), purpose=_PROJECT_KEY_PURPOSE,
                                           context=self._key_context(connection_id, project_id))})
        state["project_keys"] = rows
        write_json_atomic(self._path, state)

    def _key_context(self, connection_id: UUID, project_id: UUID) -> str:
        return f"{self.server_url}:{connection_id}:{project_id}"

    def _context(self, connection_id: str) -> str:
        return f"{self.server_url}:{connection_id}"


def connect_device(
    client: Any, store: DeviceStore, drivers: dict[str, LocalCliDriver], *, label: str | None = None,
) -> list[DeviceConnection]:
    """Register each installed coding agent this device has not registered yet. One sign-in, every Project."""
    account = client.native_coding_account()
    existing = {connection.harness: connection for connection in store.connections()}
    connected = []
    for harness, driver in drivers.items():
        if harness in existing:
            connected.append(existing[harness])
            continue
        if not driver.installed():
            continue
        registered = account.connect(
            store.device_id(), harness, label or default_label(harness),
            cli_version=driver.cli_version() or None, vendor_login=driver.login_state(),
            device=device_facts(store.server_url),
        )
        connected.append(store.save(registered))
    return connected


class SignedOut(RuntimeError):
    """The Lightbulb sign-in lapsed and could not be renewed without the user."""


class CodingAgentRunner:
    """Bounded polling passes over this device's connections. Scheduling is ``run_forever``.

    How many tasks run at once is the ``CapacityScheduler``'s decision on each pass: ``max_active`` is "auto" (as many
    as memory, CPU and disk allow, up to 20) or a number from 1 to 32, which is then the most at once.
    """

    def __init__(
        self,
        client: Any,
        store: DeviceStore,
        drivers: dict[str, LocalCliDriver],
        *,
        max_active: int | str = "auto",
        log: Callable[[str], None] | None = None,
        on_state: Callable[[str], None] | None = None,
        scheduler: CapacityScheduler | None = None,
    ):
        self._client = client
        self._store = store
        self._drivers = drivers
        root = getattr(store, "root", None)
        self._scheduler = scheduler or CapacityScheduler(
            root / "capacity.json" if root is not None else None, target=max_active, work_root=root)
        self._max_active = self._scheduler.cap
        self._log = log or (lambda message: print(message, file=sys.stderr, flush=True))
        # For a supervisor: "online", "appliance_offline" or "reconnecting", said when it changes.
        self._on_state = on_state or (lambda _state: None)
        self._state = ""
        self._account: NativeCodingAccountClient = client.native_coding_account()
        self._workers: dict[tuple[UUID, UUID], NativeCodingWorker] = {}
        self._index: NativeCodingJournal | None = None
        self._login: dict[str, tuple[float, str, str]] = {}
        self._last_errors: dict[str, str] = {}
        self._auth_failures = 0

    @property
    def capacity(self) -> dict[str, Any]:
        """What the last pass found: running, waiting here, the most at once, and why work waits."""
        return self._scheduler.report()

    def tick(self) -> None:
        """Check in on every connection and advance its work. A failure in one task never stops the others.

        All connections check in first, so the scheduler sees every task on this device before it starts any.
        """
        polled = []
        for connection in self._store.connections():
            driver = self._drivers.get(connection.harness)
            if driver is not None:
                # The driver reads this connection's runner key for a Project when it starts the agent, never earlier.
                driver.project_keys = lambda project, _id=connection.id: self._store.project_key(_id, UUID(str(project)))
                driver.known_project_keys = lambda _id=connection.id: self._store.held_project_keys(_id)
                driver.resume_gate = self._scheduler.may_resume
                inbox = self._check_in(connection, driver)
                if inbox is not None:
                    polled.append((connection, driver, inbox))
        loads = [load for connection, driver, inbox in polled for load in self._loads(driver, inbox)]
        vendor = {harness: driver.vendor_limit() for harness, driver in self._drivers.items() if hasattr(driver, "vendor_limit")}
        for task_id in self._scheduler.begin_pass(loads, vendor):
            harness = next(load.harness for load in loads if load.task_id == task_id)
            try:
                self._drivers[harness].hold(task_id)
                self._log(f"Task {task_id[:8]}: paused to keep this device from running out of memory; it continues later.")
            except (OSError, ValueError):
                pass
        try:
            for connection, driver, inbox in polled:
                self._tick_connection(connection, driver, inbox)
        finally:
            self._scheduler.end_pass()

    def _loads(self, driver: LocalCliDriver, inbox: list[Any]) -> list[TaskLoad]:
        if not hasattr(driver, "resource_view"):
            return []
        loads = []
        for item in inbox:
            if item.task.status not in _HELD_HERE:
                continue
            try:
                view = driver.resource_view(str(item.task.id))
            except (OSError, ValueError):
                continue
            loads.append(TaskLoad(task_id=str(item.task.id), harness=driver.harness, **view))
        return loads

    def _status(self, harness: str, driver: LocalCliDriver) -> dict[str, Any]:
        checked, version, login = self._login.get(harness, (0.0, "", "unknown"))
        if time.monotonic() - checked >= _LOGIN_CHECK_SECONDS or not checked:
            version, login = driver.cli_version(), driver.login_state()
            self._login[harness] = (time.monotonic(), version, login)
            if login == "signed_out":
                self._log(f"{driver.profile.display_name} is not signed in on this device. Run `{driver.profile.login_command}`.")
        status: dict[str, Any] = {"vendor_login": login, "sdk_version": __version__[:32], **device_facts(self._store.server_url)}
        if version:
            status["cli_version"] = version
        return status

    def _check_in(self, connection: DeviceConnection, driver: LocalCliDriver) -> list[Any] | None:
        status = self._status(connection.harness, driver)
        capacity = self._scheduler.report()
        if capacity:
            status["capacity"] = capacity
        try:
            inbox = self._account.poll(connection.id, connection.secret, status)
        except AuthenticationError as error:
            self._renew_sign_in(error)
            return None
        except NotFoundError:
            # Disconnected from Lightbulb. Nothing can be claimed now, and running work stops at its lease.
            self._store.remove(connection.id)
            self._log(f"{connection.label} was disconnected from Lightbulb. Run `lightbulb coding-agent start` to connect it again.")
            return None
        except PermissionDenied:
            # Not proof it is gone, and the store is re-read each pass, so a new secret is picked up here.
            self._note(str(connection.id), f"Lightbulb refused {connection.label}. Run `lightbulb coding-agent connect` if this continues.")
            return None
        self._auth_failures = 0
        return list(inbox)

    def _tick_connection(self, connection: DeviceConnection, driver: LocalCliDriver, inbox: list[Any]) -> None:
        seen = set()
        # Oldest first, so work that waited longest starts first.
        for item in sorted(inbox, key=lambda item: (item.task.created_at, str(item.task.id))):
            task = item.task
            seen.add(str(task.id))
            if task.status == "queued":
                reason = self._scheduler.admit(connection.harness)
                if reason:
                    continue  # Stays queued for this device; Lightbulb shows why from the capacity report.
            self._tick_task(connection, driver, task, item.project_id, item.company_id, item.protocol_revision)
        self._tick_retained(connection, driver, seen)

    def _tick_retained(self, connection: DeviceConnection, driver: LocalCliDriver, seen: set[str]) -> None:
        """Keep reporting work that left the inbox, so a lost final acknowledgement still gets through."""
        if self._index is None:
            self._index = NativeCodingJournal(self._store.journal_path, "index")
        for namespace, company in self._index.unfinished_scopes():
            project, _, connection_id = namespace.partition(":")
            if connection_id != str(connection.id):
                continue
            worker = self._worker(connection, driver, UUID(project), UUID(company))
            for task_id in worker.journal.unfinished():
                if task_id in seen:
                    continue
                try:
                    self._tick_task(connection, driver, worker.channel.get(task_id), UUID(project), UUID(company))
                except (NotFoundError, PermissionDenied):
                    # Access to this Project ended: stop here and hold, rather than keep working on it.
                    driver.pause(task_id)
                    self._note(task_id, "Lightbulb no longer allows this device to report on this work, so it stopped.")
                except (LightbulbError, httpx.HTTPError) as error:
                    self._note(task_id, f"Could not read this work from Lightbulb ({type(error).__name__}).")

    def _tick_task(self, connection: DeviceConnection, driver: LocalCliDriver, task: Any, project: UUID, company: UUID,
                   server_revision: int | None = None) -> None:
        worker = self._worker(connection, driver, project, company)
        if server_revision is not None:
            worker.server_revision = server_revision
        task_id = str(task.id)
        before = task.status
        try:
            after = worker.tick(task)
        except NativeCodingBusyError:
            return
        except ApplianceOffline:
            self._note(task_id, "Paused while the computer running Lightbulb is offline. It continues when that computer is back.")
            raise
        except (httpx.TransportError, ServerError) as error:
            # The worker already paused the run. It continues the same session once contact is back.
            self._note(task_id, f"Lost contact with Lightbulb ({type(error).__name__}); paused.")
            raise
        except AuthenticationError as error:
            self._renew_sign_in(error)
            return
        except (LightbulbError, ValueError, OSError) as error:
            self._note(task_id, f"Paused: {_safe_reason(error)}")
            return
        self._last_errors.pop(task_id, None)
        if after.status != before:
            self._log(f"Task {task_id[:8]}: {after.status.replace('_', ' ')}")

    def _renew_sign_in(self, error: Exception) -> None:
        # On a terminal this runs the device flow again. Unattended it cannot, and running work stops at its lease.
        # A second refusal in a row means the renewal gave back the same refused sign-in.
        self._auth_failures += 1
        if self._auth_failures > 1 or not self._client.refresh_auth():
            raise SignedOut("Your Lightbulb sign-in ended.") from error

    def _note(self, key: str, message: str) -> None:
        if self._last_errors.get(key) != message:
            self._last_errors[key] = message
            self._log(f"{key[:8]}: {message}")

    def _worker(self, connection: DeviceConnection, driver: LocalCliDriver, project: UUID, company: UUID) -> NativeCodingWorker:
        key = (connection.id, project)
        worker = self._workers.get(key)
        if worker is None:
            journal = NativeCodingJournal(self._store.journal_path, f"{project}:{connection.id}")
            journal.remember_company(str(company))
            worker = NativeCodingWorker(
                NativeCodingClient(self._client, project, company_id=company),
                RuntimeConnection(
                    id=connection.id, project_id=project, harness=connection.harness, label=connection.label,
                    protocol=_PROTOCOL, last_seen_at="", vendor_identity_attested=False, connection_secret=connection.secret,
                ),
                _ADAPTERS[connection.harness](driver),
                journal,
                project_keys=ProjectKeys(self._store, connection.id, project),
            )
            self._workers[key] = worker
        return worker

    def run_forever(self, *, poll_seconds: float = DEFAULT_POLL_SECONDS, stop: threading.Event | None = None) -> None:
        stop = stop or threading.Event()
        delay = poll_seconds
        offline = False
        try:
            while not stop.is_set():
                try:
                    self.tick()
                    self._set_state("online")
                    delay = poll_seconds
                    if offline:
                        offline = False
                        self._log("The computer running Lightbulb is back. Continuing.")
                except ApplianceOffline:
                    # Said once, not every pass. Approved work waits on that computer; nothing here is lost.
                    delay = min(max(delay, poll_seconds) * 2, MAX_BACKOFF_SECONDS)
                    self._set_state("appliance_offline")
                    if not offline:
                        offline = True
                        self._log("The computer running Lightbulb is asleep or offline. Approved work waits there and starts "
                                  "when it is back; running work is paused and continues then. Leave this running.")
                except (httpx.TransportError, LightbulbError) as error:
                    # Rate limits, conflicts, a pending verification, a server fault: none of them end the runner.
                    delay = min(max(delay, poll_seconds) * 2, MAX_BACKOFF_SECONDS)
                    if isinstance(error, RateLimitedError) and error.retry_after:
                        delay = max(delay, float(error.retry_after))
                    self._set_state("reconnecting")
                    self._log(f"Lost contact with Lightbulb ({_safe_reason(error)}). Trying again in {delay:.0f}s.")
                stop.wait(delay)
        finally:
            self.close()

    def _set_state(self, state: str) -> None:
        if state != self._state:
            self._state = state
            self._on_state(state)

    def close(self) -> None:
        """Stop local runs at once. Each continues the same session the next time the runner starts."""
        for worker in self._workers.values():
            for task_id in worker.journal.unfinished():
                try:
                    worker.adapter.driver.pause(task_id)
                except (OSError, ValueError):
                    pass
            worker.journal.close()
        self._workers.clear()
        if self._index is not None:
            self._index.close()
            self._index = None


def _safe_reason(error: Exception) -> str:
    """Enough to act on, and no response body or path that could carry a secret."""
    status = getattr(error, "status_code", None)
    name = type(error).__name__
    return f"{name} (HTTP {status})" if status else name



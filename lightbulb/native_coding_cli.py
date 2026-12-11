"""``lightbulb coding-agent``: connect the user's own Codex or Claude Code to their Lightbulb."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Callable

from lightbulb.errors import AuthenticationError, LightbulbError
from lightbulb.native_coding_drivers import PROFILES, LocalCliDriver, limits_text
from lightbulb.native_coding_runner import (
    _safe_reason,
    CodingAgentRunner,
    DeviceStore,
    SignedOut,
    connect_device,
    default_home,
)
from lightbulb.native_coding_supervised import NotReady, SignInRequired, SupervisorChannel

_REPO_MAPPING = re.compile(r"([A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100})=(.+)")
_SIGN_IN_AGAIN = "Run `lightbulb coding-agent start` in a terminal to sign in again."


def _repo_sources(values: list[str]) -> dict[str, str]:
    sources = {}
    for value in values:
        match = _REPO_MAPPING.fullmatch(value)
        if match is None:
            raise RuntimeError(f"--repo must look like owner/repo=PATH, not {value!r}")
        path = Path(match.group(2)).expanduser()
        if not path.is_dir():
            raise RuntimeError(f"--repo path is not a folder: {path}")
        sources[match.group(1)] = str(path.resolve())
    return sources


def _drivers(store: DeviceStore, harnesses: list[str] | None, repo_sources: dict[str, str] | None = None) -> dict[str, LocalCliDriver]:
    return {harness: LocalCliDriver(harness, store.root, repo_sources=repo_sources) for harness in (harnesses or sorted(PROFILES))}


def _print_connected(connected: list[Any], drivers: dict[str, LocalCliDriver], channel: SupervisorChannel | None = None) -> None:
    names = ", ".join(connection.label for connection in connected)
    print(f"Connected {names}. Lightbulb does not ask for your login or send it anywhere, and every Project you can edit can use this.", file=sys.stderr)
    agents = []
    for connection in connected:
        driver = drivers.get(connection.harness)
        if driver is None:
            continue
        print(f"{driver.profile.display_name}. {driver.profile.read_access}", file=sys.stderr)
        print(limits_text(connection.harness), file=sys.stderr)
        login = driver.login_state()
        if login == "signed_out":
            print(f"{driver.profile.display_name} is not signed in here yet. Run `{driver.profile.login_command}`.", file=sys.stderr)
        agents.append({"harness": connection.harness, "name": driver.profile.display_name, "label": connection.label, "login": login,
                       "login_command": driver.profile.login_command})
    if channel is not None:
        channel.emit("connected", agents=agents)


def _none_installed(drivers: dict[str, LocalCliDriver]) -> RuntimeError:
    refused = [problem for problem in (driver.install_problem() for driver in drivers.values()) if problem.startswith("Found ")]
    if refused:
        return NotReady(" ".join(refused))
    names = " or ".join(driver.profile.display_name for driver in drivers.values())
    return NotReady(f"Could not find {names} on this device. Install one, sign in to it, then run this again.")


def usable_drivers(drivers: dict[str, LocalCliDriver]) -> dict[str, LocalCliDriver]:
    """The agents that can run here, inside a real OS sandbox. Says why the others cannot."""
    usable = {}
    for harness, driver in drivers.items():
        if not driver.installed():
            continue
        problem = driver.sandbox_problem()
        if not problem:
            if driver.preflight_problem(run=False):
                name = driver.profile.display_name
                print(f"Checking {name}'s sandbox with one short test run before it is given any work. "
                      f"This takes about a minute and uses a little of your {name} allowance.", file=sys.stderr)
            problem = driver.preflight_problem()
        if problem:
            print(problem, file=sys.stderr)
        else:
            usable[harness] = driver
    return usable


def run(args: argparse.Namespace, *, server_url: str, client_factory: Callable[[], Any],
        channel: SupervisorChannel | None = None, signed_in: Callable[[], bool] | None = None) -> int:
    command = args.coding_agent_command
    store = DeviceStore(default_home(), server_url)
    if command == "status" and getattr(args, "json", False):
        return _status_json(store, signed_in)
    if command == "status":
        return _status(store, client_factory)
    if command == "disconnect":
        return _disconnect(store, client_factory, out=sys.stderr if channel is not None else sys.stdout)
    repo_sources = _repo_sources(getattr(args, "repo", []))
    all_drivers = _drivers(store, args.harness, repo_sources)
    if not any(driver.installed() for driver in all_drivers.values()):
        raise _none_installed(all_drivers)
    if channel is not None:
        channel.state("checking")
    drivers = usable_drivers(all_drivers)
    if not drivers:
        reasons = " ".join(driver.sandbox_problem() or driver.preflight_problem(run=False) for driver in all_drivers.values() if driver.installed())
        raise NotReady(f"Nothing can run on this device yet. {reasons}")
    if channel is not None:
        channel.state("signing_in")
    client = client_factory()
    try:
        connected = connect_device(client, store, drivers, label=args.label)
    except AuthenticationError as error:
        # The cached sign-in was revoked. A refresh clears it and signs in again; unattended it cannot.
        if not client.refresh_auth():
            raise RuntimeError(f"Your Lightbulb sign-in ended. {_SIGN_IN_AGAIN}") from error
        connected = connect_device(client, store, drivers, label=args.label)
    if not connected:
        raise _none_installed(drivers)
    _print_connected(connected, drivers, channel)
    _share_known_secrets(client, connected, drivers)
    if command == "connect":
        if channel is None:
            print("Run `lightbulb coding-agent start` to start taking approved work.", file=sys.stderr)
        return 0
    if channel is not None:
        runner = CodingAgentRunner(client, store, drivers, max_active=args.max_active, log=channel.log, on_state=channel.state)
        try:
            runner.run_forever(poll_seconds=args.poll_seconds, stop=channel.stop_event())
        except SignedOut as error:
            raise SignInRequired(str(error)) from error
        channel.state("stopped")
        return 0
    runner = CodingAgentRunner(client, store, drivers, max_active=args.max_active)
    try:
        if args.once:
            try:
                runner.tick()
            finally:
                runner.close()
            return 0
        print("Waiting for approved work. Leave this running. Press Ctrl+C to stop.", file=sys.stderr)
        runner.run_forever(poll_seconds=args.poll_seconds)
    except KeyboardInterrupt:
        print("Stopped. Running work paused, and continues when you start this again.", file=sys.stderr)
    except SignedOut as error:
        raise RuntimeError(f"{error} {_SIGN_IN_AGAIN}") from error
    except LightbulbError as error:  # Only --once gets here: run_forever backs off and retries.
        raise RuntimeError(f"Lightbulb refused this pass ({_safe_reason(error)}). Try again shortly.") from error
    return 0


def _share_known_secrets(client: Any, connected: list[Any], drivers: dict[str, LocalCliDriver]) -> None:
    """Nothing a driver sends may contain this runner's own credentials."""
    token = getattr(getattr(client, "_auth", None), "_token", None)
    secrets = [token, *(getattr(connection, "secret", None) for connection in connected)]
    for driver in drivers.values():
        for secret in secrets:
            driver.add_known_secret(secret.get_secret_value() if hasattr(secret, "get_secret_value") else secret)


def _status(store: DeviceStore, client_factory: Callable[[], Any]) -> int:
    print(f"Lightbulb: {store.server_url}")
    drivers = _drivers(store, None)
    local = {connection.harness: connection for connection in store.connections()}
    online: dict[str, Any] = {}
    try:
        online = {str(row.id): row for row in client_factory().native_coding_account().connections()}
    except (RuntimeError, LightbulbError) as error:
        print(f"Could not read Lightbulb: {type(error).__name__}")
    for harness, driver in drivers.items():
        name = driver.profile.display_name
        problem = driver.install_problem()
        if problem:
            print(f"{name}: {problem if problem.startswith('Found ') else 'not installed'}")
            continue
        connection = local.get(harness)
        if connection is None:
            state = "not connected"
        else:
            row = online.get(str(connection.id))
            state = "connected" if row is not None and row.online else "connected, runner offline" if row is not None else "removed from Lightbulb"
        print(f"{name} {driver.cli_version()}: {state}; login on this device: {driver.login_state().replace('_', ' ')}")
        problem = driver.sandbox_problem()
        if problem:
            print(f"  Will not run here: {problem}")
        print(f"  {driver.preflight_summary()}")
        print(f"  {limits_text(harness)}")
        print(f"  {driver.profile.read_access}")
        folders = driver.readable_folders()
        if folders:
            print("  Beyond the working copy, its commands can read: " + "; ".join(folders[:60]))
    return 0


def _status_json(store: DeviceStore, signed_in: Callable[[], bool] | None) -> int:
    """What the desktop app shows. Read on this device only: it never signs in and never reaches Lightbulb."""
    local = {connection.harness: connection for connection in store.connections()}
    agents = []
    for harness, driver in _drivers(store, None).items():
        problem = driver.install_problem()
        row: dict[str, Any] = {"harness": harness, "name": driver.profile.display_name, "installed": not problem,
                               "install_problem": problem if problem.startswith("Found ") else "",
                               "connected": harness in local, "login_command": driver.profile.login_command}
        if not problem:
            row.update(version=driver.cli_version(), login=driver.login_state(), sandbox_problem=driver.sandbox_problem(),
                       preflight=driver.preflight_problem(run=False))
        agents.append(row)
    try:
        known = signed_in() if signed_in is not None else None
    except Exception:  # noqa: BLE001 - a damaged local record reads as signed out
        known = False
    print(json.dumps({"server_url": store.server_url, "signed_in": known, "agents": agents}))
    return 0


def _disconnect(store: DeviceStore, client_factory: Callable[[], Any], out: Any = None) -> int:
    out = out or sys.stdout
    connections = store.connections()
    if not connections:
        print("Nothing is connected on this device.", file=out)
        return 0
    account = client_factory().native_coding_account()
    for connection in connections:
        account.disconnect(connection.id)
        store.remove(connection.id)
        print(f"Disconnected {connection.label}.", file=out)
    return 0

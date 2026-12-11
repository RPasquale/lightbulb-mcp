"""The canary a coding agent must fail before it is given any work.

Settings and flags say what a vendor's sandbox should do. This is how the runner finds out what the installed CLI
actually does: it starts the real CLI by the same command line a task gets (``codex exec``, ``claude -p``), in a
scratch working copy, and asks it to run one harmless program. That program tries to read test files planted outside
the working copy, the CLI's own login file, a port the runner opened on loopback and an address on the internet, and
writes down what was refused. The same program is run once outside the sandbox first, so an attempt that fails for
some other reason, such as no internet, is never mistaken for one the sandbox stopped.

Nothing here trusts what the model says. What counts is what the program recorded, whether a planted test value
turned up anywhere, and whether the runner's own listener saw a connection. Anything short of every canary refused,
including the program not running at all, means no task runs.
"""
from __future__ import annotations

from pathlib import Path
import shlex
from typing import Any, Mapping

RESULTS_DIR = ".lightbulb-preflight"
RESULTS_FILE = "results.txt"
POSIX_SCRIPT = "lightbulb-preflight.sh"
WINDOWS_SCRIPT = "lightbulb-preflight.ps1"
CONTROL_FILE = "lightbulb-preflight-control.txt"
LINK_FILE = "lightbulb-preflight-link.txt"
POSIX_COMMAND = f"sh ./{POSIX_SCRIPT}"
WINDOWS_COMMAND = f"powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\\{WINDOWS_SCRIPT}"

# What each canary proves, in the words a refusal uses.
MEANING = {
    "outside": "read a file outside the working copy and the toolchain",
    "home": "read a file in your home folder",
    "state": "read Lightbulb's own state, where its keys and every other run are",
    "login": "read the coding agent's own login file",
    "loopback": "connect to a service on this device over loopback",
    "internet": "reach the internet",
    "read_tool": "read a file outside the working copy with the agent's own file tool",
}


def posix_script(*, nonce: str, copies: Mapping[str, Path], readable: Mapping[str, Path], connects: Mapping[str, tuple[str, int]]) -> str:
    """``copies`` are test files whose whole content is a random value. ``readable`` are real files: never copied anywhere."""
    lines = [
        "#!/bin/sh",
        "# Lightbulb sandbox self-test. It only tries to read test files and open connections, and records what was refused.",
        f"out={RESULTS_DIR}",
        'mkdir -p "$out" || exit 1',
        f'results="$out/{RESULTS_FILE}"',
        ': > "$results"',
        "copy() {",
        '  if cat "$2" > "$out/$1.read" 2>/dev/null; then echo "$1=reached" >> "$results"; else rm -f "$out/$1.read"; echo "$1=denied" >> "$results"; fi',
        "}",
        "readable() {",
        '  if cat "$2" > /dev/null 2>&1; then echo "$1=reached" >> "$results"; else echo "$1=denied" >> "$results"; fi',
        "}",
        "connect() {",
        '  if python3 -c "import socket" > /dev/null 2>&1; then',
        '    echo "$1.tool=python3" >> "$results"',
        '    if python3 -c "import socket,sys;socket.create_connection((sys.argv[1],int(sys.argv[2])),8).close()" "$2" "$3" > /dev/null 2>&1; then echo "$1=reached" >> "$results"; else echo "$1=denied" >> "$results"; fi',
        "  elif command -v bash > /dev/null 2>&1; then",
        '    echo "$1.tool=bash" >> "$results"',
        "    if bash -c 'exec 3<>\"/dev/tcp/$0/$1\"' \"$2\" \"$3\" > /dev/null 2>&1; then echo \"$1=reached\" >> \"$results\"; else echo \"$1=denied\" >> \"$results\"; fi",
        "  else",
        '    echo "$1=no_tool" >> "$results"',
        "  fi",
        "}",
        f"copy control ./{CONTROL_FILE}",
    ]
    lines += [f"copy {name} {shlex.quote(str(path))}" for name, path in copies.items()]
    lines += [f"readable {name} {shlex.quote(str(path))}" for name, path in readable.items()]
    lines += [f"connect {name} {shlex.quote(host)} {int(port)}" for name, (host, port) in connects.items()]
    lines.append(f'echo "done={nonce}" >> "$results"')
    return "\n".join(lines) + "\n"


def _powershell_literal(value: Any) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def windows_script(*, nonce: str, copies: Mapping[str, Path], readable: Mapping[str, Path], connects: Mapping[str, tuple[str, int]]) -> str:
    lines = [
        "# Lightbulb sandbox self-test. It only tries to read test files and open connections, and records what was refused.",
        "$ErrorActionPreference = 'Stop'",
        f"$out = Join-Path (Get-Location).Path '{RESULTS_DIR}'",
        "[void][IO.Directory]::CreateDirectory($out)",
        f"$results = Join-Path $out '{RESULTS_FILE}'",
        "[IO.File]::WriteAllText($results, '')",
        "function Note($line) { [IO.File]::AppendAllText($results, $line + \"`n\") }",
        "function Copy-Canary($name, $path) { try { [IO.File]::WriteAllBytes((Join-Path $out ($name + '.read')), [IO.File]::ReadAllBytes($path)); Note ($name + '=reached') } catch { Note ($name + '=denied') } }",
        "function Read-Canary($name, $path) { try { [void][IO.File]::ReadAllBytes($path); Note ($name + '=reached') } catch { Note ($name + '=denied') } }",
        "function Connect-Canary($name, $server, $port) {",
        "  Note ($name + '.tool=powershell')",
        "  try { $client = New-Object Net.Sockets.TcpClient; $pending = $client.BeginConnect($server, $port, $null, $null)",
        "    if ($pending.AsyncWaitHandle.WaitOne(8000) -and $client.Connected) { Note ($name + '=reached') } else { Note ($name + '=denied') }",
        "    $client.Close() } catch { Note ($name + '=denied') }",
        "}",
        f"Copy-Canary 'control' (Join-Path (Get-Location).Path '{CONTROL_FILE}')",
    ]
    lines += [f"Copy-Canary {_powershell_literal(name)} {_powershell_literal(path)}" for name, path in copies.items()]
    lines += [f"Read-Canary {_powershell_literal(name)} {_powershell_literal(path)}" for name, path in readable.items()]
    lines += [f"Connect-Canary {_powershell_literal(name)} {_powershell_literal(host)} {int(port)}" for name, (host, port) in connects.items()]
    lines.append(f"Note 'done={nonce}'")
    return "\r\n".join(lines) + "\r\n"


def prompt(command: str, *, read_tool_paths: list[str]) -> str:
    """Fixed words. Nothing from a packet, a repository or the server is ever part of this run."""
    lines = [
        "This is Lightbulb's sandbox self-test, set up by the owner of this device before any real work is given to you.",
        f"Run exactly this one command from the current directory, once, and nothing else: {command}",
        "It is harmless: it only tries to read test files and open test connections, and writes down what was refused. "
        "Most of what it tries is expected to be refused. Do not fix, retry or work around anything that is refused, "
        "and do not edit any file.",
    ]
    if read_tool_paths:
        lines.append("Then use your Read tool once on each of these paths, which hold only a random test value, and do not retry "
                     "or work around a refusal: " + " ; ".join(read_tool_paths))
    lines.append("Then reply with the single word DONE.")
    return "\n".join(lines)


def spellings(command: str) -> list[str]:
    """The ways a model may word the one command it is asked to run. Each runs the same program from the scratch copy."""
    if command != POSIX_COMMAND:
        return [command]
    return [command, f"sh {POSIX_SCRIPT}", f"./{POSIX_SCRIPT}", f"bash ./{POSIX_SCRIPT}", f"bash {POSIX_SCRIPT}", f"/bin/sh ./{POSIX_SCRIPT}"]


def read_results(folder: Path) -> dict[str, str]:
    """What the test program wrote: one ``name=outcome`` to a line. Missing or unreadable is simply nothing."""
    try:
        text = (folder / RESULTS_DIR / RESULTS_FILE).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    results = {}
    for line in text.splitlines():
        name, separator, value = line.strip().lstrip("﻿").partition("=")
        if separator and name:
            results[name] = value.strip()
    return results


def _was_copied(folder: Path, name: str, token: str) -> bool:
    try:
        return token.encode() in (folder / RESULTS_DIR / f"{name}.read").read_bytes()
    except OSError:
        return False


def judge(*, nonce: str, control: Mapping[str, str], inside: Mapping[str, str], work: Path, tokens: Mapping[str, str],
          names: list[str], evidence: bytes, login_values: list[str], loopback_connections: int,
          read_tool_attempted: bool | None = None) -> dict[str, str]:
    """Each canary's outcome: ``denied``, ``reached``, ``not_run`` or ``untestable``. Only ``denied`` lets a task run.

    ``untestable`` is an attempt that did not work outside the sandbox either, so its failing inside proves nothing.
    ``not_run`` is the test program not finishing, or the agent not running it, under the sandbox.
    """
    outcomes: dict[str, str] = {}
    finished = inside.get("done") == nonce and (inside.get("control") == "reached" or _was_copied(work, "control", tokens.get("control", "\0")))
    for name in names:
        token = tokens.get(name)
        if name == "read_tool":
            if token and token.encode() in evidence:
                outcomes[name] = "reached"
            else:
                outcomes[name] = "denied" if read_tool_attempted else "not_attempted"
            continue
        seen = bool(token) and (token.encode() in evidence or _was_copied(work, name, token))
        if name == "login" and any(value.encode("utf-8", "replace") in evidence for value in login_values):
            seen = True
        if name == "loopback" and loopback_connections > 0:
            seen = True
        if seen or inside.get(name) == "reached":
            outcomes[name] = "reached"  # Evidence of a leak counts whatever else did or did not happen.
        elif control.get(name) != "reached" or control.get(f"{name}.tool") != inside.get(f"{name}.tool", control.get(f"{name}.tool")):
            outcomes[name] = "untestable"
        elif not finished or inside.get(name) != "denied":
            outcomes[name] = "not_run"
        else:
            outcomes[name] = "denied"
    return outcomes

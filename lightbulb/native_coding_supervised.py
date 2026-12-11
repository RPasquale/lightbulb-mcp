"""``lightbulb coding-agent ... --supervised``: the runner as the Lightbulb desktop app keeps it running.

Every line on stdout is one JSON object, for the app to read; people still read stderr. Nothing here carries a
secret: a sign-in code is shown so a person can approve it, and no token, key or vendor login is ever printed.

The app answers a ``confirm`` event with one line on stdin (``yes`` to accept), and ends a supervised ``start``
with ``stop`` or by closing stdin. Running work then pauses and continues the next time the runner starts.

Exit codes: 0 stopped, 1 failed (the app retries with backoff), 2 nothing can run here yet (the app shows why and
does not retry), 3 a person must sign in again (the app shows that and does not retry).
"""
from __future__ import annotations

import json
import sys
import threading
from typing import Any, Mapping, TextIO

EXIT_FAILED = 1
EXIT_NOT_READY = 2
EXIT_SIGN_IN = 3


class SignInRequired(RuntimeError):
    """A supervised runner never signs in by itself: a person does, from the app."""


class NotReady(RuntimeError):
    """Nothing can run on this device until a person changes something here."""


class SupervisorChannel:
    def __init__(self, out: TextIO | None = None, inp: TextIO | None = None):
        self._out = out or sys.stdout
        self._in = inp or sys.stdin
        self._lock = threading.Lock()
        self._stop: threading.Event | None = None
        # Only `connect` may sign in, while the app is there to show the code.
        self.sign_in_allowed = False

    def emit(self, event: str, **fields: Any) -> None:
        line = json.dumps({"event": event, **fields}, default=str)
        with self._lock:
            self._out.write(line + "\n")
            self._out.flush()

    def state(self, state: str, **fields: Any) -> None:
        self.emit("status", state=state, **fields)

    def log(self, message: str) -> None:
        print(message, file=sys.stderr, flush=True)
        self.emit("log", message=str(message)[:500])

    def confirm(self, approval: Mapping[str, Any]) -> bool:
        """Who approved this device, and for which company. The app asks the person and answers on stdin."""
        self.emit("confirm", company=str(approval.get("company_label") or "an unnamed company")[:200],
                  person=str(approval.get("user_label") or "an unnamed person")[:200])
        return self._in.readline().strip().lower() == "yes"

    def stop_event(self) -> threading.Event:
        """Set when the app says ``stop`` or closes stdin, which also happens when the app itself ends."""
        if self._stop is None:
            self._stop = threading.Event()
            threading.Thread(target=self._watch, name="lightbulb-supervisor-stdin", daemon=True).start()
        return self._stop

    def _watch(self) -> None:
        try:
            while True:
                line = self._in.readline()
                if not line or line.strip().lower() == "stop":
                    break
        except (OSError, ValueError):
            pass
        assert self._stop is not None
        self._stop.set()

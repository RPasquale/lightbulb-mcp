"""The coding channel: this device's coding agent reaches the person's Lightbulb on another computer through Lightbulb's hosted relay.

The runner makes an Ed25519 key here and keeps the private half in the OS-protected store. To sign in it shows a code; a signed-in person
types that code into Lightbulb on any device (web, desktop or iPhone) and approves this runner for the company they are working in. The
computer running Lightbulb keeps the public key. From then on every call is signed here: the relay checks the signature to route the
call and the Lightbulb computer checks it again, so the relay can pass calls along but can't make one. The channel reaches only the
runner's own routes (registering this device's agents, checking in, and custody and reports of work a person approved), in that one
company. Nothing here is a password or a bearer token.

``RelayCodingClient`` stands in for ``LightbulbClient`` where the runner uses one, so the native coding clients work unchanged.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import secrets
import sys
import time
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lightbulb.errors import AuthenticationError, LightbulbError, ServerError
from lightbulb.local_secret_store import protect_secret, unprotect_secret
from lightbulb.native_coding import NativeCodingAccountClient
from lightbulb.native_coding_supervisor import read_json, write_json_atomic

HOSTED_RELAY = "https://agents.lightbulbpartners.com"
VERSION = "lightbulb.coding_call.v1"
_KEY_PURPOSE = "native-coding-runner-key"
_TIMEOUT = httpx.Timeout(30.0, connect=10.0)


class ApplianceOffline(ServerError):
    """The computer running Lightbulb is asleep, off or offline. Approved work waits there and starts when it is back."""

    def __init__(self, message: str = "The computer running Lightbulb is asleep or offline.", **kwargs: Any):
        super().__init__(message, status_code=503, **kwargs)


class OutcomeUnknown(ServerError):
    """Lightbulb took the call but did not answer in time, so it may have happened. Retrying an idempotent call is safe."""

    def __init__(self, message: str = "Lightbulb did not answer in time.", **kwargs: Any):
        super().__init__(message, status_code=503, **kwargs)


def is_hosted_relay(url: str | None) -> bool:
    """The hosted relay serves no Lightbulb API of its own: a runner pointed at it uses the coding channel."""
    if not url:
        return True
    parts = urlsplit(url.rstrip("/"))
    hosted = urlsplit(HOSTED_RELAY)
    return (parts.scheme, parts.netloc.lower()) == (hosted.scheme, hosted.netloc)


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _sha256_hex(value: str | None) -> str:
    return hashlib.sha256((value or "").encode("utf-8")).hexdigest()


def signing_input(key_id: str, method: str, target: str, ts: int, nonce: str, body: str | None, secret: str | None) -> bytes:
    """What the runner signs. infra/mcp-relay/coding.mjs and NativeCodingRelayRoutes build the same bytes."""
    return "\n".join([VERSION, key_id, method, target, str(ts), nonce, _sha256_hex(body), _sha256_hex(secret)]).encode("utf-8")


class RunnerKey:
    """This runner's own key. Only the public half ever leaves the device."""

    def __init__(self, private: Ed25519PrivateKey):
        self._private = private
        raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.public = _b64(raw)
        self.key_id = _b64(hashlib.sha256(raw).digest())

    @classmethod
    def generate(cls) -> "RunnerKey":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> "RunnerKey":
        return cls(Ed25519PrivateKey.from_private_bytes(seed))

    def seed(self) -> bytes:
        return self._private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())

    def sign(self, message: bytes) -> str:
        return _b64(self._private.sign(message))

    @property
    def fingerprint(self) -> str:
        """What the Lightbulb app shows next to the runner's name, so a person can match the two."""
        letters = "".join(c for c in self.key_id if c.isalnum()).upper()
        return f"{letters[:4]}-{letters[4:8]}"

    def __repr__(self) -> str:
        return f"RunnerKey({self.fingerprint})"


class RelayIdentity:
    """This device's key and its approval for one Lightbulb, kept beside the runner's other state."""

    def __init__(self, root: str | Path, relay_url: str):
        self.root = Path(root)
        self.relay_url = relay_url.rstrip("/")
        self._path = self.root / "relay-identity.json"

    def _context(self) -> str:
        return f"{self.relay_url}:runner-key"

    def key(self) -> RunnerKey:
        state = read_json(self._path) or {}
        if state.get("key"):
            return RunnerKey.from_seed(unprotect_secret(state["key"], purpose=_KEY_PURPOSE, context=self._context()))
        key = RunnerKey.generate()
        write_json_atomic(self._path, {"key": protect_secret(key.seed(), purpose=_KEY_PURPOSE, context=self._context())})
        return key

    def approval(self) -> dict[str, Any] | None:
        state = read_json(self._path) or {}
        approval = state.get("approval")
        return approval if isinstance(approval, dict) and isinstance(approval.get("ticket"), str) else None

    def save_approval(self, approval: Mapping[str, Any]) -> None:
        state = read_json(self._path) or {}
        state["approval"] = {key: approval.get(key) for key in ("ticket", "key_id", "tenant_id", "company_id", "company_label", "user_label")}
        write_json_atomic(self._path, state)

    def forget_approval(self) -> None:
        state = read_json(self._path) or {}
        state.pop("approval", None)
        write_json_atomic(self._path, state)


def device_sign_in(
    relay_url: str,
    key: RunnerKey,
    label: str,
    *,
    http: httpx.Client | None = None,
    out: Callable[[str], None] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    on_code: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Show a code, wait for a person to approve it in Lightbulb on any device, and return the approval.

    ``on_code`` also receives the code, this device's name and its key fingerprint, for the desktop app to show.
    """
    say = out or (lambda message: print(message, file=sys.stderr, flush=True))
    client = http or httpx.Client(timeout=_TIMEOUT)
    base = relay_url.rstrip("/")
    try:
        started = client.post(f"{base}/coding/v1/device/authorize", json={"runner_key": key.public, "label": label[:120]})
        if started.status_code != 200:
            raise RuntimeError(f"Lightbulb could not start sign-in (HTTP {started.status_code}). Try again shortly.")
        grant = started.json()
        if grant.get("key_id") != key.key_id:
            raise RuntimeError("Lightbulb answered for a different key. Try again.")
        say("")
        say(f"  To connect {label}, open Lightbulb on any device where you are signed in (web, desktop or iPhone),")
        say("  go to Connect a coding agent (the address ends in /connect/coding-agent), and enter this code:")
        say("")
        say(f"      {grant['user_code']}")
        say("")
        say(f"  Lightbulb will show this device as \"{label}\" with key {key.fingerprint}. Approve it there.")
        say("  It works in the company you have open when you approve it.")
        say("")
        if on_code is not None:
            on_code({"user_code": grant["user_code"], "label": label, "fingerprint": key.fingerprint,
                     "expires_in": int(grant.get("expires_in") or 600)})
        interval = max(5.0, float(grant.get("interval") or 5))
        deadline = clock() + float(grant.get("expires_in") or 600)
        while clock() < deadline:
            sleep(interval)
            try:
                polled = client.post(f"{base}/coding/v1/device/token", json={"device_code": grant["device_code"]})
            except httpx.TransportError:
                continue
            if polled.status_code == 200:
                approval = polled.json()
                if approval.get("key_id") != key.key_id or not isinstance(approval.get("ticket"), str):
                    raise RuntimeError("Lightbulb answered for a different key. Try again.")
                company = approval.get("company_label") or "a company"
                person = approval.get("user_label") or "someone"
                say(f"  Approved in Lightbulb by {person}, for {company}.")
                return approval
            error = _error(polled)
            if error == "authorization_pending":
                continue
            if error == "slow_down":
                interval = min(interval + 5, 30)
                continue
            if error == "access_denied":
                raise RuntimeError("The code was declined in Lightbulb.")
            if error == "expired_token":
                break
            raise RuntimeError(f"Sign-in failed ({error or polled.status_code}).")
        raise RuntimeError("The code expired before it was approved. Run this again for a new one.")
    finally:
        if http is None:
            client.close()


def _ask_on_terminal(approval: Mapping[str, Any]) -> bool:
    company = approval.get("company_label") or "an unnamed company"
    person = approval.get("user_label") or "an unnamed person"
    answer = input(f"  Work for {company}, as approved by {person}? Type yes to start: ")
    return answer.strip().lower() in {"y", "yes"}


def _accept_unattended(approval: Mapping[str, Any]) -> bool:
    company = approval.get("company_label") or "an unnamed company"
    person = approval.get("user_label") or "an unnamed person"
    print(f"Connected for {company}, approved by {person}.", file=sys.stderr, flush=True)
    return True


def _error(response: httpx.Response) -> str:
    try:
        value = response.json()
    except ValueError:
        return ""
    return value.get("error", "") if isinstance(value, dict) else ""


class _RelaySession:
    """``request(method, url, json=, headers=)`` like an httpx client, carried through the coding channel and signed."""

    def __init__(self, owner: "RelayCodingClient"):
        self._owner = owner

    def request(self, method: str, url: str, *, json: Any = None, headers: Mapping[str, str] | None = None, **_: Any) -> httpx.Response:
        return self._owner._send(method.upper(), url, json, dict(headers or {}))


class RelayCodingClient:
    """The runner's client when Lightbulb runs on another computer. Only the native coding routes are reachable through it."""

    _base_url = ""

    def __init__(
        self,
        relay_url: str,
        identity: RelayIdentity,
        *,
        label: str,
        http: httpx.Client | None = None,
        sign_in: Callable[[], dict[str, Any]] | None = None,
        interactive: bool | None = None,
        confirm: Callable[[dict[str, Any]], bool] | None = None,
    ):
        self.relay_url = relay_url.rstrip("/")
        self._identity = identity
        self._key = identity.key()
        self._label = label
        self._http = http or httpx.Client(timeout=_TIMEOUT)
        self._interactive = sys.stdin.isatty() if interactive is None else interactive
        self._sign_in = sign_in or (lambda: device_sign_in(self.relay_url, self._key, self._label, http=self._http))
        self._confirm = confirm or (_ask_on_terminal if self._interactive else _accept_unattended)
        self._auth = None  # No bearer token exists on this path.
        self._approval = identity.approval()
        if self._approval is not None and self._approval.get("key_id") != self._key.key_id:
            self._approval = None

    @property
    def key(self) -> RunnerKey:
        return self._key

    @property
    def approval(self) -> dict[str, Any] | None:
        return self._approval

    def ensure_signed_in(self) -> dict[str, Any]:
        if self._approval is None:
            approval = self._sign_in()
            # Who approved it, and for which company, before this device takes any work. Someone else's approval is refused here.
            if not self._confirm(approval):
                raise RuntimeError("Not connected. Nothing was saved; run this again to get a new code.")
            self._identity.save_approval(approval)
            self._approval = self._identity.approval()
        return self._approval

    def refresh_auth(self) -> bool:
        """The approval was removed on the Lightbulb computer. On a terminal, sign in again; unattended, stop."""
        self._identity.forget_approval()
        self._approval = None
        if not self._interactive:
            return False
        self.ensure_signed_in()
        return True

    def native_coding_account(self) -> NativeCodingAccountClient:
        return NativeCodingAccountClient(self)

    def _tenant_headers(self) -> dict[str, str]:
        return {}

    def _headers(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        return dict(extra or {})

    def _get_session(self, **_: Any) -> _RelaySession:
        return _RelaySession(self)

    def close(self) -> None:
        self._http.close()

    def _send(self, method: str, target: str, body: Any, headers: dict[str, str]) -> httpx.Response:
        approval = self.ensure_signed_in()
        text = None if body is None or method == "GET" else json.dumps(body, separators=(",", ":"))
        secret = headers.get("X-Native-Coding-Secret")
        ts = int(time.time() * 1000)
        nonce = _b64(secrets.token_bytes(18))
        signature = self._key.sign(signing_input(self._key.key_id, method, target, ts, nonce, text, secret))
        envelope = {
            "ticket": approval["ticket"],
            "request": {"method": method, "path": target, "body": text, "secret": secret},
            "proof": {"key_id": self._key.key_id, "ts": ts, "nonce": nonce, "signature": signature},
        }
        url = f"{self.relay_url}/coding/v1/call"
        reply = self._http.post(url, json=envelope)
        error = _error(reply) if reply.status_code >= 400 else ""
        request = httpx.Request(method, f"{self.relay_url}{target}")
        if reply.status_code == 503 and error == "appliance_unavailable":
            raise ApplianceOffline(path=target)
        if reply.status_code == 503 and error == "effect_unknown":
            raise OutcomeUnknown(path=target)
        if reply.status_code == 401 and error == "invalid_token":
            raise AuthenticationError("This device's approval in Lightbulb ended.", status_code=401, path=target)
        return httpx.Response(reply.status_code, content=reply.content, headers={"content-type": "application/json"}, request=request)


def default_label(harness_names: list[str]) -> str:
    import platform

    names = " and ".join(harness_names) if harness_names else "Coding agent"
    return f"{names} on {platform.node() or 'this device'}"[:120]


__all__ = [
    "ApplianceOffline",
    "HOSTED_RELAY",
    "OutcomeUnknown",
    "RelayCodingClient",
    "RelayIdentity",
    "RunnerKey",
    "device_sign_in",
    "is_hosted_relay",
    "signing_input",
]


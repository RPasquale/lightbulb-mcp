"""One-click Claude Code and Codex connections to a Lightbulb engine (one-login slice 1).

``lightbulb connect-assistant claude-code`` opens Lightbulb in the browser, the person clicks one Connect button
(confirming with Windows Hello / passkey when asked), and the browser hands a single-use, 60-second, PKCE-bound
code to a listener on 127.0.0.1 (RFC 8252). The code is exchanged for a grant: a short-lived access token plus a
rotating refresh token. Both are kept only in the OS-protected credential store (DPAPI, Keychain, Secret
Service); the MCP config files carry no secret, only the engine URL, the profile, the assistant name and the
engine's certificate authority file.

The MCP server (``lightbulb.mcp_server``) reads the grant, refreshes it when the access token is near expiry or
the engine answers 401, and never prompts on stdio. A refused refresh clears the grant and tells the person to
click Connect again.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import html
import json
import logging
import math
import os
import secrets
import socket
import ssl
import stat
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Optional
from urllib.parse import parse_qs, urlencode, urlparse

from lightbulb.auth import JwtAuth
from lightbulb.local_secret_store import (
    LocalSecretProtectionError,
    delete_protected_secret,
    is_protected_secret_envelope,
    protect_secret,
    unprotect_secret,
)

logger = logging.getLogger(__name__)

CLIENTS = ("claude-code", "codex")
CLIENT_ENV = "LIGHTBULB_ASSISTANT_CLIENT"
GRANT_DIR = Path.home() / ".lightbulb" / "assistant-grants"
CA_DIR = Path.home() / ".lightbulb" / "ca"
LOCAL_CA_NAME = "Lightbulb single-computer CA"
_SCHEMA = "lightbulb.assistant-grant.v1"
_PURPOSE = "sdk-assistant-grant"
_MAX_FILE_BYTES = 64 * 1024
_REFRESH_MARGIN_SECONDS = 60
_LOCK_TIMEOUT_SECONDS = 30.0
CONNECT_HINT = (
    "Lightbulb is not connected to {label} yet. Open Lightbulb, go to Tool & Connector Hub > "
    "Connectors > AI > {label} and click Connect, or run "
    "`lightbulb connect-assistant {client}`."
)


class AssistantConnectError(RuntimeError):
    """The connection could not be made; the message is safe to show the person."""


class GrantRefusedError(AssistantConnectError):
    """Lightbulb no longer accepts this grant (disconnected, replayed, expired or the account changed)."""


ALL = "all"


def client_label(client: str) -> str:
    return {"claude-code": "Claude Code", "codex": "Codex", ALL: "Claude Code and Codex"}.get(client, client)


def requested_client(value: str) -> str:
    """One assistant, or ``all`` for both under one Connect click and one confirmation."""
    client = str(value or "").strip().lower()
    return ALL if client == ALL else normalize_client(client)


def expand_clients(requested: str) -> list[str]:
    return list(CLIENTS) if requested == ALL else [normalize_client(requested)]


def normalize_client(value: str) -> str:
    client = str(value or "").strip().lower()
    if client not in CLIENTS:
        raise AssistantConnectError("Choose claude-code or codex")
    return client


def connect_hint(client: str | None) -> str:
    resolved = client if client in CLIENTS else "claude-code"
    label = client_label(client) if client in CLIENTS else "Claude Code or Codex"
    return CONNECT_HINT.format(label=label, client=resolved)


# ── Protected grant cache ────────────────────────────────────────────────────


@dataclass(frozen=True)
class AssistantGrant:
    base_url: str
    client: str
    grant_id: str
    tenant_id: str
    company_id: Optional[str]
    access_token: str
    access_expires_at: float
    refresh_token: str

    def access_valid(self, now: float | None = None) -> bool:
        return (now if now is not None else time.time()) < self.access_expires_at - _REFRESH_MARGIN_SECONDS

    def auth(self) -> JwtAuth:
        return JwtAuth(token=self.access_token, tenant_id=self.tenant_id, company_id=self.company_id)

    def __repr__(self) -> str:  # never print tokens
        return f"AssistantGrant(client={self.client!r}, grant_id={self.grant_id!r}, tenant_id={self.tenant_id!r})"


def _key(base_url: str, client: str) -> str:
    return hashlib.sha256(f"{base_url.rstrip('/')}|{client}".encode("utf-8")).hexdigest()[:24]


def grant_path(base_url: str, client: str) -> Path:
    return GRANT_DIR / f"{_key(base_url, client)}.json"


def _context(base_url: str, client: str, grant_id: str) -> str:
    return json.dumps(
        {"schema": _SCHEMA, "base_url": base_url.rstrip("/"), "client": client, "grant_id": grant_id},
        sort_keys=True,
        separators=(",", ":"),
    )


def _prepare_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise AssistantConnectError(f"Refusing to use a symlinked directory: {path}")
    if os.name != "nt":
        os.chmod(path, 0o700)


def _atomic_write(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    _prepare_dir(path.parent)
    if path.is_symlink():
        raise AssistantConnectError(f"Refusing to write through a symlink: {path}")
    fd, temporary = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        if os.name != "nt":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise


def _read_json(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise AssistantConnectError(f"Refusing to read a symlinked grant file: {path}")
    if os.name != "nt":
        info = path.stat()
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise AssistantConnectError(f"Grant file must be private to you: {path}")
    raw = path.read_bytes()
    if len(raw) > _MAX_FILE_BYTES:
        raise AssistantConnectError(f"Grant file is too large: {path}")
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise AssistantConnectError(f"Grant file is malformed: {path}")
    return payload


def save_grant(grant: AssistantGrant) -> Path:
    """Protect the tokens with the OS credential store and publish non-secret metadata atomically."""
    base_url = grant.base_url.rstrip("/")
    path = grant_path(base_url, grant.client)
    previous: Mapping[str, Any] | None = None
    with contextlib.suppress(FileNotFoundError, ValueError, AssistantConnectError):
        previous = _read_json(path)
    secret = json.dumps(
        {"access_token": grant.access_token, "refresh_token": grant.refresh_token}, separators=(",", ":")
    ).encode("utf-8")
    try:
        envelope = protect_secret(secret, purpose=_PURPOSE, context=_context(base_url, grant.client, grant.grant_id))
    except LocalSecretProtectionError as exc:
        raise AssistantConnectError(
            "Lightbulb needs your operating system's credential store to keep this connection; "
            "plain-text storage is not allowed"
        ) from exc
    payload = {
        "schema": _SCHEMA,
        "base_url": base_url,
        "client": grant.client,
        "grant_id": grant.grant_id,
        "tenant_id": grant.tenant_id,
        "company_id": grant.company_id,
        "access_expires_at": grant.access_expires_at,
        "credential": envelope,
    }
    _atomic_write(path, (json.dumps(payload, indent=2) + "\n").encode("utf-8"))
    if previous and is_protected_secret_envelope(previous.get("credential")) and previous.get("credential") != envelope:
        with contextlib.suppress(LocalSecretProtectionError, KeyError, TypeError):
            delete_protected_secret(
                previous["credential"],
                purpose=_PURPOSE,
                context=_context(base_url, str(previous.get("client")), str(previous.get("grant_id"))),
            )
    return path


def load_grant(base_url: str, client: str) -> Optional[AssistantGrant]:
    base_url = base_url.rstrip("/")
    path = grant_path(base_url, client)
    try:
        payload = _read_json(path)
    except FileNotFoundError:
        return None
    if (
        payload.get("schema") != _SCHEMA
        or payload.get("base_url") != base_url
        or payload.get("client") != client
        or not isinstance(payload.get("grant_id"), str)
        or not isinstance(payload.get("tenant_id"), str)
        or not is_protected_secret_envelope(payload.get("credential"))
    ):
        raise AssistantConnectError(f"Grant file is malformed: {path}")
    expires = payload.get("access_expires_at")
    if isinstance(expires, bool) or not isinstance(expires, (int, float)) or not math.isfinite(expires):
        raise AssistantConnectError(f"Grant file is malformed: {path}")
    try:
        secret = json.loads(
            unprotect_secret(
                payload["credential"], purpose=_PURPOSE, context=_context(base_url, client, payload["grant_id"])
            ).decode("utf-8")
        )
    except (LocalSecretProtectionError, UnicodeDecodeError, ValueError) as exc:
        raise AssistantConnectError("The saved connection could not be read from the credential store") from exc
    company = payload.get("company_id")
    return AssistantGrant(
        base_url=base_url,
        client=client,
        grant_id=payload["grant_id"],
        tenant_id=payload["tenant_id"],
        company_id=company if isinstance(company, str) and company else None,
        access_token=str(secret.get("access_token") or ""),
        access_expires_at=float(expires),
        refresh_token=str(secret.get("refresh_token") or ""),
    )


def clear_grant(base_url: str, client: str) -> bool:
    base_url = base_url.rstrip("/")
    path = grant_path(base_url, client)
    try:
        payload = _read_json(path)
    except FileNotFoundError:
        return False
    except (ValueError, AssistantConnectError):
        payload = {}
    if is_protected_secret_envelope(payload.get("credential")):
        with contextlib.suppress(LocalSecretProtectionError, KeyError, TypeError):
            delete_protected_secret(
                payload["credential"], purpose=_PURPOSE, context=_context(base_url, client, str(payload.get("grant_id")))
            )
    with contextlib.suppress(FileNotFoundError):
        path.unlink()
    return True


@contextlib.contextmanager
def _grant_lock(base_url: str, client: str, timeout: float = _LOCK_TIMEOUT_SECONDS) -> Iterator[None]:
    """Cross-process lock so two MCP servers never present the same refresh token (that would be a replay)."""
    _prepare_dir(GRANT_DIR)
    lock_path = GRANT_DIR / f"{_key(base_url, client)}.lock"
    handle = open(lock_path, "a+b")
    deadline = time.monotonic() + timeout
    try:
        while True:
            try:
                if os.name == "nt":
                    import msvcrt

                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise AssistantConnectError("Another Lightbulb process is refreshing this connection; try again")
                time.sleep(0.05)
        yield
    finally:
        try:
            if os.name == "nt":
                import msvcrt

                handle.seek(0)
                with contextlib.suppress(OSError):
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        finally:
            handle.close()


# ── Engine HTTP ────────────────────────────────────────────────────────────────


def tls_verify(ca_file: str | os.PathLike[str] | None) -> Any:
    if ca_file:
        return ssl.create_default_context(cafile=str(ca_file))
    env_ca = os.environ.get("SSL_CERT_FILE")
    if env_ca and Path(env_ca).is_file():
        return ssl.create_default_context(cafile=env_ca)
    return True


def _post(base_url: str, path: str, body: Mapping[str, Any], *, verify: Any, timeout: float = 15.0) -> tuple[int, dict]:
    import httpx

    try:
        with httpx.Client(timeout=timeout, verify=verify, follow_redirects=False, trust_env=False) as http:
            response = http.post(base_url.rstrip("/") + path, json=dict(body))
    except httpx.HTTPError as exc:
        # The saved grant is kept: if the request reached Lightbulb and only the answer was lost, the same refresh
        # token is accepted again while its replacement is unused (server-side grace).
        raise AssistantConnectError("Lightbulb could not be reached; the connection is kept, try again") from exc
    try:
        data = response.json()
    except ValueError:
        data = {}
    return response.status_code, data if isinstance(data, dict) else {}


def _grant_from_response(base_url: str, client: str, data: Mapping[str, Any], now: float) -> AssistantGrant:
    access = data.get("access_token")
    refresh = data.get("refresh_token")
    grant_id = data.get("grant_id")
    tenant = data.get("tenant_id")
    expires_in = data.get("expires_in")
    if (
        not isinstance(access, str) or not access
        or not isinstance(refresh, str) or not refresh.startswith("lbrt_")
        or not isinstance(grant_id, str) or not isinstance(tenant, str)
        or isinstance(expires_in, bool) or not isinstance(expires_in, (int, float)) or expires_in <= 0
        or data.get("client") != client
    ):
        raise AssistantConnectError("Lightbulb returned an incomplete connection; click Connect again")
    company = data.get("company_id")
    return AssistantGrant(
        base_url=base_url.rstrip("/"),
        client=client,
        grant_id=grant_id,
        tenant_id=tenant,
        company_id=company if isinstance(company, str) and company else None,
        access_token=access,
        access_expires_at=now + float(expires_in),
        refresh_token=refresh,
    )


def _refusal(data: Mapping[str, Any], fallback: str) -> str:
    message = data.get("error_description")
    return message if isinstance(message, str) and 0 < len(message) <= 300 else fallback


def exchange_code(
    base_url: str, client: str, *, code: str, verifier: str, redirect_uri: str, verify: Any = True
) -> list[AssistantGrant]:
    """Exchange the loopback code. ``client`` may be ``all``: one grant comes back per assistant."""
    status, data = _post(
        base_url,
        "/api/assistant-grants/token",
        {
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": redirect_uri,
            "client": client,
        },
        verify=verify,
    )
    if status != 200:
        raise AssistantConnectError(_refusal(data, f"Lightbulb did not accept the connection (HTTP {status})"))
    expected = expand_clients(client)
    rows = data.get("grants") if client == ALL else [data]
    if not isinstance(rows, list) or len(rows) != len(expected):
        raise AssistantConnectError("Lightbulb returned an incomplete connection; click Connect again")
    now = time.time()
    by_client = {row.get("client"): row for row in rows if isinstance(row, dict)}
    if sorted(by_client) != sorted(expected):
        raise AssistantConnectError("Lightbulb returned an incomplete connection; click Connect again")
    return [_grant_from_response(base_url, each, by_client[each], now) for each in expected]


def refresh_grant(
    base_url: str,
    client: str,
    *,
    stale_access_token: str | None = None,
    verify: Any = None,
) -> AssistantGrant:
    """Rotate the refresh token under a cross-process lock and save the result.

    If another process already rotated it (the cached access token differs from ``stale_access_token`` and is
    still valid), that newer grant is returned without a network call, so no refresh token is ever presented
    twice. A refusal clears the saved grant and raises :class:`GrantRefusedError`.
    """
    base_url = base_url.rstrip("/")
    with _grant_lock(base_url, client):
        current = load_grant(base_url, client)
        if current is None:
            raise GrantRefusedError(connect_hint(client))
        if current.access_valid() and current.access_token != stale_access_token:
            return current
        status, data = _post(
            base_url,
            "/api/assistant-grants/refresh",
            {"refresh_token": current.refresh_token},
            verify=tls_verify(None) if verify is None else verify,
        )
        if status == 200:
            renewed = _grant_from_response(base_url, client, data, time.time())
            save_grant(renewed)
            return renewed
        if status in (400, 401, 403) and data.get("error") in {"invalid_grant", "invalid_request", "access_denied"}:
            clear_grant(base_url, client)
            reason = _refusal(data, "This connection is no longer valid.")
            raise GrantRefusedError(f"{reason} {connect_hint(client)}".strip())
        raise AssistantConnectError(f"Lightbulb could not refresh the connection right now (HTTP {status})")


def auth_from_grant(base_url: str, client: str) -> Optional[JwtAuth]:
    """A ready access token for ``client``, refreshed if needed, or ``None`` when nothing is connected."""
    grant = load_grant(base_url, client)
    if grant is None:
        return None
    if not grant.access_valid():
        grant = refresh_grant(base_url, client, stale_access_token=grant.access_token)
    return grant.auth()


def connected_clients(base_url: str) -> list[str]:
    return [client for client in CLIENTS if grant_path(base_url.rstrip("/"), client).exists()]


# ── Loopback authorization (RFC 8252 + PKCE S256) ─────────────────────────────


# Two words derived from the request's state. The command shows them and Lightbulb's Connect page shows them too,
# so the person clicks Connect only for the request this computer's own command made (a link sent by another local
# user or process shows different words). Same list and derivation in react-frontend and native-app.
CONFIRMATION_WORDS = (
    "amber apple arrow badge banjo beach birch cable camel candle cedar cloud coral cotton crane daisy delta eagle "
    "ember falcon fern flint forest garnet ginger harbor hazel honey island ivory jasmine juniper kettle lantern lemon "
    "maple marble meadow mint nectar ocean olive orchid otter pebble pepper pine planet quartz raven river saffron "
    "sage silver spruce stone tiger topaz tulip velvet walnut willow zebra yarrow"
).split()


def confirmation_words(state: str) -> str:
    digest = hashlib.sha256(str(state).encode("utf-8")).digest()
    return f"{CONFIRMATION_WORDS[digest[0] & 63]} {CONFIRMATION_WORDS[digest[1] & 63]}"


def confirmation_for_url(url: str) -> tuple[str, int]:
    """(words, loopback port) for a Connect address, as the page shows them."""
    query = parse_qs(urlparse(url).query)
    state = (query.get("state") or [""])[0]
    port = urlparse((query.get("redirect_uri") or [""])[0]).port or 0
    return confirmation_words(state), port


def _announce(url: str) -> None:
    words, port = confirmation_for_url(url)
    print(f"Lightbulb will show \u201c{words}\u201d (port {port}). Click Connect only if it matches.", file=sys.stderr)


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return verifier, challenge


_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Lightbulb</title>
<meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body style="font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;
justify-content:center;min-height:100vh;margin:0"><main style="max-width:28rem;padding:1.5rem;text-align:center">
<h1 style="font-size:1.25rem">{title}</h1><p style="color:#94a3b8">{body}</p></main></body></html>"""


class _Callback(BaseHTTPRequestHandler):
    server_version = "LightbulbConnect/1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - never log query strings (codes)
        return

    def do_GET(self) -> None:  # noqa: N802
        server: _LoopbackServer = self.server  # type: ignore[assignment]
        parsed = urlparse(self.path)
        if parsed.path != "/cb" or server.result is not None:
            self.send_error(404)
            return
        query = parse_qs(parsed.query, keep_blank_values=False)
        state = (query.get("state") or [""])[0]
        if not hmac.compare_digest(state.encode("utf-8"), server.state.encode("utf-8")):
            self.send_error(400)
            return
        code = (query.get("code") or [""])[0]
        error = (query.get("error") or [""])[0]
        if error or not code:
            ok, message = False, "The connection was cancelled in Lightbulb."
        else:
            try:
                ok, message = server.on_code(code)
            except Exception as exc:  # pragma: no cover - defensive; reported to the caller
                ok, message = False, str(exc) or "The connection failed."
        server.result = (ok, message)
        title = "Connected" if ok else "Not connected"
        body = html.escape(message)
        page = _PAGE.format(title=title, body=body).encode("utf-8")
        self.send_response(200 if ok else 400)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)
        server.done.set()


class _LoopbackServer(HTTPServer):
    allow_reuse_address = False

    def __init__(self, state: str, on_code: Callable[[str], tuple[bool, str]]):
        super().__init__(("127.0.0.1", 0), _Callback)
        self.state = state
        self.on_code = on_code
        self.result: tuple[bool, str] | None = None
        self.done = threading.Event()

    @property
    def redirect_uri(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}/cb"


def authorize_url(base_url: str, client: str, redirect_uri: str, challenge: str, state: str) -> str:
    query = urlencode(
        {
            "client": client,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
        }
    )
    return f"{base_url.rstrip('/')}/connect/assistant?{query}"


def loopback_connect(
    base_url: str,
    client: str,
    *,
    verify: Any = True,
    open_url: Callable[[str], Any] | None = None,
    timeout: float = 300.0,
) -> list[AssistantGrant]:
    """Run the browser hand-off and return the saved grants (one per assistant; two for ``all``).

    ``open_url`` receives the authorize URL. ``all`` is one Connect click and one confirmation.
    """
    base_url = base_url.rstrip("/")
    client = requested_client(client)
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(24)
    issued: dict[str, list[AssistantGrant]] = {}

    def on_code(code: str) -> tuple[bool, str]:
        try:
            grants = exchange_code(
                base_url, client, code=code, verifier=verifier, redirect_uri=server.redirect_uri, verify=verify
            )
            for grant in grants:
                save_grant(grant)
        except AssistantConnectError as exc:
            return False, str(exc)
        issued["grant"] = grants
        verb = "are" if client == ALL else "is"
        return True, f"{client_label(client)} {verb} connected to Lightbulb. You can close this tab."

    server = _LoopbackServer(state, on_code)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    thread.start()
    try:
        url = authorize_url(base_url, client, server.redirect_uri, challenge, state)
        if open_url is None:
            _announce(url)
            _open_browser(url, base_url)
        else:
            open_url(url)
        if not server.done.wait(timeout):
            raise AssistantConnectError("Timed out waiting for the Connect click in Lightbulb")
        ok, message = server.result or (False, "The connection failed.")
        if not ok or "grant" not in issued:
            raise AssistantConnectError(message)
        return issued["grant"]
    finally:
        server.shutdown()
        server.server_close()


def _open_browser(url: str, base_url: str) -> None:
    import webbrowser

    from lightbulb.auth import _validate_redirect_url

    safe = _validate_redirect_url(url, base_url)
    print(f"Opening Lightbulb to connect: {safe}", file=sys.stderr)
    try:
        webbrowser.open(safe)
    except Exception:  # pragma: no cover - best effort; the URL is printed above
        print("Open the address above in your browser to continue.", file=sys.stderr)


# ── Engine certificate authority ──────────────────────────────────────────────


def _host_port(base_url: str) -> tuple[str, int]:
    parsed = urlparse(base_url)
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        raise AssistantConnectError(f"Unsupported Lightbulb address: {base_url}")
    return parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80)


def tls_verifies(base_url: str, ca_file: str | os.PathLike[str] | None, *, timeout: float = 5.0) -> bool:
    """Whether a TLS handshake to the engine succeeds with ``ca_file`` (or the default trust when None)."""
    if urlparse(base_url).scheme != "https":
        return True
    host, port = _host_port(base_url)
    try:
        # The MCP server's HTTP client trusts certifi (or SSL_CERT_FILE), not the OS store, so test against that.
        context = ssl.create_default_context(cafile=str(ca_file) if ca_file else _default_bundle())
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host):
                return True
    except (OSError, ssl.SSLError, ValueError):
        return False


def _default_bundle() -> str | None:
    try:
        import certifi

        return certifi.where()
    except ImportError:  # pragma: no cover - httpx depends on certifi
        return None


def stable_ca_path(base_url: str) -> Path:
    host, port = _host_port(base_url)
    safe_host = "".join(ch if ch.isalnum() or ch in ".-" else "_" for ch in host)
    return CA_DIR / f"{safe_host}-{port}.pem"


def _named_local_ca(der: bytes) -> bool:
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID

        certificate = x509.load_der_x509_certificate(der)
        names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        return any(str(name.value) == LOCAL_CA_NAME for name in names)
    except Exception:
        return False


def os_trust_store_candidates() -> list[str]:
    """PEM text of every "Lightbulb single-computer CA" the installer placed in the OS trust store."""
    found: list[str] = []
    if sys.platform == "win32":
        # Trusted roots only; an intermediate store entry with the same name is never a trust anchor.
        for store in ("ROOT",):
            try:
                entries = ssl.enum_certificates(store)  # type: ignore[attr-defined]
            except (OSError, AttributeError):
                continue
            for der, encoding, _trust in entries:
                if encoding == "x509_asn" and _named_local_ca(der):
                    found.append(ssl.DER_cert_to_PEM_cert(der))
    elif sys.platform == "darwin":
        import subprocess

        try:
            output = subprocess.run(
                ["/usr/bin/security", "find-certificate", "-a", "-c", LOCAL_CA_NAME, "-p"],
                capture_output=True, text=True, timeout=15, check=False,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            output = ""
        marker = "-----END CERTIFICATE-----"
        for block in output.split(marker):
            if "-----BEGIN CERTIFICATE-----" in block:
                pem = block[block.index("-----BEGIN CERTIFICATE-----"):] + marker + "\n"
                with contextlib.suppress(ValueError):
                    if _named_local_ca(ssl.PEM_cert_to_DER_cert(pem)):
                        found.append(pem)
    return found


def _configured_ca_files() -> list[str]:
    """SSL_CERT_FILE values from existing Lightbulb MCP entries (Claude Code and Codex)."""
    paths: list[str] = []
    claude = Path.home() / ".claude.json"
    with contextlib.suppress(OSError, ValueError, AttributeError):
        servers = json.loads(claude.read_text(encoding="utf-8")).get("mcpServers") or {}
        value = ((servers.get("lightbulb") or {}).get("env") or {}).get("SSL_CERT_FILE")
        if isinstance(value, str):
            paths.append(value)
    codex = Path.home() / ".codex" / "config.toml"
    with contextlib.suppress(OSError, ValueError, AttributeError, ImportError):
        try:
            import tomllib
        except ImportError:  # pragma: no cover - Python < 3.11
            import tomli as tomllib  # type: ignore[no-redef]
        table = tomllib.loads(codex.read_text(encoding="utf-8"))
        value = (((table.get("mcp_servers") or {}).get("lightbulb") or {}).get("env") or {}).get("SSL_CERT_FILE")
        if isinstance(value, str):
            paths.append(value)
    return paths


INSTALL_ROOT_ENV = "LIGHTBULB_INSTALL_ROOT"


def pem_fingerprint(pem: str) -> str:
    """SHA-256 of the certificate's DER bytes (what the installer records for its trust)."""
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def _install_ca(install_root: str | os.PathLike[str] | None) -> Optional[str]:
    root = install_root or os.environ.get(INSTALL_ROOT_ENV)
    if not root:
        return None
    path = Path(root).expanduser() / "tls" / "ca.pem"
    if not path.is_file():
        raise AssistantConnectError(f"No install certificate at {path}")
    return path.read_text(encoding="utf-8")


def resolve_engine_ca(
    base_url: str,
    ca_file: str | os.PathLike[str] | None = None,
    install_root: str | os.PathLike[str] | None = None,
) -> Optional[Path]:
    """Find the certificate authority that verifies this engine and keep a stable copy of it.

    With the install's ``tls/ca.pem`` (``--install-root`` or ``LIGHTBULB_INSTALL_ROOT``), that certificate is used
    and its fingerprint is pinned: no other candidate is accepted. Otherwise: ``--ca-file``; the default trust
    (hosted Lightbulb needs no file); our stable copy; SSL_CERT_FILE / REQUESTS_CA_BUNDLE; the CA files existing
    Lightbulb MCP entries name; the "Lightbulb single-computer CA" among the OS's trusted roots. Each candidate must
    complete a real TLS handshake with the engine before it is used. Returns ``None`` when no file is needed.
    """
    if urlparse(base_url).scheme != "https":
        return None
    stable = stable_ca_path(base_url)
    pinned = _install_ca(install_root)
    if pinned is not None:
        if not _pem_verifies(base_url, pinned):
            raise AssistantConnectError(f"The install certificate does not verify {base_url}")
        return _keep_stable(stable, pinned)
    if ca_file is not None:
        candidate = Path(ca_file).expanduser()
        if not candidate.is_file() or not tls_verifies(base_url, candidate):
            raise AssistantConnectError(f"{candidate} does not verify {base_url}")
        return _keep_stable(stable, candidate.read_text(encoding="utf-8"))
    if tls_verifies(base_url, None):
        return None
    files = [str(stable), os.environ.get("SSL_CERT_FILE") or "", os.environ.get("REQUESTS_CA_BUNDLE") or "",
             *_configured_ca_files()]
    for value in files:
        if value and Path(value).is_file() and tls_verifies(base_url, value):
            return _keep_stable(stable, Path(value).read_text(encoding="utf-8"))
    for pem in os_trust_store_candidates():
        if _pem_verifies(base_url, pem):
            return _keep_stable(stable, pem)
    raise AssistantConnectError(
        f"Could not find the certificate that {base_url} uses. Pass --install-root <Lightbulb install folder> "
        "or --ca-file <path to the install's tls/ca.pem>."
    )


def _pem_verifies(base_url: str, pem: str) -> bool:
    _prepare_dir(CA_DIR)
    fd, temporary = tempfile.mkstemp(prefix=".probe-", suffix=".pem", dir=str(CA_DIR))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(pem)
        return tls_verifies(base_url, temporary)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(temporary)


def _keep_stable(stable: Path, pem: str) -> Path:
    data = pem.encode("utf-8")
    if not (stable.is_file() and stable.read_bytes() == data):
        _atomic_write(stable, data, mode=0o644)
    return stable


# ── MCP config writers (no secrets) ───────────────────────────────────────────


def default_mcp_profile(base_url: str) -> str:
    from lightbulb import setup as setup_module
    from lightbulb.validators import is_local_url

    return "sovereign" if is_local_url(base_url) else setup_module.DEFAULT_MCP_PROFILE


def configure_assistant(
    client: str,
    base_url: str,
    *,
    ca_path: Optional[Path],
    mcp_profile: str | None = None,
    project_dir: Optional[Path] = None,
) -> list[Path]:
    """Write or merge the ``lightbulb`` MCP entry for ``client``. Only non-secret settings are written."""
    from lightbulb import setup as setup_module

    client = normalize_client(client)
    profile = mcp_profile or default_mcp_profile(base_url)
    env = {CLIENT_ENV: client}
    if ca_path is not None:
        env["SSL_CERT_FILE"] = str(ca_path)
    written: list[Path] = []
    if client == "claude-code":
        entry = setup_module.build_mcp_entry(base_url, mcp_profile=profile, extra_env=env)
        path, _replaced, _backup = setup_module.write_json_mcp_config(Path.home() / ".claude.json", entry)
        written.append(path)
        if project_dir is not None:
            path, _replaced, _backup = setup_module.write_json_mcp_config(Path(project_dir) / ".mcp.json", entry)
            written.append(path)
    else:
        block = setup_module.render_codex_toml_block(base_url, mcp_profile=profile, extra_env=env)
        path, _replaced, _backup = setup_module.write_codex_toml(Path.home() / ".codex" / "config.toml", block)
        written.append(path)
    return written

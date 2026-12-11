"""Call your Lightbulb project's connected accounts from your own code, through Lightbulb's project gateway.

Your code holds a project key, never a provider token: Lightbulb resolves the project's own Xero, Stripe, HubSpot
(and so on) account, checks the project's connector selection, budgets and approvals, calls the provider and records
the call. This module uses only the standard library, so ``lightbulb gateway codegen`` can copy it into a project
as is.

Environment:
    LIGHTBULB_GATEWAY_URL       the Lightbulb address, such as http://127.0.0.1:8080 on the computer running Lightbulb;
                                for an app deployed elsewhere (Vercel, Fly, AWS), Lightbulb's hosted service,
                                https://agents.lightbulbpartners.com (HOSTED_GATEWAY_URL), with a live key you allowed
                                from deployed apps on the project's Gateway page. That computer must still be on
    LIGHTBULB_PROJECT_KEY       the project key (lbpk_dev_... or lbpk_live_...); keep it server-side. It lasts
                                until revoked, like a password: never commit it; if it leaks, revoke or rotate it
    LIGHTBULB_GATEWAY_MODE      live (default), replay (answers from recorded fixtures, no network) or record
                                (dev keys only; the fixtures file is git-ignored, since it holds provider data)
    LIGHTBULB_GATEWAY_FIXTURES  the fixtures file for replay and record (default .lightbulb/gateway-fixtures.json)
    LIGHTBULB_GATEWAY_AUTH_FILE a file holding the key, read when LIGHTBULB_PROJECT_KEY is not set (the coding
                                agent's runner provides one, because Codex drops *KEY* variables from commands)

    gateway = ProjectGateway()
    invoices = gateway.ops.xero.list_invoices(page=1)
    contacts = gateway.raw.hubspot.get("/crm/v3/objects/contacts", params={"limit": 10})

Passthrough (``gateway.raw.<provider>``) reaches any call the connected account's scopes allow. Reads go straight
through. A write runs under a standing approval, or raises :class:`ApprovalRequired`; once a person approves it in
Lightbulb, ``gateway.retry(pending)`` sends the exact same request once. Deletes, messages, money and access changes
always wait for a person. ``gateway.call_with_approval`` does the waiting for you, for operations and raw calls alike.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable, Mapping

__all__ = ["ApprovalRequired", "GatewayError", "ProjectGateway"]

KEY_HEADER = "X-Lightbulb-Project-Key"
APPROVAL_HEADER = "X-Lightbulb-Approval-Ref"
DEFAULT_FIXTURES = ".lightbulb/gateway-fixtures.json"
MODES = ("live", "replay", "record")
# Lightbulb's hosted service: the same /api/gateway/v1 for apps deployed away from the Lightbulb computer. It takes a live
# key allowed from deployed apps, carries each call to that computer and answers as the computer answered: 503
# appliance_offline while it is off, and 504 outcome_unknown for a write it could not confirm (retry with the same
# Idempotency-Key, which every call here already sends).
HOSTED_GATEWAY_URL = "https://agents.lightbulbpartners.com"


class GatewayError(Exception):
    """A refusal or failure, with the gateway's stable code (such as ``provider_not_selected``)."""

    def __init__(self, status: int, code: str, message: str, body: Any = None) -> None:
        super().__init__(f"{code}: {message}" if code else message)
        self.status = status
        self.code = code
        self.message = message
        self.body = body


class ApprovalRequired(GatewayError):
    """A write waits for a person's approval in Lightbulb. Retry with :meth:`ProjectGateway.retry` once approved."""

    def __init__(self, body: Mapping[str, Any], *, operation: str, inputs: Mapping[str, Any], idempotency_key: str,
                 raw: "_RawCall | None" = None) -> None:
        super().__init__(202, "approval_required", "A person approves this write in Lightbulb first.", dict(body))
        self.approval_ref = str(body.get("approvalRef") or body.get("approval_ref") or "")
        self.operation = operation
        self.inputs = dict(inputs)
        self.idempotency_key = idempotency_key
        # A passthrough call is retried byte for byte: the approval binds its method, path, query and body.
        self.raw = raw
        self.always_asks = str(body.get("standing_approval_excluded") or "") or None


class _RawCall:
    """One prepared passthrough request, kept exactly so an approved retry sends the same bytes."""

    def __init__(self, provider: str, method: str, path: str, body: "bytes | None", headers: Mapping[str, str],
                 operation: str, request: Any) -> None:
        self.provider = provider
        self.method = method
        self.path = path
        self.body = body
        self.headers = dict(headers)
        self.operation = operation
        self.request = request


Transport = Callable[[str, str, Mapping[str, str], "bytes | None"], "tuple[int, str, bytes]"]


def _urllib_transport(timeout: float) -> Transport:
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args: Any, **kwargs: Any) -> None:  # never follow a redirect with the key on it
            return None

    opener = urllib.request.build_opener(_NoRedirect)

    def send(method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> tuple[int, str, bytes]:
        request = urllib.request.Request(url, data=body, method=method, headers=dict(headers))
        try:
            with opener.open(request, timeout=timeout) as response:
                return response.status, response.headers.get("Content-Type", ""), response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.headers.get("Content-Type", "") if error.headers else "", error.read()

    return send


RUNNER_READ_REFUSED = "runner_read_needs_permission"


def _error_code(raw: bytes) -> str:
    try:
        body = json.loads(raw.decode("utf-8")) if raw else None
    except ValueError:
        return ""
    return str(body.get("error") or "") if isinstance(body, dict) else ""


def _key_from_file(path: str | None) -> str:
    if not path:
        return ""
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")).hexdigest()[:16]


class _Fixtures:
    """Recorded answers, keyed by operation and a digest of its request. The key is never written."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"version": 1, "calls": []}
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("calls"), list):
            raise GatewayError(0, "replay_fixtures_invalid", f"{self.path} is not a gateway fixtures file.")
        return data

    def find(self, operation: str, request: Any) -> dict[str, Any] | None:
        calls = [call for call in self._load()["calls"] if isinstance(call, dict) and call.get("operation") == operation]
        exact = [call for call in calls if call.get("request_digest") == _digest(request)]
        return (exact or calls or [None])[-1]

    def add(self, operation: str, request: Any, status: int, body: Any) -> None:
        data = self._load()
        data["calls"].append({"operation": operation, "request_digest": _digest(request), "status": status, "body": body})
        self.path.parent.mkdir(parents=True, exist_ok=True)
        ignore = self.path.parent / ".gitignore"
        if not ignore.exists():
            # Recorded answers hold provider data; keep them out of the repository.
            ignore.write_text(self.path.name + "\n", encoding="utf-8")
        self.path.write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")


class ProjectGateway:
    """A client for one project's gateway. Each call either returns the provider's answer or raises."""

    def __init__(
        self,
        url: str | None = None,
        key: str | None = None,
        *,
        mode: str | None = None,
        fixtures: str | os.PathLike[str] | None = None,
        timeout: float = 30.0,
        transport: Transport | None = None,
    ) -> None:
        self.mode = (mode or os.environ.get("LIGHTBULB_GATEWAY_MODE") or "live").strip().lower()
        if self.mode not in MODES:
            raise ValueError(f"LIGHTBULB_GATEWAY_MODE must be one of {', '.join(MODES)}")
        self.url = (url or os.environ.get("LIGHTBULB_GATEWAY_URL") or "").rstrip("/")
        self._key = key or os.environ.get("LIGHTBULB_PROJECT_KEY") or _key_from_file(os.environ.get("LIGHTBULB_GATEWAY_AUTH_FILE"))
        if self.mode != "replay":
            if not self.url:
                raise ValueError("Set LIGHTBULB_GATEWAY_URL (or pass url=) to your Lightbulb address.")
            if not self._key:
                raise ValueError("Set LIGHTBULB_PROJECT_KEY (or pass key=) to the project key from the project's Gateway settings.")
            parts = urllib.parse.urlsplit(self.url)
            loopback = (parts.hostname or "").lower() in {"localhost", "127.0.0.1", "::1"}
            if parts.scheme != "https" and not (parts.scheme == "http" and loopback):
                raise ValueError("LIGHTBULB_GATEWAY_URL must be https (plain http only to this computer), so the key is never sent in the clear.")
            if self.mode == "record" and self._key.startswith("lbpk_live_"):
                raise ValueError("Record with a dev key only: recording a live key's calls would save live provider data.")
        self.fixtures = _Fixtures(Path(fixtures or os.environ.get("LIGHTBULB_GATEWAY_FIXTURES") or DEFAULT_FIXTURES))
        self._send = transport or _urllib_transport(timeout)
        self.ops = _Namespace(self._op_caller)
        self.raw = _Namespace(lambda provider: _RawProvider(self, provider))

    def __repr__(self) -> str:  # never shows the key
        return f"ProjectGateway(url={self.url!r}, mode={self.mode!r})"

    # -- curated operations

    def op(self, name: str, inputs: Mapping[str, Any] | None = None, *, idempotency_key: str | None = None,
           approval_ref: str | None = None) -> dict[str, Any]:
        """Run one curated operation, such as ``xero.list_invoices``. A write needs approval unless a standing approval covers it."""
        payload = {"inputs": dict(inputs or {})}
        key = idempotency_key or str(uuid.uuid4())
        headers = {"Idempotency-Key": key}
        if approval_ref:
            headers[APPROVAL_HEADER] = approval_ref
        status, body = self._json("POST", f"/api/gateway/v1/ops/{urllib.parse.quote(name, safe='._')}", payload, headers,
                                  operation=name, request=payload)
        if status == 202 or (isinstance(body, dict) and body.get("status") == "HITL_REQUIRED"):
            raise ApprovalRequired(body if isinstance(body, dict) else {}, operation=name, inputs=payload["inputs"], idempotency_key=key)
        return body if isinstance(body, dict) else {"result": body}

    def retry(self, pending: ApprovalRequired) -> Any:
        """Send an approved write again: the same operation (or the same raw request, byte for byte) and idempotency
        key, with the approval reference. An approval is used once."""
        if pending.raw is not None:
            return _RawProvider(self, pending.raw.provider)._send(pending.raw, approval_ref=pending.approval_ref)
        return self.op(pending.operation, pending.inputs, idempotency_key=pending.idempotency_key, approval_ref=pending.approval_ref)

    def approval(self, approval_ref: str) -> dict[str, Any]:
        _, body = self._json("GET", f"/api/gateway/v1/approvals/{urllib.parse.quote(approval_ref, safe='')}", None, {},
                             operation="approval", request={"ref": approval_ref})
        return body if isinstance(body, dict) else {}

    def call_with_approval(self, name: str, inputs: Mapping[str, Any] | None = None, *, timeout: float = 600.0,
                           interval: float = 5.0, method: str | None = None, path: str | None = None,
                           params: Mapping[str, Any] | None = None, json: Any = None,
                           form: Mapping[str, Any] | None = None, api_host: str | None = None) -> Any:
        """Run an operation, or a raw call (``name`` is the provider and ``method`` and ``path`` are given), and, if it
        waits for approval, wait for the decision and send it again.

            gateway.call_with_approval("xero.create_invoice", {...})
            gateway.call_with_approval("stripe", method="POST", path="/v1/refunds", form={"charge": "ch_1"})
        """
        try:
            if method is not None:
                if path is None:
                    raise ValueError("a raw call needs a path")
                return _RawProvider(self, name).request(method, path, params=params, json_body=json, form=form,
                                                        api_host=api_host)
            return self.op(name, inputs)
        except ApprovalRequired as pending:
            return self.wait_and_retry(pending, timeout=timeout, interval=interval)

    def wait_and_retry(self, pending: ApprovalRequired, *, timeout: float = 600.0, interval: float = 5.0) -> Any:
        """Wait for a person's decision on a pending write, then send it again once approved."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            state = str(self.approval(pending.approval_ref).get("status") or "").upper()
            if state == "APPROVED":
                return self.retry(pending)
            if state in {"REJECTED", "EXPIRED", "CANCELLED"}:
                raise GatewayError(409, "approval_" + state.lower(), "The write was not approved.", {"approval_ref": pending.approval_ref})
            time.sleep(interval)
        raise pending

    def contract(self) -> dict[str, Any]:
        _, body = self._json("GET", "/api/gateway/v1/contract", None, {}, operation="contract", request={})
        return body if isinstance(body, dict) else {}

    # -- transport

    def _op_caller(self, provider: str) -> "_OpsProvider":
        return _OpsProvider(self, provider)

    def _json(self, method: str, path: str, payload: Any, headers: Mapping[str, str], *, operation: str,
              request: Any) -> tuple[int, Any]:
        status, content_type, raw = self._request(method, path, None if payload is None else json.dumps(payload).encode("utf-8"),
                                                  {"Content-Type": "application/json", **headers}, operation=operation, request=request)
        return status, self._decode(status, content_type, raw)

    def _request(self, method: str, path: str, body: bytes | None, headers: Mapping[str, str], *, operation: str,
                 request: Any) -> tuple[int, str, bytes]:
        if self.mode == "replay":
            found = self.fixtures.find(operation, request)
            if found is None:
                raise GatewayError(0, "replay_fixture_missing",
                                   f"No recorded answer for {operation} in {self.fixtures.path}. Record one with LIGHTBULB_GATEWAY_MODE=record.")
            answer = found.get("body")
            text = answer if isinstance(answer, str) else json.dumps(answer)
            return int(found.get("status") or 200), "application/json", text.encode("utf-8")
        all_headers = {"Accept": "application/json", **headers, KEY_HEADER: self._key}
        status, content_type, raw = self._send(method, self.url + path, all_headers, body)
        if status == 403 and _error_code(raw) == RUNNER_READ_REFUSED:
            # The coding agent's key reads only sandbox accounts unless the project allows more: answer as replay would.
            found = self.fixtures.find(operation, request)
            if found is not None:
                answer = found.get("body")
                text = answer if isinstance(answer, str) else json.dumps(answer)
                return int(found.get("status") or 200), "application/json", text.encode("utf-8")
        if self.mode == "record":
            try:
                recorded: Any = json.loads(raw.decode("utf-8")) if raw else None
            except ValueError:
                recorded = raw.decode("utf-8", "replace")
            self.fixtures.add(operation, request, status, recorded)
        return status, content_type, raw

    @staticmethod
    def _decode(status: int, content_type: str, raw: bytes) -> Any:
        try:
            body: Any = json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            body = raw.decode("utf-8", "replace")
        if status >= 400:
            if isinstance(body, dict):
                raise GatewayError(status, str(body.get("error") or f"http_{status}"), str(body.get("message") or body.get("error") or ""), body)
            raise GatewayError(status, f"http_{status}", str(body)[:300], body)
        return body


class _Namespace:
    def __init__(self, factory: Callable[[str], Any]) -> None:
        self._factory = factory

    def __getattr__(self, provider: str) -> Any:
        if provider.startswith("_"):
            raise AttributeError(provider)
        return self._factory(provider)


class _OpsProvider:
    def __init__(self, gateway: ProjectGateway, provider: str) -> None:
        self._gateway = gateway
        self._provider = provider

    def __getattr__(self, operation: str) -> Callable[..., dict[str, Any]]:
        if operation.startswith("_"):
            raise AttributeError(operation)

        def call(_idempotency_key: str | None = None, _approval_ref: str | None = None, **inputs: Any) -> dict[str, Any]:
            return self._gateway.op(f"{self._provider}.{operation}", inputs, idempotency_key=_idempotency_key, approval_ref=_approval_ref)

        return call


class _RawProvider:
    """Passthrough to a provider's own API: any call the connected account's scopes allow. Reads go straight through;
    a write runs under a standing approval or raises :class:`ApprovalRequired` (retry it with ``gateway.retry``)."""

    def __init__(self, gateway: ProjectGateway, provider: str) -> None:
        self._gateway = gateway
        self._provider = provider

    def request(self, method: str, path: str, *, params: Mapping[str, Any] | None = None, json_body: Any = None,
                form: Mapping[str, Any] | None = None, idempotency_key: str | None = None,
                approval_ref: str | None = None, api_host: str | None = None) -> Any:
        if not path.startswith("/"):
            raise ValueError("path must start with /")
        verb = method.upper()
        query = ("?" + urllib.parse.urlencode(params, doseq=True)) if params else ""
        headers: dict[str, str] = {}
        body: bytes | None = None
        if json_body is not None:
            body, headers["Content-Type"] = json.dumps(json_body).encode("utf-8"), "application/json"
        elif form is not None:
            body, headers["Content-Type"] = urllib.parse.urlencode(form, doseq=True).encode("utf-8"), "application/x-www-form-urlencoded"
        if verb not in {"GET", "HEAD"}:
            headers["Idempotency-Key"] = idempotency_key or str(uuid.uuid4())
        if api_host:
            # One of the provider's own API hosts (Google's, for example); the gateway refuses any other.
            headers["X-Lightbulb-Api-Host"] = api_host
        operation = f"{self._provider}.raw {verb} {path}"
        request = {"query": query, "body": json_body if json_body is not None else form}
        call = _RawCall(self._provider, verb, f"/api/gateway/v1/{self._provider}/raw{path}{query}", body, headers,
                        operation, request)
        return self._send(call, approval_ref=approval_ref)

    def _send(self, call: _RawCall, *, approval_ref: str | None = None) -> Any:
        headers = dict(call.headers)
        if approval_ref:
            headers[APPROVAL_HEADER] = approval_ref
        status, content_type, raw = self._gateway._request(call.method, call.path, call.body, headers,
                                                           operation=call.operation, request=call.request)
        body = ProjectGateway._decode(status, content_type, raw)
        if status == 202 and isinstance(body, dict) and body.get("status") == "HITL_REQUIRED":
            raise ApprovalRequired(body, operation=call.operation, inputs=call.request if isinstance(call.request, dict) else {},
                                   idempotency_key=call.headers.get("Idempotency-Key", ""), raw=call)
        return body

    def get(self, path: str, *, params: Mapping[str, Any] | None = None, api_host: str | None = None) -> Any:
        return self.request("GET", path, params=params, api_host=api_host)

    def delete(self, path: str, *, params: Mapping[str, Any] | None = None, idempotency_key: str | None = None,
               api_host: str | None = None) -> Any:
        """Deletes always wait for a person: expect :class:`ApprovalRequired` and retry once approved."""
        return self.request("DELETE", path, params=params, idempotency_key=idempotency_key, api_host=api_host)

    def post(self, path: str, *, json: Any = None, form: Mapping[str, Any] | None = None, idempotency_key: str | None = None) -> Any:
        return self.request("POST", path, json_body=json, form=form, idempotency_key=idempotency_key)

    def patch(self, path: str, *, json: Any = None, idempotency_key: str | None = None) -> Any:
        return self.request("PATCH", path, json_body=json, idempotency_key=idempotency_key)

    def put(self, path: str, *, json: Any = None, idempotency_key: str | None = None) -> Any:
        return self.request("PUT", path, json_body=json, idempotency_key=idempotency_key)

"""Typed clients for a project's gateway contract, in Python or TypeScript.

The contract is what ``GET /api/gateway/v1/contract`` returns, or the ``connector_gateway`` section of a native-coding
work packet: the providers the project uses, each curated operation with its input schema, and the full-API passthrough descriptor.
The Python output embeds :mod:`lightbulb.gateway` (standard library only), so a project can use it without installing
the SDK; the TypeScript output is one self-contained file using ``fetch``. Neither ever contains a key.
"""

from __future__ import annotations

import json
import keyword
import re
import urllib.parse
from pathlib import Path
from typing import Any, Iterable, Mapping

from .gateway import HOSTED_GATEWAY_URL

__all__ = ["HOSTED_GATEWAY_URL", "contract_from", "generate_python", "generate_typescript"]

_RUNTIME = Path(__file__).with_name("gateway.py")
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def contract_from(document: Mapping[str, Any]) -> dict[str, Any]:
    """The contract from a contract, a packet, or a handoff answer holding one."""
    if document.get("schema") == "lightbulb.project_gateway_contract.v1":
        return dict(document)
    for key in ("connector_gateway", "payload"):
        inner = document.get(key)
        if isinstance(inner, Mapping):
            found = contract_from(inner)
            if found:
                return found
    return {}


def _connectors(contract: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    rows = contract.get("connectors")
    return [row for row in rows if isinstance(row, Mapping) and isinstance(row.get("provider"), str)] if isinstance(rows, list) else []


def _operations(connector: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    rows = connector.get("operations")
    return [row for row in rows if isinstance(row, Mapping) and isinstance(row.get("name"), str)] if isinstance(rows, list) else []


def _schema(operation: Mapping[str, Any]) -> dict[str, Any]:
    schema = operation.get("input_schema")
    if schema is None and isinstance(operation.get("input_schema_json"), str):
        try:
            schema = json.loads(operation["input_schema_json"])
        except ValueError:
            schema = None
    return schema if isinstance(schema, dict) else {"type": "object"}


def _properties(schema: Mapping[str, Any]) -> tuple[list[tuple[str, Mapping[str, Any]]], set[str]]:
    props = schema.get("properties")
    items = [(str(name), value if isinstance(value, Mapping) else {}) for name, value in props.items()] if isinstance(props, Mapping) else []
    required = {str(name) for name in schema.get("required") or [] if isinstance(name, str)}
    return items, required


def _short(operation_name: str) -> str:
    return operation_name.split(".", 1)[1] if "." in operation_name else operation_name


def _camel(text: str, *, upper: bool) -> str:
    parts = [part for part in re.split(r"[^A-Za-z0-9]+", text) if part]
    if not parts:
        return "X"
    head = parts[0][:1].upper() + parts[0][1:] if upper else parts[0][:1].lower() + parts[0][1:]
    name = head + "".join(part[:1].upper() + part[1:] for part in parts[1:])
    return name if not name[0].isdigit() else "_" + name


def _py_name(name: str, taken: set[str]) -> str:
    candidate = re.sub(r"\W", "_", name)
    if not candidate or candidate[0].isdigit():
        candidate = "_" + candidate
    if keyword.iskeyword(candidate) or candidate in {"self", "inputs", "extra"} or candidate.startswith("_"):
        candidate = candidate.lstrip("_") + "_" if candidate.lstrip("_") else "value_"
    while candidate in taken:
        candidate += "_"
    taken.add(candidate)
    return candidate


def _py_type(schema: Mapping[str, Any]) -> str:
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((value for value in kind if value != "null"), None)
    return {"string": "str", "integer": "int", "number": "float", "boolean": "bool",
            "array": "list[Any]", "object": "dict[str, Any]"}.get(str(kind), "Any")


def _ts_type(schema: Mapping[str, Any]) -> str:
    if isinstance(schema.get("enum"), list) and schema["enum"] and all(isinstance(value, str) for value in schema["enum"]):
        return " | ".join(json.dumps(value) for value in schema["enum"][:40])
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((value for value in kind if value != "null"), None)
    if kind == "array":
        items = schema.get("items")
        return f"Array<{_ts_type(items) if isinstance(items, Mapping) else 'unknown'}>"
    return {"string": "string", "integer": "number", "number": "number", "boolean": "boolean",
            "object": "Record<string, unknown>"}.get(str(kind), "unknown")


def _doc(text: Any, limit: int = 300) -> str:
    value = " ".join(str(text or "").split())[:limit]
    return value.replace("\\", "\\\\").replace('"""', "'''").replace("*/", "* /")


def _header(contract: Mapping[str, Any], comment: str, default_url: str | None = None) -> list[str]:
    providers = ", ".join(str(row.get("provider")) for row in _connectors(contract)) or "none"
    return [
        f"{comment} Generated by `lightbulb gateway codegen` from the project gateway contract. Do not edit by hand.",
        f"{comment} Project {contract.get('project_id') or '?'}; providers: {providers}.",
        f"{comment} Reads LIGHTBULB_GATEWAY_URL, LIGHTBULB_PROJECT_KEY and LIGHTBULB_GATEWAY_MODE from the environment.",
        *([f"{comment} With no LIGHTBULB_GATEWAY_URL it calls {default_url}, Lightbulb's hosted service, which needs a live key",
           f"{comment} allowed from deployed apps, and the Lightbulb computer to be on."] if default_url else []),
        f"{comment} Keep the project key server-side. It is never in this file.",
    ]


def _default_url(value: str | None) -> str | None:
    if value is None:
        return None
    parts = urllib.parse.urlsplit(value)
    if parts.scheme != "https" or not parts.hostname or parts.path not in ("", "/") or parts.query or parts.fragment or parts.username:
        raise ValueError("The default gateway URL must be an https origin, such as " + HOSTED_GATEWAY_URL)
    return value.rstrip("/")


# ------------------------------------------------------------------ Python


def generate_python(contract: Mapping[str, Any], *, embed_runtime: bool = True, default_url: str | None = None) -> str:
    """``default_url`` (such as HOSTED_GATEWAY_URL) is used when LIGHTBULB_GATEWAY_URL is not set."""
    contract = contract_from(contract) or dict(contract)
    default_url = _default_url(default_url)
    lines = _header(contract, "#", default_url)
    if embed_runtime:
        lines += ["", _RUNTIME.read_text(encoding="utf-8").rstrip(), ""]
    else:
        lines += ["from __future__ import annotations", "", "import os", "from typing import Any", "",
                  "from lightbulb.gateway import ApprovalRequired, GatewayError, ProjectGateway", ""]
    if default_url:
        lines += ["", f"DEFAULT_GATEWAY_URL = {json.dumps(default_url)}"]
    classes: list[tuple[str, str]] = []
    for connector in _connectors(contract):
        provider = str(connector["provider"])
        class_name = _camel(provider, upper=True) + "Ops"
        classes.append((_py_name(provider, set()), class_name))
        lines += ["", "", f"class {class_name}:",
                  f'    """{_doc(connector.get("label") or provider)}: {connector.get("access") or "read"} access, account '
                  f'{_doc(connector.get("connector_account_ref"), 120)}{", sandbox" if connector.get("sandbox") else ""}."""', "",
                  "    def __init__(self, gateway: ProjectGateway) -> None:",
                  "        self._gateway = gateway"]
        passthrough = connector.get("passthrough")
        if isinstance(passthrough, Mapping):
            lines.append(f"        self.raw = gateway.raw.{_py_name(provider, set())}  # full API: any call its scopes allow; writes may raise ApprovalRequired")
        taken: set[str] = {"raw"}
        for operation in _operations(connector):
            name = str(operation["name"])
            method = _py_name(_short(name), taken)
            props, required = _properties(_schema(operation))
            args_taken: set[str] = set()
            params: list[str] = []
            pairs: list[str] = []
            for prop, prop_schema in sorted(props, key=lambda item: (item[0] not in required, item[0])):
                arg = _py_name(prop, args_taken)
                params.append(f"{arg}: {_py_type(prop_schema)}" if prop in required else f"{arg}: {_py_type(prop_schema)} | None = None")
                pairs.append(f"({json.dumps(prop)}, {arg})")
            signature = ", ".join(["self", "*", *params, "_idempotency_key: str | None = None",
                                   "_approval_ref: str | None = None", "**extra: Any"])
            effect = str(operation.get("effect") or "")
            note = " Moves money." if operation.get("money_moving") else ""
            lines += ["", f"    def {method}({signature}) -> dict[str, Any]:",
                      f'        """{_doc(operation.get("description")) or name} ({effect}).{note}"""',
                      f"        inputs = {{key: value for key, value in ({', '.join(pairs)}{',' if len(pairs) == 1 else ''}) if value is not None}}"
                      if pairs else "        inputs: dict[str, Any] = {}",
                      "        inputs.update(extra)",
                      f"        return self._gateway.op({json.dumps(name)}, inputs, idempotency_key=_idempotency_key, approval_ref=_approval_ref)"]
    lines += ["", "", "class ProjectClients:",
              '    """Typed clients for the providers this project uses."""', "",
              "    def __init__(self, gateway: ProjectGateway | None = None) -> None:",
              ("        self.gateway = gateway or ProjectGateway(url=os.environ.get(\"LIGHTBULB_GATEWAY_URL\") or DEFAULT_GATEWAY_URL)"
               if default_url else "        self.gateway = gateway or ProjectGateway()")]
    for attribute, class_name in classes:
        lines.append(f"        self.{attribute} = {class_name}(self.gateway)")
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ TypeScript

_TS_RUNTIME = r"""
export type GatewayMode = 'live' | 'replay' | 'record'

export interface GatewayOptions {
  url?: string
  key?: string
  mode?: GatewayMode
  fixtures?: string
  fetch?: typeof fetch
}

export interface CallOptions {
  idempotencyKey?: string
  approvalRef?: string
}

export class GatewayError extends Error {
  constructor(public status: number, public code: string, message: string, public body?: unknown) {
    super(code ? `${code}: ${message}` : message)
  }
}

// A prepared passthrough request, kept exactly so an approved retry sends the same bytes.
export interface RawCall { method: string, path: string, body: string | undefined, headers: Record<string, string>, operation: string, request: unknown }

export class ApprovalRequired extends GatewayError {
  approvalRef: string
  constructor(body: Record<string, unknown>, public operation: string, public inputs: Record<string, unknown>, public idempotencyKey: string,
    public rawCall?: RawCall) {
    super(202, 'approval_required', 'A person approves this write in Lightbulb first.', body)
    this.approvalRef = String(body.approvalRef ?? body.approval_ref ?? '')
  }
}

const env = (name: string): string | undefined =>
  (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.[name]

// The key from a file, when LIGHTBULB_PROJECT_KEY is not set: the coding agent's runner provides one.
const keyFromFile = (path: string | undefined): string => {
  if (!path) return ''
  try {
    const node = (globalThis as { process?: { getBuiltinModule?: (name: string) => unknown } }).process
    const fs = node?.getBuiltinModule?.('node:fs') as { readFileSync: (path: string, encoding: string) => string } | undefined
    return fs ? fs.readFileSync(path, 'utf8').trim() : ''
  } catch {
    return ''
  }
}

const canonical = (value: unknown): string => {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  const entries = Object.keys(value as Record<string, unknown>).sort()
    .map((key) => `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`)
  return `{${entries.join(',')}}`
}

const digest = async (value: unknown): Promise<string> => {
  // @ts-ignore: Node's own module; no type package needed
  const { createHash } = await import('node:crypto')
  return createHash('sha256').update(canonical(value)).digest('hex').slice(0, 16)
}

interface Fixture { operation: string, request_digest: string, status: number, body: unknown }

export class ProjectGateway {
  readonly url: string
  readonly mode: GatewayMode
  readonly fixtures: string
  #key: string
  #fetch: typeof fetch

  constructor(options: GatewayOptions = {}) {
    this.mode = (options.mode ?? (env('LIGHTBULB_GATEWAY_MODE') as GatewayMode | undefined) ?? 'live')
    if (!['live', 'replay', 'record'].includes(this.mode)) throw new Error('LIGHTBULB_GATEWAY_MODE must be live, replay or record')
    this.url = (options.url ?? env('LIGHTBULB_GATEWAY_URL') ?? '').replace(/\/+$/, '')
    this.#key = options.key ?? env('LIGHTBULB_PROJECT_KEY') ?? keyFromFile(env('LIGHTBULB_GATEWAY_AUTH_FILE'))
    this.fixtures = options.fixtures ?? env('LIGHTBULB_GATEWAY_FIXTURES') ?? '.lightbulb/gateway-fixtures.json'
    this.#fetch = options.fetch ?? fetch
    if (this.mode !== 'replay') {
      if (!this.url || !this.#key) throw new Error('Set LIGHTBULB_GATEWAY_URL and LIGHTBULB_PROJECT_KEY (server-side only).')
      const parsed = new URL(this.url)
      const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname)
      if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && loopback)) {
        throw new Error('LIGHTBULB_GATEWAY_URL must be https (plain http only to this computer).')
      }
      if (this.mode === 'record' && this.#key.startsWith('lbpk_live_')) throw new Error('Record with a dev key only.')
    }
  }

  async op(name: string, inputs: Record<string, unknown> = {}, options: CallOptions = {}): Promise<Record<string, unknown>> {
    const idempotencyKey = options.idempotencyKey ?? globalThis.crypto.randomUUID()
    const headers: Record<string, string> = { 'Content-Type': 'application/json', 'Idempotency-Key': idempotencyKey }
    if (options.approvalRef) headers['X-Lightbulb-Approval-Ref'] = options.approvalRef
    const payload = { inputs }
    const { status, body } = await this.#request('POST', `/api/gateway/v1/ops/${encodeURIComponent(name)}`, JSON.stringify(payload), headers, name, payload)
    const record = (body && typeof body === 'object' ? body : {}) as Record<string, unknown>
    if (status === 202 || record.status === 'HITL_REQUIRED') throw new ApprovalRequired(record, name, inputs, idempotencyKey)
    return record
  }

  // Send an approved write again, once: the same operation, or the same raw request byte for byte.
  retry(pending: ApprovalRequired): Promise<unknown> {
    if (pending.rawCall) return this.#sendRaw(pending.rawCall, pending.approvalRef)
    return this.op(pending.operation, pending.inputs, { idempotencyKey: pending.idempotencyKey, approvalRef: pending.approvalRef })
  }

  async #sendRaw(call: RawCall, approvalRef?: string): Promise<unknown> {
    const headers = approvalRef ? { ...call.headers, 'X-Lightbulb-Approval-Ref': approvalRef } : call.headers
    const { status, body } = await this.#request(call.method, call.path, call.body, headers, call.operation, call.request)
    const record = (body && typeof body === 'object' ? body : {}) as Record<string, unknown>
    if (status === 202 && record.status === 'HITL_REQUIRED') {
      throw new ApprovalRequired(record, call.operation, {}, call.headers['Idempotency-Key'] ?? '', call)
    }
    return body
  }

  async approval(ref: string): Promise<Record<string, unknown>> {
    const { body } = await this.#request('GET', `/api/gateway/v1/approvals/${encodeURIComponent(ref)}`, undefined, {}, 'approval', { ref })
    return body as Record<string, unknown>
  }

  // Any call the connected account's scopes allow. A write runs under a standing approval or throws ApprovalRequired;
  // retry(pending) sends it once a person approves it. Deletes, messages and money always wait for a person.
  raw(provider: string) {
    const call = async (method: string, path: string, options: { params?: Record<string, string | number>, json?: unknown, idempotencyKey?: string, apiHost?: string } = {}) => {
      if (!path.startsWith('/')) throw new Error('path must start with /')
      const query = options.params ? `?${new URLSearchParams(Object.entries(options.params).map(([k, v]) => [k, String(v)])).toString()}` : ''
      const headers: Record<string, string> = {}
      if (options.json !== undefined) headers['Content-Type'] = 'application/json'
      if (method !== 'GET' && method !== 'HEAD') headers['Idempotency-Key'] = options.idempotencyKey ?? globalThis.crypto.randomUUID()
      if (options.apiHost) headers['X-Lightbulb-Api-Host'] = options.apiHost
      return this.#sendRaw({ method, path: `/api/gateway/v1/${provider}/raw${path}${query}`,
        body: options.json === undefined ? undefined : JSON.stringify(options.json), headers,
        operation: `${provider}.raw ${method} ${path}`, request: { query, body: options.json ?? null } })
    }
    return {
      get: (path: string, params?: Record<string, string | number>) => call('GET', path, { params }),
      post: (path: string, json?: unknown, idempotencyKey?: string) => call('POST', path, { json, idempotencyKey }),
      patch: (path: string, json?: unknown, idempotencyKey?: string) => call('PATCH', path, { json, idempotencyKey }),
      put: (path: string, json?: unknown, idempotencyKey?: string) => call('PUT', path, { json, idempotencyKey }),
      delete: (path: string, idempotencyKey?: string) => call('DELETE', path, { idempotencyKey }),
      request: call,
    }
  }

  async #replay(operation: string, request: unknown): Promise<Fixture | undefined> {
    // @ts-ignore: Node's own module; no type package needed
    const { readFile } = await import('node:fs/promises')
    const data = JSON.parse(await readFile(this.fixtures, 'utf-8')) as { calls: Fixture[] }
    const wanted = await digest(request)
    const calls = data.calls.filter((call) => call.operation === operation)
    return calls.filter((call) => call.request_digest === wanted).pop() ?? calls.pop()
  }

  async #request(method: string, path: string, body: string | undefined, headers: Record<string, string>, operation: string, request: unknown) {
    let status: number
    let parsed: unknown
    if (this.mode === 'replay') {
      const found = await this.#replay(operation, request)
      if (!found) throw new GatewayError(0, 'replay_fixture_missing', `No recorded answer for ${operation} in ${this.fixtures}`)
      status = found.status ?? 200
      parsed = found.body
    } else {
      const response = await this.#fetch(this.url + path, {
        method, body, redirect: 'manual',
        headers: { Accept: 'application/json', ...headers, 'X-Lightbulb-Project-Key': this.#key },
      })
      status = response.status
      const text = await response.text()
      try { parsed = text ? JSON.parse(text) : {} } catch { parsed = text }
      // The coding agent's key reads only sandbox accounts unless the project allows more: answer as replay would.
      if (status === 403 && (parsed as { error?: unknown } | null)?.error === 'runner_read_needs_permission') {
        const found = await this.#replay(operation, request).catch(() => undefined)
        if (found) return { status: found.status ?? 200, body: found.body }
      }
      if (this.mode === 'record') {
        // @ts-ignore: Node's own module; no type package needed
        const { readFile, writeFile, mkdir } = await import('node:fs/promises')
        // @ts-ignore: Node's own module; no type package needed
        const { dirname } = await import('node:path')
        let data: { version: number, calls: Fixture[] } = { version: 1, calls: [] }
        try { data = JSON.parse(await readFile(this.fixtures, 'utf-8')) } catch { /* a new file */ }
        data.calls.push({ operation, request_digest: await digest(request), status, body: parsed })
        await mkdir(dirname(this.fixtures), { recursive: true })
        // Recorded answers hold provider data; keep them out of the repository.
        // @ts-ignore: Node's own module; no type package needed
        const { basename } = await import('node:path')
        try { await writeFile(`${dirname(this.fixtures)}/.gitignore`, `${basename(this.fixtures)}\n`, { flag: 'wx' }) } catch { /* already there */ }
        await writeFile(this.fixtures, JSON.stringify(data, null, 1))
      }
    }
    if (status >= 400) {
      const record = (parsed && typeof parsed === 'object' ? parsed : {}) as Record<string, unknown>
      throw new GatewayError(status, String(record.error ?? `http_${status}`), String(record.message ?? ''), parsed)
    }
    return { status, body: parsed }
  }
}
""".strip("\n")


def _ts_key(name: str) -> str:
    return name if _IDENT.match(name) else json.dumps(name)


def generate_typescript(contract: Mapping[str, Any], *, default_url: str | None = None) -> str:
    """``default_url`` (such as HOSTED_GATEWAY_URL) is used when LIGHTBULB_GATEWAY_URL is not set."""
    contract = contract_from(contract) or dict(contract)
    default_url = _default_url(default_url)
    lines = _header(contract, "//", default_url) + ["/* eslint-disable */", "", _TS_RUNTIME, ""]
    if default_url:
        lines += [f"export const DEFAULT_GATEWAY_URL = {json.dumps(default_url)}", ""]
    members: list[tuple[str, str]] = []
    for connector in _connectors(contract):
        provider = str(connector["provider"])
        class_name = _camel(provider, upper=True) + "Ops"
        members.append((_camel(provider, upper=False), class_name))
        body: list[str] = []
        taken: set[str] = set()
        for operation in _operations(connector):
            name = str(operation["name"])
            method = _camel(_short(name), upper=False)
            while method in taken or method in {"raw", "constructor"}:
                method += "_"
            taken.add(method)
            type_name = _camel(provider, upper=True) + _camel(_short(name), upper=True) + "Input"
            props, required = _properties(_schema(operation))
            fields = [f"  {_ts_key(prop)}{'' if prop in required else '?'}: {_ts_type(schema)}" for prop, schema in props]
            lines += [f"export interface {type_name} {{", *fields, "  [extra: string]: unknown", "}", ""]
            effect = str(operation.get("effect") or "")
            body += [f"  /** {_doc(operation.get('description')) or name} ({effect}){' Moves money.' if operation.get('money_moving') else ''} */",
                     f"  {method}(input: {type_name}{'' if required else ' = {}'}, options?: CallOptions) {{",
                     f"    return this.gateway.op({json.dumps(name)}, input as Record<string, unknown>, options)",
                     "  }"]
        raw = ["  readonly raw: ReturnType<ProjectGateway['raw']>"] if isinstance(connector.get("passthrough"), Mapping) else []
        init = [f"    this.raw = gateway.raw({json.dumps(provider)})"] if raw else []
        lines += [f"/** {_doc(connector.get('label') or provider)}: {connector.get('access') or 'read'} access. */",
                  f"export class {class_name} {{", *raw,
                  "  constructor(private readonly gateway: ProjectGateway) {", *init, "  }", *body, "}", ""]
    lines += ["/** Typed clients for the providers this project uses. */", "export class ProjectClients {",
              *[f"  readonly {member}: {class_name}" for member, class_name in members],
              ("  constructor(readonly gateway: ProjectGateway = new ProjectGateway({ url: env('LIGHTBULB_GATEWAY_URL') ?? DEFAULT_GATEWAY_URL })) {"
               if default_url else "  constructor(readonly gateway: ProjectGateway = new ProjectGateway()) {"),
              *[f"    this.{member} = new {class_name}(gateway)" for member, class_name in members],
              "  }", "}", ""]
    return "\n".join(lines)


def write_clients(contract: Mapping[str, Any], folder: Path, *, languages: Iterable[str] = ("py", "ts")) -> list[Path]:
    """Write the contract and its clients into a folder; used by the native coding runner."""
    folder.mkdir(parents=True, exist_ok=True)
    written = [folder / "contract.json"]
    written[0].write_text(json.dumps(contract_from(contract) or dict(contract), indent=1, sort_keys=True), encoding="utf-8")
    if "py" in languages:
        path = folder / "lightbulb_gateway_client.py"
        path.write_text(generate_python(contract), encoding="utf-8")
        written.append(path)
    if "ts" in languages:
        path = folder / "lightbulbGateway.ts"
        path.write_text(generate_typescript(contract), encoding="utf-8")
        written.append(path)
    return written

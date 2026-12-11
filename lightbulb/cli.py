"""Lightbulb CLI — `lightbulb <command>` for shell scripts and quick ops.

Reads auth config from the same env vars as the MCP server:

    LIGHTBULB_URL          base URL (default https://agents.lightbulbpartners.com)
    LIGHTBULB_JWT          direct JWT token
    LIGHTBULB_TENANT_ID    tenant UUID (required with JWT)
    LIGHTBULB_COMPANY_ID   optional company scope
    LIGHTBULB_EMAIL        for password login (legacy)
    LIGHTBULB_PASSWORD     for password login (legacy)
    LIGHTBULB_API_KEY      localhost integration only
    LIGHTBULB_USER_ID      with API_KEY
    LIGHTBULB_CONTEXT_COMPANY_REF  optional public company ref for host hooks
    LIGHTBULB_CONTEXT_PROJECT_REF  optional public hosted-project ref for hooks

If none of the above are set and stdin is a TTY, the CLI runs the device flow
and caches the resulting token (same UX as the MCP server).

Examples::

    lightbulb whoami
    lightbulb list-domains
    lightbulb dispatch finance --action chat --message "Show this month's cash"
    lightbulb search-documents "quarterly revenue" --top-k 5
    lightbulb approvals list
    lightbulb approvals approve <task-id> --comment "ok"
    lightbulb voice list
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from importlib import import_module
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional
from urllib.parse import urlsplit

from lightbulb import setup as setup_module
from lightbulb._version import __version__

if TYPE_CHECKING:
    from lightbulb.auth import AuthStrategy
    from lightbulb.client import LightbulbClient


# The hosted client, auth and token cache load on first use: --help, version and offline commands never need
# them, and importing them costs most of a second. They stay attributes of this module, so patching
# lightbulb.cli.login (or any other) still reaches the code below, which reads them through ``_cli``.
_LAZY_ATTRIBUTES = {
    "AuthStrategy": ("lightbulb.auth", "AuthStrategy"),
    "JwtAuth": ("lightbulb.auth", "JwtAuth"),
    "TwoFactorRequired": ("lightbulb.auth", "TwoFactorRequired"),
    "complete_2fa_login": ("lightbulb.auth", "complete_2fa_login"),
    "device_login": ("lightbulb.auth", "device_login"),
    "exchange_local_api_key_for_jwt": ("lightbulb.auth", "exchange_local_api_key_for_jwt"),
    "login": ("lightbulb.auth", "login"),
    "LightbulbClient": ("lightbulb.client", "LightbulbClient"),
    "clear_cached_token": ("lightbulb.token_cache", "clear_cached_token"),
    "load_cached_token": ("lightbulb.token_cache", "load_cached_token"),
    "save_cached_token": ("lightbulb.token_cache", "save_cached_token"),
}
_cli = sys.modules[__name__]


def __getattr__(name: str) -> Any:
    target = _LAZY_ATTRIBUTES.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attribute_name = target
    value = getattr(import_module(module_name), attribute_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_LAZY_ATTRIBUTES))


_SOVEREIGN_SECURITY_PROFILE = "sovereign"
_HOOK_AUTH_ORIGIN_ENV = "LIGHTBULB_HOOK_AUTH_ORIGIN"


def _canonical_http_origin(value: str) -> str | None:
    """Return one exact HTTP(S) origin, or ``None`` for a non-origin URL."""
    try:
        parsed = urlsplit(str(value or "").strip())
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    hostname = str(parsed.hostname or "").lower().rstrip(".")
    if (
        scheme not in {"http", "https"}
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        return None
    if port is not None and not 1 <= port <= 65535:
        return None
    if port == (443 if scheme == "https" else 80):
        port = None
    rendered_host = f"[{hostname}]" if ":" in hostname else hostname
    return f"{scheme}://{rendered_host}" + (f":{port}" if port is not None else "")


def _resolve_auth(
    base_url: str,
    *,
    hook_security_profile: str | None = None,
) -> AuthStrategy:
    """Mirror of the MCP server's auth resolution chain."""
    sovereign_hook = (
        str(hook_security_profile or "").strip().lower()
        == _SOVEREIGN_SECURITY_PROFILE
    )
    if sovereign_hook:
        endpoint_error = setup_module._sovereign_endpoint_error(base_url)
        if endpoint_error:
            raise RuntimeError(f"Invalid Sovereign Local hook endpoint: {endpoint_error}")
    ambient_auth_allowed = not sovereign_hook or (
        _canonical_http_origin(os.getenv(_HOOK_AUTH_ORIGIN_ENV, ""))
        == _canonical_http_origin(base_url)
    )

    jwt = os.getenv("LIGHTBULB_JWT", "").strip()
    tenant_id = os.getenv("LIGHTBULB_TENANT_ID", "").strip()
    company_id = os.getenv("LIGHTBULB_COMPANY_ID", "").strip() or None
    api_key = os.getenv("LIGHTBULB_API_KEY", "").strip()
    user_id = os.getenv("LIGHTBULB_USER_ID", "").strip()
    email = os.getenv("LIGHTBULB_EMAIL", "").strip()
    password = os.getenv("LIGHTBULB_PASSWORD", "").strip()

    if ambient_auth_allowed and jwt and tenant_id:
        return _cli.JwtAuth(token=jwt, tenant_id=tenant_id, company_id=company_id)

    if ambient_auth_allowed and api_key and tenant_id and user_id:
        return _cli.exchange_local_api_key_for_jwt(
            base_url, api_key, tenant_id, user_id, company_id, purpose="lightbulb_cli"
        )

    cached = _cli.load_cached_token(base_url)
    if cached is not None:
        return cached

    if sys.stderr.isatty():
        try:
            auth, expires_in = _cli.device_login(base_url, client_id="lightbulb-cli")
            _cli.save_cached_token(base_url, auth, expires_in=expires_in)
            return auth
        except Exception as exc:
            print(f"Device-flow login failed: {exc}", file=sys.stderr)

    if ambient_auth_allowed and email and password:
        try:
            return _cli.login(base_url, email, password, interactive=sys.stderr.isatty())
        except _cli.TwoFactorRequired as exc:
            if sys.stderr.isatty():
                code = input("2FA code: ").strip()
                return _cli.complete_2fa_login(exc.base_url, exc.email, code, challenge=exc.challenge)
            raise

    raise RuntimeError(
        "No authentication available. Set LIGHTBULB_JWT + LIGHTBULB_TENANT_ID, "
        "or run interactively (device flow), or set LIGHTBULB_EMAIL + LIGHTBULB_PASSWORD."
    )


def _client_from_env(
    *,
    connect_timeout: float | None = None,
    read_timeout: float | None = None,
    hook_security_profile: str | None = None,
    auth_refresh: Any = None,
) -> LightbulbClient:
    base_url = os.getenv("LIGHTBULB_URL", "https://agents.lightbulbpartners.com").rstrip("/")
    auth = _resolve_auth(base_url, hook_security_profile=hook_security_profile)
    from lightbulb.validators import is_local_url
    is_local = is_local_url(base_url)
    timeout_kwargs: dict[str, float] = {}
    if connect_timeout is not None:
        timeout_kwargs["connect_timeout"] = connect_timeout
    if read_timeout is not None:
        timeout_kwargs["read_timeout"] = read_timeout
    return _cli.LightbulbClient(
        base_url,
        auth=auth,
        enforce_https=not is_local,
        auth_refresh=auth_refresh,
        **timeout_kwargs,
    )


def _print_json(value: Any) -> None:
    print(json.dumps(value, indent=2, default=str))


def _cmd_whoami(_: argparse.Namespace) -> int:
    _print_json(_client_from_env().whoami())
    return 0


def _cmd_list_domains(_: argparse.Namespace) -> int:
    _print_json(_client_from_env().list_domains())
    return 0


def _cmd_list_companies(_: argparse.Namespace) -> int:
    _print_json(_client_from_env().list_companies())
    return 0


def _cmd_dispatch(args: argparse.Namespace) -> int:
    client = _client_from_env()
    inputs = json.loads(args.inputs) if args.inputs else None
    result = client.dispatch(
        args.domain,
        action=args.action,
        message=args.message or "",
        objective=args.objective or "",
        inputs=inputs,
        conversation_id=args.conversation_id,
        company_id=args.company_id,
    )
    _print_json(result.raw)
    return 0 if result.success else 2


def _cmd_search_documents(args: argparse.Namespace) -> int:
    result = _client_from_env().search_documents(
        args.query,
        folder_path=args.folder or None,
        top_k=args.top_k,
    )
    _print_json(result.raw)
    return 0


def _cmd_gateway(args: argparse.Namespace) -> int:
    from . import gateway, gateway_codegen

    if args.contract:
        document = json.loads(Path(args.contract).read_text(encoding="utf-8"))
        contract = gateway_codegen.contract_from(document) if isinstance(document, dict) else {}
        if not contract:
            raise RuntimeError(f"{args.contract} holds no project gateway contract")
    else:
        # The key comes only from LIGHTBULB_PROJECT_KEY, never from the command line.
        url = args.url or (gateway.HOSTED_GATEWAY_URL if args.hosted and not os.environ.get("LIGHTBULB_GATEWAY_URL") else None)
        try:
            contract = gateway.ProjectGateway(url=url, mode="live").contract()
        except gateway.GatewayError as error:
            raise RuntimeError(str(error)) from None
        except ValueError as error:
            raise RuntimeError(str(error)) from None
    if args.subcommand == "contract":
        print(json.dumps(contract, indent=2, sort_keys=True))
        return 0
    default_url = gateway.HOSTED_GATEWAY_URL if args.hosted else None
    text = (gateway_codegen.generate_python(contract, embed_runtime=not args.sdk_runtime, default_url=default_url) if args.lang == "py"
            else gateway_codegen.generate_typescript(contract, default_url=default_url))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"Wrote {args.out}")
    else:
        sys.stdout.write(text)
    return 0


def _cmd_approvals_list(_: argparse.Namespace) -> int:
    _print_json(_client_from_env().list_pending_approvals())
    return 0


def _cmd_approvals_get(args: argparse.Namespace) -> int:
    _print_json(_client_from_env().get_approval(args.task_id))
    return 0


def _cmd_approvals_approve(args: argparse.Namespace) -> int:
    _print_json(_client_from_env().approve_task(args.task_id, comments=args.comment or ""))
    return 0


def _cmd_approvals_reject(args: argparse.Namespace) -> int:
    _print_json(_client_from_env().reject_task(args.task_id, comments=args.comment or ""))
    return 0


def _cmd_voice_list(args: argparse.Namespace) -> int:
    _print_json(_client_from_env().list_voice_executions(limit=args.limit))
    return 0


def _cmd_voice_get(args: argparse.Namespace) -> int:
    _print_json(_client_from_env().get_voice_execution(args.execution_id))
    return 0


def _cmd_aoc_list(_: argparse.Namespace) -> int:
    _print_json(_client_from_env().list_aoc_runs())
    return 0


def _cmd_aoc_stop(args: argparse.Namespace) -> int:
    _print_json(_client_from_env().stop_aoc_run(args.run_id))
    return 0


def _cmd_logout(args: argparse.Namespace) -> int:
    base_url = os.getenv("LIGHTBULB_URL", "https://agents.lightbulbpartners.com").rstrip("/")
    _cli.clear_cached_token(base_url)
    print("Cached token cleared.")
    return 0


def _cmd_ping(_: argparse.Namespace) -> int:
    """Lightweight health probe: hits /api/users/me to confirm auth is live."""
    try:
        me = _client_from_env().whoami()
    except Exception as exc:
        print(f"unhealthy: {exc}")
        return 1
    print(f"ok — {me.get('email', '?')} ({me.get('role', '?')})")
    return 0


def _cmd_version(_: argparse.Namespace) -> int:
    print(f"lightbulb-sdk {__version__}")
    return 0


def _take_observed_outcomes(
    path: str | None,
) -> tuple[list[dict[str, Any]] | None, Any | None, list[Any]]:
    if not path:
        runtime_path = os.getenv("LIGHTBULB_RUNTIME_OUTCOMES_FILE", "").strip()
        if not runtime_path:
            return None, None, []
        from lightbulb.runtime_outcomes import JsonlOutcomeRecorder, improvement_outcomes

        recorder = JsonlOutcomeRecorder(runtime_path)
        drained = recorder.drain()
        return improvement_outcomes(drained), recorder, drained
    from lightbulb.workflow_improvement import MAX_OBSERVED_OUTCOME_FILE_BYTES

    source = Path(path)
    try:
        size = source.stat().st_size
        if size > MAX_OBSERVED_OUTCOME_FILE_BYTES:
            raise RuntimeError(
                "observed outcomes file exceeds the finite "
                f"{MAX_OBSERVED_OUTCOME_FILE_BYTES}-byte intake limit"
            )
        payload = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"could not read observed outcomes from {path}: {exc}") from exc
    if isinstance(payload, dict):
        payload = payload.get("outcomes")
    if not isinstance(payload, list):
        raise RuntimeError("observed outcomes must be a JSON array or an object with an outcomes array")
    return [row for row in payload if isinstance(row, dict)], None, []


def _read_observed_outcomes(path: str | None) -> list[dict[str, Any]] | None:
    return _take_observed_outcomes(path)[0]


def _restore_observed_outcomes(recorder: Any | None, outcomes: list[Any]) -> None:
    if recorder is None:
        return
    for outcome in outcomes:
        recorder.record(outcome)


def _cmd_improvement_run(args: argparse.Namespace) -> int:
    from lightbulb.workflow_improvement import run_workflow_improvement_cycle

    observed, recorder, drained = _take_observed_outcomes(args.observed_outcomes)
    try:
        report = run_workflow_improvement_cycle(
            Path(args.output_dir),
            observed_outcomes=observed,
        )
    except Exception:
        _restore_observed_outcomes(recorder, drained)
        raise
    _print_json(report)
    return 0


def _cmd_improvement_watch(args: argparse.Namespace) -> int:
    from lightbulb.workflow_improvement import (
        load_workflow_improvement_status,
        run_continuous_workflow_improvement,
    )

    output_dir = Path(args.output_dir)
    max_iterations = args.max_iterations
    stop_file = Path(args.stop_file) if args.stop_file else output_dir / "STOP"
    server_client = _client_from_env() if args.sync_server else None
    cycle_stats = {"completed": 0, "sync_failures": 0, "last_server_run_id": None}
    runtime_path = os.getenv("LIGHTBULB_RUNTIME_OUTCOMES_FILE", "").strip()
    runtime_recorder = None
    pending_runtime_outcomes: list[Any] = []
    if not args.observed_outcomes and runtime_path:
        from lightbulb.runtime_outcomes import JsonlOutcomeRecorder

        runtime_recorder = JsonlOutcomeRecorder(runtime_path)

    def _provider():
        if args.observed_outcomes:
            return _read_observed_outcomes(args.observed_outcomes)
        from lightbulb.runtime_outcomes import improvement_outcomes

        drained = runtime_recorder.drain() if runtime_recorder is not None else []
        pending_runtime_outcomes[:] = drained
        return improvement_outcomes(drained)

    def _stream(report: dict[str, Any]) -> None:
        pending_runtime_outcomes.clear()
        cycle_stats["completed"] += 1
        if server_client is not None:
            try:
                synced = server_client.sync_workflow_improvement_report(report)
                cycle_stats["last_server_run_id"] = synced.get("run", {}).get("id")
            except Exception as exc:
                cycle_stats["sync_failures"] += 1
                print(f"Workflow improvement server sync failed: {exc}", file=sys.stderr)

    try:
        reports = run_continuous_workflow_improvement(
            output_dir,
            interval_seconds=args.interval_seconds,
            max_iterations=max_iterations,
            max_elapsed_seconds=args.max_elapsed_seconds,
            max_no_progress_runs=args.max_no_progress_runs,
            observed_outcomes_provider=(
                _provider
                if args.observed_outcomes or os.getenv("LIGHTBULB_RUNTIME_OUTCOMES_FILE", "").strip()
                else None
            ),
            stop_file=stop_file,
            on_cycle=_stream,
            retain_reports=False,
        )
    except KeyboardInterrupt:
        _restore_observed_outcomes(runtime_recorder, pending_runtime_outcomes)
        print("Workflow improvement supervisor stopped.", file=sys.stderr)
        return 130
    except Exception:
        _restore_observed_outcomes(runtime_recorder, pending_runtime_outcomes)
        raise
    local_status = load_workflow_improvement_status(output_dir)
    supervisor = local_status.get("state", {}).get("supervisor", {})
    stop_reason = supervisor.get("stop_reason") if isinstance(supervisor, dict) else None
    if not stop_reason:
        stop_reason = "stop_file" if stop_file.exists() else "max_iterations"
    _print_json(
        {
            "status": "completed" if stop_reason == "max_iterations" else "stopped",
            "stop_reason": stop_reason,
            "cycles_completed": cycle_stats["completed"] or len(reports),
            "output_dir": str(output_dir.resolve()),
            "stop_file": str(stop_file.resolve()),
            "server_sync_enabled": server_client is not None,
            "server_sync_failures": cycle_stats["sync_failures"],
            "last_server_run_id": cycle_stats["last_server_run_id"],
            "automatic_code_mutation": False,
            "human_approval_required": True,
            "supervisor_budget": local_status.get("safety", {}).get(
                "finite_supervisor_budget"
            ),
        }
    )
    return 2 if cycle_stats["sync_failures"] else 0


def _cmd_improvement_status(args: argparse.Namespace) -> int:
    from lightbulb.workflow_improvement import load_workflow_improvement_status

    _print_json(load_workflow_improvement_status(Path(args.output_dir)))
    return 0


def _cmd_improvement_queue(args: argparse.Namespace) -> int:
    from lightbulb.workflow_improvement import list_workflow_improvement_packets

    _print_json(
        list_workflow_improvement_packets(
            Path(args.output_dir),
            status=args.status or None,
        )
    )
    return 0


def _json_object_argument(value: str | None, label: str) -> dict[str, Any]:
    if not value:
        return {}
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{label} must be valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError(f"{label} must be a JSON object")
    return parsed


def _cmd_improvement_sync(args: argparse.Namespace) -> int:
    path = Path(args.output_dir) / "latest.json"
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"could not read {path}: {exc}") from exc
    _print_json(_client_from_env().sync_workflow_improvement_report(report))
    return 0


def _cmd_improvement_server_status(_: argparse.Namespace) -> int:
    _print_json(_client_from_env().get_server_workflow_improvement_status())
    return 0


def _cmd_improvement_server_queue(args: argparse.Namespace) -> int:
    _print_json(_client_from_env().list_server_workflow_improvement_packets(
        status=args.status or None, limit=args.limit))
    return 0


def _cmd_improvement_decide(args: argparse.Namespace) -> int:
    _print_json(_client_from_env().decide_workflow_improvement_packet(
        args.packet_id,
        approval_scope=args.approval_scope,
        decision=args.decision,
        rationale=args.rationale or "",
        evidence=_json_object_argument(args.evidence, "evidence"),
    ))
    return 0


def _cmd_improvement_audit(args: argparse.Namespace) -> int:
    _print_json(_client_from_env().get_workflow_improvement_audit(args.packet_id))
    return 0


def _cmd_improvement_deliver(args: argparse.Namespace) -> int:
    _print_json(_client_from_env().start_workflow_improvement_delivery(
        args.packet_id,
        environment=args.environment,
        repository_ref=args.repository_ref or None,
        base_branch=args.base_branch,
    ))
    return 0


def _cmd_improvement_delivery_event(args: argparse.Namespace) -> int:
    _print_json(_client_from_env().record_workflow_improvement_delivery_event(
        args.delivery_id,
        args.event_type,
        rationale=args.rationale or "",
        evidence=_json_object_argument(args.evidence, "evidence"),
    ))
    return 0


def _cmd_improvement_delivery_status(args: argparse.Namespace) -> int:
    _print_json(_client_from_env().get_workflow_improvement_delivery(args.delivery_id))
    return 0


def _cmd_connector_conformance(args: argparse.Namespace) -> int:
    if args.live:
        report = _client_from_env().run_connector_conformance(check_live_schemas=True)
    else:
        from lightbulb.connector_conformance import run_connector_conformance

        report = run_connector_conformance().to_dict()
    _print_json(report)
    return 0 if report.get("passed") else 2


def _cmd_setup(args: argparse.Namespace) -> int:
    """Interactive setup wizard."""
    target = setup_module.ToolTarget(args.target) if args.target else None
    write: Optional[bool]
    if args.yes:
        write = True
    elif args.no_write:
        write = False
    else:
        write = None  # ask interactively
    base_url = args.url or os.getenv("LIGHTBULB_URL") or None
    return setup_module.run_setup(
        base_url=base_url,
        target=target,
        write=write,
        skip_login=args.skip_login,
        context_company_ref=(
            args.context_company_ref
            or os.getenv("LIGHTBULB_CONTEXT_COMPANY_REF")
            or None
        ),
        context_project_ref=(
            args.context_project_ref
            or os.getenv("LIGHTBULB_CONTEXT_PROJECT_REF")
            or None
        ),
        mcp_profile=args.mcp_profile,
    )


def _cmd_status(_: argparse.Namespace) -> int:
    base_url = os.getenv("LIGHTBULB_URL", setup_module.DEFAULT_BASE_URL).rstrip("/")
    print(setup_module.render_status_report(base_url))
    return 0


def _load_mcp_main():
    """Import MCP entrypoint (test seam — patch this symbol)."""
    from lightbulb.mcp_server import main as mcp_main

    return mcp_main


def _cmd_mcp_run(_: argparse.Namespace) -> int:
    """Run the MCP server over stdio (alias for `python -m lightbulb.mcp_server`)."""
    _load_mcp_main()()
    return 0


def _cmd_connect_assistant(args: argparse.Namespace) -> int:
    """Connect Claude Code and/or Codex to Lightbulb with one click in the browser (no codes to type).

    Opens Lightbulb's Connect page, receives a single-use PKCE-bound code on 127.0.0.1, keeps the rotating
    grant in the OS credential store and writes the MCP entries (engine URL, profile, CA file; never a secret).
    ``--device`` keeps the code-based device flow for machines without a browser. ``--json`` prints one JSON
    event per line (``authorize``, ``connected``, ``error``) for the desktop app.
    """
    from lightbulb import assistant_connect

    base_url = (args.url or os.getenv("LIGHTBULB_URL") or "https://agents.lightbulbpartners.com").rstrip("/")
    clients = assistant_connect.expand_clients(args.client)

    def emit(event: dict[str, Any]) -> None:
        if args.json:
            print(json.dumps(event), flush=True)

    try:
        ca_path = assistant_connect.resolve_engine_ca(base_url, args.ca_file, args.install_root)
        verify = assistant_connect.tls_verify(ca_path)
        if args.device:
            if ca_path is not None:
                os.environ["SSL_CERT_FILE"] = str(ca_path)
            for client in clients:
                auth, expires_in = _cli.device_login(base_url, client_id=client, open_browser=not args.no_browser)
                _cli.save_cached_token(base_url, auth, expires_in=expires_in)
        else:
            # One hand-off for one assistant or for both ("all"): one Connect click, one confirmation.
            def opener(url: str) -> None:
                words, port = assistant_connect.confirmation_for_url(url)
                if args.json:
                    emit({"event": "authorize", "client": args.client, "url": url, "words": words, "port": port})
                else:
                    print(f"Open this address to connect: {url}", file=sys.stderr)
                    print(f"Lightbulb will show \u201c{words}\u201d (port {port}). Click Connect only if it matches.",
                          file=sys.stderr)
            assistant_connect.loopback_connect(base_url, args.client, verify=verify,
                                               open_url=opener if args.no_browser else None, timeout=args.timeout)
        for client in clients:
            written: list[str] = []
            if not args.no_config:
                written = [str(p) for p in assistant_connect.configure_assistant(
                    client, base_url, ca_path=ca_path, mcp_profile=args.mcp_profile,
                    project_dir=Path(args.project_dir) if args.project_dir else None)]
            emit({"event": "connected", "client": client, "configs": written,
                  "caFile": str(ca_path) if ca_path else None})
            if not args.json:
                print(f"✓ {assistant_connect.client_label(client)} is connected to Lightbulb.")
                for path in written:
                    print(f"  updated {path}")
        if not args.json:
            print("Restart Claude Code / Codex to pick up the connection.")
        return 0
    except (assistant_connect.AssistantConnectError, RuntimeError, OSError) as exc:
        emit({"event": "error", "message": str(exc)})
        if not args.json:
            print(f"error: {exc}", file=sys.stderr)
        return 1


# ── 0.6.2: connector hookup + tool surface introspection ──────────────


def _cmd_connect(args: argparse.Namespace) -> int:
    """Open the platform's OAuth flow for ``<provider>`` in the user's browser.

    Best-effort UX without a server-side `return_to=cli` redirect: we open the
    browser, the user completes login on the platform UI, and the user runs
    ``lightbulb connect --check <provider>`` (or ``lightbulb status``) to
    verify the connection landed.
    """
    base_url = os.getenv("LIGHTBULB_URL", "https://agents.lightbulbpartners.com").rstrip("/")
    provider = args.provider.strip().lower()

    if args.check:
        # Verify mode — list connected integrations and check if the provider
        # is in there. No browser open. Useful as the post-auth confirmation
        # step until the platform supports `return_to=cli`.
        client = _client_from_env()
        integrations = client.list_connected_integrations()
        match = next(
            (i for i in integrations if str(i.get("provider", "")).lower() == provider
             or str(i.get("name", "")).lower() == provider),
            None,
        )
        if match:
            status = match.get("status") or match.get("connectionStatus") or "connected"
            print(f"✓ {provider} is connected (status: {status}).")
            return 0
        print(f"✗ {provider} is not connected. Run `lightbulb connect {provider}` and complete the browser flow.")
        return 1

    # Validate provider against the known catalog before opening anything.
    try:
        client = _client_from_env()
        catalog = client.list_connectors()
    except Exception as exc:
        print(f"Could not fetch connector catalog: {exc}", file=sys.stderr)
        return 2

    known_providers = {str(c.get("provider", "")).lower() or str(c.get("name", "")).lower() for c in catalog}
    known_providers.discard("")
    if provider not in known_providers:
        print(f"Unknown provider {provider!r}.", file=sys.stderr)
        if known_providers:
            print(f"Available: {', '.join(sorted(known_providers))}", file=sys.stderr)
        return 2

    auth_url = f"{base_url}/api/oauth/authorize/{provider}"
    print(f"Opening browser to: {auth_url}")
    print("After completing login on the platform page, run:")
    print(f"  lightbulb connect --check {provider}")
    print("…to verify the connection landed.")

    try:
        from lightbulb.auth import _validate_redirect_url
        safe = _validate_redirect_url(auth_url, base_url)
        import webbrowser
        webbrowser.open(safe)
    except Exception as exc:
        print(f"Could not open browser ({exc}). Visit the URL above manually.", file=sys.stderr)
    return 0


def _cmd_tools(args: argparse.Namespace) -> int:
    """List tools currently exposed by the local MCP server (with namespace filter awareness).

    Helpful for customers diagnosing what's actually callable — particularly
    when ``LIGHTBULB_MCP_NAMESPACES`` is set or when the platform hasn't yet
    finished provisioning the full connector tool catalog.
    """
    # We don't actually boot the FastMCP server here — we just read what would
    # be registered by importing mcp_server in the same Python process and
    # reflecting on its registry.
    os.environ.setdefault("LIGHTBULB_API_KEY", "x")  # bypass auth-warning print
    os.environ.setdefault("LIGHTBULB_TENANT_ID", "00000000-0000-0000-0000-000000000000")
    os.environ.setdefault("LIGHTBULB_USER_ID", "00000000-0000-0000-0000-000000000001")
    import lightbulb.mcp_server as ms  # noqa: E402

    tools = sorted(ms.mcp._tool_manager._tools.keys())
    filt = (args.filter or "").lower().strip()
    if filt:
        tools = [t for t in tools if filt in t.lower()]

    if args.count_only:
        print(len(tools))
        return 0

    # Bucket by prefix for readability — same logic as the deep-research dump.
    from collections import defaultdict
    buckets: dict[str, list[str]] = defaultdict(list)
    for t in tools:
        prefix = t.split("_", 1)[0]
        buckets[prefix].append(t)
    for prefix in sorted(buckets):
        names = buckets[prefix]
        if len(names) > 1:
            print(f"━━━ {prefix} ({len(names)}) ━━━")
            for n in names:
                print(f"  {n}")
        else:
            print(f"{names[0]}")
    print()
    print(f"Total: {len(tools)} tools.")
    if os.getenv("LIGHTBULB_MCP_PROFILE"):
        print(f"Profile active: LIGHTBULB_MCP_PROFILE={os.getenv('LIGHTBULB_MCP_PROFILE')}")
    if os.getenv("LIGHTBULB_MCP_NAMESPACES"):
        print(f"Filter active: LIGHTBULB_MCP_NAMESPACES={os.getenv('LIGHTBULB_MCP_NAMESPACES')}")
    return 0


def _coding_agent_auth_refresh(base_url: str) -> Any:
    """For after Lightbulb refused a token: that cached one is dead, so sign in again or stop."""

    def refresh() -> AuthStrategy:
        _cli.clear_cached_token(base_url)
        return _resolve_auth(base_url)

    return refresh


def _cmd_coding_agent(args: argparse.Namespace) -> int:
    """Run the local runner for the user's own Codex or Claude Code."""
    from lightbulb.native_coding_cli import run

    if args.url:
        os.environ["LIGHTBULB_URL"] = args.url.rstrip("/")
    base_url = os.getenv("LIGHTBULB_URL", "https://agents.lightbulbpartners.com").rstrip("/")
    from lightbulb.coding_relay import is_hosted_relay

    if getattr(args, "supervised", False):
        return _supervised_coding_agent(args, base_url)
    if is_hosted_relay(base_url):
        # Lightbulb runs on another computer: reach it through the hosted relay's coding channel, signed in with a code.
        return run(args, server_url=base_url, client_factory=_coding_relay_client_factory(base_url, getattr(args, "label", None)))
    return run(
        args,
        server_url=base_url,
        client_factory=lambda: _client_from_env(auth_refresh=_coding_agent_auth_refresh(base_url)),
    )


def _coding_relay_client_factory(base_url: str, label: str | None, channel: Any = None) -> Any:
    def factory() -> Any:
        import platform

        from lightbulb.coding_relay import RelayCodingClient, RelayIdentity
        from lightbulb.native_coding_runner import DeviceStore, default_home

        store = DeviceStore(default_home(), base_url)
        name = (label or f"Coding agents on {platform.node() or 'this device'}")[:120]
        identity = RelayIdentity(store.root, base_url)
        if channel is None:
            client = RelayCodingClient(base_url, identity, label=name)
        else:
            client = RelayCodingClient(base_url, identity, label=name, interactive=False, confirm=channel.confirm,
                                       sign_in=_supervised_relay_sign_in(base_url, identity, name, channel))
        client.ensure_signed_in()
        return client

    return factory


def _supervised_relay_sign_in(base_url: str, identity: Any, label: str, channel: Any) -> Any:
    from lightbulb.coding_relay import device_sign_in
    from lightbulb.native_coding_supervised import SignInRequired

    def sign_in() -> Any:
        if not channel.sign_in_allowed:
            raise SignInRequired("Sign in from the Lightbulb app.")
        return device_sign_in(base_url, identity.key(), label,
                              on_code=lambda code: channel.emit("sign_in", mode="relay", **code))

    return sign_in


def _supervised_coding_agent(args: argparse.Namespace, base_url: str) -> int:
    """The runner as the desktop app runs it: JSON lines on stdout, sign-in only from the app (see native_coding_supervised)."""
    from lightbulb.coding_relay import RelayIdentity, is_hosted_relay
    from lightbulb.native_coding_cli import run
    from lightbulb.native_coding_runner import DeviceStore, default_home
    from lightbulb.native_coding_supervised import (
        EXIT_FAILED, EXIT_NOT_READY, EXIT_SIGN_IN, NotReady, SignInRequired, SupervisorChannel,
    )

    channel = SupervisorChannel()
    # Only `connect` signs in, and only while the app is there to show the code. A background start never does.
    channel.sign_in_allowed = args.coding_agent_command == "connect"
    try:
        if is_hosted_relay(base_url):
            def signed_in() -> bool:
                return RelayIdentity(DeviceStore(default_home(), base_url).root, base_url).approval() is not None

            factory = _coding_relay_client_factory(base_url, getattr(args, "label", None), channel)
        else:
            if args.coding_agent_command in {"start", "connect", "disconnect"}:
                _supervised_engine_ca(base_url, getattr(args, "install_root", None))

            def signed_in() -> bool:
                return _cli.load_cached_token(base_url) is not None

            factory = _supervised_local_client_factory(base_url, channel)
        return run(args, server_url=base_url, client_factory=factory, channel=channel, signed_in=signed_in)
    except SignInRequired as error:
        channel.state("needs_sign_in", message=str(error)[:300])
        return EXIT_SIGN_IN
    except NotReady as error:
        channel.state("not_ready", message=str(error)[:1000])
        return EXIT_NOT_READY
    except KeyboardInterrupt:
        channel.state("stopped")
        return 0
    except Exception as error:  # noqa: BLE001 - the app restarts a failed runner; the reason is kept short
        message = str(error) if isinstance(error, RuntimeError) else type(error).__name__
        channel.state("failed", message=message[:300])
        return EXIT_FAILED


def _supervised_engine_ca(base_url: str, install_root: str | None) -> None:
    """This computer's Lightbulb uses its own certificate authority: find it before any call, as connect-assistant does."""
    from lightbulb import assistant_connect
    from lightbulb.native_coding_supervised import NotReady

    try:
        ca_path = assistant_connect.resolve_engine_ca(base_url, None, install_root)
    except assistant_connect.AssistantConnectError as error:
        raise NotReady(str(error)) from error
    if ca_path is not None:
        os.environ["SSL_CERT_FILE"] = str(ca_path)


def _supervised_local_client_factory(base_url: str, channel: Any) -> Any:
    def factory() -> Any:
        from lightbulb.native_coding_supervised import SignInRequired
        from lightbulb.validators import is_local_url

        auth = _cli.load_cached_token(base_url)
        if auth is None:
            if not channel.sign_in_allowed:
                raise SignInRequired("Sign in from the Lightbulb app.")
            auth, expires_in = _cli.device_login(
                base_url, client_id="lightbulb-cli", open_browser=False,
                on_code=lambda code: channel.emit("sign_in", mode="local", **code),
            )
            _cli.save_cached_token(base_url, auth, expires_in=expires_in)

        def refresh() -> None:
            # Unattended: forget the refused sign-in and stop. The app asks the person to sign in again.
            _cli.clear_cached_token(base_url)
            return None

        return _cli.LightbulbClient(base_url, auth=auth, enforce_https=not is_local_url(base_url), auth_refresh=refresh)

    return factory


def _cmd_context_hook(args: argparse.Namespace) -> int:
    """Run one fail-open host lifecycle event from JSON on stdin."""
    from lightbulb.context_hook import (
        HOOK_CONNECT_TIMEOUT_SECONDS,
        HOOK_READ_TIMEOUT_SECONDS,
        detect_hook_host,
        run_hook_command,
    )

    if args.url:
        os.environ["LIGHTBULB_URL"] = args.url.rstrip("/")
    hook_security_profile = (
        str(getattr(args, "security_profile", None) or "").strip().lower() or None
    )
    if hook_security_profile == _SOVEREIGN_SECURITY_PROFILE:
        os.environ["LIGHTBULB_LOCAL_RUNTIME_SECURITY_PROFILE"] = (
            _SOVEREIGN_SECURITY_PROFILE
        )

    company_ref = (
        getattr(args, "company_ref", None)
        or os.getenv("LIGHTBULB_CONTEXT_COMPANY_REF")
        or None
    )
    project_ref = (
        getattr(args, "project_ref", None)
        or os.getenv("LIGHTBULB_CONTEXT_PROJECT_REF")
        or None
    )
    project_configured = bool(company_ref or project_ref)

    def context_client() -> LightbulbClient:
        client_kwargs: dict[str, Any] = {
            "connect_timeout": HOOK_CONNECT_TIMEOUT_SECONDS,
            "read_timeout": HOOK_READ_TIMEOUT_SECONDS,
        }
        if hook_security_profile is not None:
            client_kwargs["hook_security_profile"] = hook_security_profile
        client = _client_from_env(**client_kwargs)
        # Continuum is personal for tenant/admin accounts unless the hook is
        # explicitly pinned. Never inherit a mutable MCP select_company value
        # from a different process.
        if not project_configured:
            client.context_company_id = (
                os.getenv("LIGHTBULB_CONTEXT_COMPANY_ID", "").strip() or None
            )
        return client

    return run_hook_command(
        client_factory=context_client,
        host=args.host or detect_hook_host(),
        token_budget=args.token_budget,
        company_ref=company_ref,
        project_ref=project_ref,
    )


def _coding_tasks_at_once(value: str) -> str:
    """``auto``, or a number from 1 to 32. Kept as text: the runner reads it."""
    text = str(value).strip().lower()
    if text == "auto":
        return text
    if not text.isdigit() or not 1 <= int(text) <= 32:
        raise argparse.ArgumentTypeError("use auto, or a number from 1 to 32")
    return str(int(text))


def _add_coding_agent_arguments(parser: argparse.ArgumentParser) -> None:
    # Declared here so the top-level help does not import the drivers.
    sub = parser.add_subparsers(dest="coding_agent_command", required=True)
    harnesses = ["claude_code", "codex"]
    start = sub.add_parser("start", help="Connect if needed, then run approved Project work on this device")
    connect = sub.add_parser("connect", help="Sign in and register this device's coding agents, then exit")
    status = sub.add_parser("status", help="Show what is connected on this device")
    disconnect = sub.add_parser("disconnect", help="Remove this device's connections from Lightbulb")
    for command in (start, connect, status, disconnect):
        command.add_argument("--url", help="Your Lightbulb address (default: LIGHTBULB_URL). Leave both unset to reach Lightbulb on another computer through Lightbulb's hosted relay")
        command.add_argument(
            "--supervised", action="store_true",
            help="For the Lightbulb desktop app: JSON lines on stdout, confirmation on stdin, and no sign-in from `start`",
        )
    for command in (start, connect):
        command.add_argument("--install-root", help="This computer's Lightbulb install folder, whose certificate verifies --url (supervised)")
    status.add_argument("--json", action="store_true", help="Machine-readable, from this device only: no sign-in and no network")
    for command in (start, connect):
        command.add_argument("--harness", action="append", choices=harnesses, help="Only this coding agent (repeatable)")
        command.add_argument("--label", help="The name Lightbulb shows for this connection")
    start.add_argument(
        "--repo",
        action="append",
        default=[],
        metavar="OWNER/REPO=PATH",
        help="Clone this repository from a local copy instead of its remote (repeatable)",
    )
    start.add_argument("--poll-seconds", type=float, default=10.0, help=argparse.SUPPRESS)
    default_tasks = os.environ.get("LIGHTBULB_CODING_AGENT_MAX_TASKS", "").strip() or "auto"
    try:
        default_tasks = _coding_tasks_at_once(default_tasks)
    except argparse.ArgumentTypeError:
        default_tasks = "auto"
    start.add_argument(
        "--max-active", type=_coding_tasks_at_once, default=default_tasks, metavar="auto|N",
        help="Coding tasks at once on this device: auto (default; as many as free memory, CPU and disk allow, up to 20) "
             "or a number from 1 to 32 (still only as many as fit)",
    )
    start.add_argument("--once", action="store_true", help="Do one pass and exit")


def build_parser(*, company_subcommands: bool = True) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="lightbulb", description="Lightbulb Partners Agents CLI")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser(
        "setup",
        help="Interactive setup — auth, MCP wiring, and supported host context hooks",
    )
    p.add_argument("--target", choices=[t.value for t in setup_module.ToolTarget],
                   help="Skip the menu and configure this tool directly")
    p.add_argument("--url", help="Platform URL (default: prompt)")
    p.add_argument("--yes", "-y", action="store_true", help="Write config without confirmation")
    p.add_argument("--no-write", action="store_true", help="Print snippet only, do not write")
    p.add_argument("--skip-login", action="store_true", help="Skip the device-flow login step")
    p.add_argument(
        "--mcp-profile",
        choices=["adaptive", "backbone", "discovery", "sovereign"],
        default=os.getenv("LIGHTBULB_MCP_PROFILE", setup_module.DEFAULT_MCP_PROFILE),
        help="Install a bounded MCP tool profile (use sovereign for Local deployments)",
    )
    p.add_argument(
        "--context-company-ref",
        help="Public company ref for project-scoped Codex/Claude context hooks",
    )
    p.add_argument(
        "--context-project-ref",
        help="Public hosted project ref for project-scoped Codex/Claude context hooks",
    )
    p.set_defaults(func=_cmd_setup)

    sub.add_parser("status", help="Show what's configured (default when no command given)").set_defaults(func=_cmd_status)
    sub.add_parser("mcp", help="Run the MCP server over stdio").set_defaults(func=_cmd_mcp_run)

    p = sub.add_parser(
        "connect-assistant",
        help="Connect Claude Code and/or Codex to Lightbulb with one click (no codes to type)",
    )
    p.add_argument("client", choices=["claude-code", "codex", "all"])
    p.add_argument("--url", help="Lightbulb address (default: $LIGHTBULB_URL)")
    p.add_argument("--ca-file", help="Certificate authority for a local engine (default: found automatically)")
    p.add_argument("--install-root", help="Lightbulb install folder; pins its tls/ca.pem (default: $LIGHTBULB_INSTALL_ROOT)")
    p.add_argument("--device", action="store_true", help="Use the device code flow (machines without a browser)")
    p.add_argument("--no-browser", action="store_true", help="Print the Connect address instead of opening it")
    p.add_argument("--json", action="store_true", help="One JSON event per line (for the desktop app)")
    p.add_argument("--no-config", action="store_true", help="Save the connection without writing MCP config")
    p.add_argument("--project-dir", help="Also write this project's .mcp.json (Claude Code)")
    p.add_argument("--mcp-profile", choices=["adaptive", "backbone", "discovery", "sovereign"],
                   help="MCP tool profile (default: sovereign for a local engine)")
    p.add_argument("--timeout", type=float, default=300.0, help=argparse.SUPPRESS)
    p.set_defaults(func=_cmd_connect_assistant)
    sub.add_parser("version", help="Print the installed lightbulb-sdk package version").set_defaults(func=_cmd_version)

    from lightbulb.company_cli import add_company_parser

    add_company_parser(
        sub, client_factory=_client_from_env, subcommands=company_subcommands
    )

    p = sub.add_parser(
        "coding-agent",
        help="Connect your own Codex or Claude Code and run approved Project work on this device",
    )
    _add_coding_agent_arguments(p)
    p.set_defaults(func=_cmd_coding_agent)

    p = sub.add_parser(
        "context-hook",
        help="Process one Codex/Claude lifecycle hook event from JSON on stdin",
    )
    p.add_argument(
        "--host",
        choices=["codex", "claude_code"],
        help="The host running this hook (default: detected from its environment)",
    )
    p.add_argument("--url", help="Lightbulb API URL used by this hook invocation")
    p.add_argument("--token-budget", type=int, default=2_000)
    p.add_argument(
        "--security-profile",
        choices=[_SOVEREIGN_SECURITY_PROFILE],
        help="Activate the fail-closed Sovereign Local hook authentication policy",
    )
    p.add_argument(
        "--company-ref",
        help="Configured public company ref (must be paired with --project-ref)",
    )
    p.add_argument(
        "--project-ref",
        help="Configured public hosted project ref (must be paired with --company-ref)",
    )
    p.set_defaults(func=_cmd_context_hook)

    sub.add_parser("whoami", help="Show your identity").set_defaults(func=_cmd_whoami)
    sub.add_parser("ping", help="Auth health check").set_defaults(func=_cmd_ping)
    sub.add_parser("logout", help="Clear cached device-flow token").set_defaults(func=_cmd_logout)
    sub.add_parser("list-domains", help="List all domain agents").set_defaults(func=_cmd_list_domains)
    sub.add_parser("list-companies", help="List companies in tenant").set_defaults(func=_cmd_list_companies)

    p = sub.add_parser("dispatch", help="Dispatch to a domain agent")
    p.add_argument("domain")
    p.add_argument("--action", default="chat")
    p.add_argument("--message", "-m", default="")
    p.add_argument("--objective", default="")
    p.add_argument("--inputs", help="JSON object of structured inputs")
    p.add_argument("--conversation-id")
    p.add_argument("--company-id")
    p.set_defaults(func=_cmd_dispatch)

    p = sub.add_parser("search-documents", help="Semantic document search")
    p.add_argument("query")
    p.add_argument("--folder")
    p.add_argument("--top-k", type=int, default=10)
    p.set_defaults(func=_cmd_search_documents)

    gw = sub.add_parser("gateway", help="Your project's connector gateway: contract and typed clients")
    gw_sub = gw.add_subparsers(dest="subcommand", required=True)
    for name, helptext in (("contract", "Print the gateway contract for a project key"),
                           ("codegen", "Write typed Python or TypeScript clients for the contract")):
        command = gw_sub.add_parser(name, help=helptext)
        command.add_argument("--url", help="Your Lightbulb address (default: LIGHTBULB_GATEWAY_URL)")
        command.add_argument("--contract", help="Read the contract (or a work packet holding one) from this file instead")
        command.add_argument("--hosted", action="store_true",
                             help="Use Lightbulb's hosted service (" + "https://agents.lightbulbpartners.com" + ") for an app deployed "
                                  "elsewhere: needs a live key allowed from deployed apps, and the Lightbulb computer to be on"
                                  + (". Generated clients call it when LIGHTBULB_GATEWAY_URL is not set" if name == "codegen" else ""))
        if name == "codegen":
            command.add_argument("--lang", choices=["py", "ts"], required=True)
            command.add_argument("--out", help="Write here instead of printing")
            command.add_argument("--sdk-runtime", action="store_true",
                                 help="Python: import lightbulb.gateway instead of embedding it")
        command.set_defaults(func=_cmd_gateway)

    appr = sub.add_parser("approvals", help="HITL approval ops")
    appr_sub = appr.add_subparsers(dest="subcommand", required=True)
    appr_sub.add_parser("list").set_defaults(func=_cmd_approvals_list)
    g = appr_sub.add_parser("get")
    g.add_argument("task_id")
    g.set_defaults(func=_cmd_approvals_get)
    a = appr_sub.add_parser("approve")
    a.add_argument("task_id")
    a.add_argument("--comment", "-c", default="")
    a.set_defaults(func=_cmd_approvals_approve)
    r = appr_sub.add_parser("reject")
    r.add_argument("task_id")
    r.add_argument("--comment", "-c", default="")
    r.set_defaults(func=_cmd_approvals_reject)

    voice = sub.add_parser("voice", help="Voice/phone ops")
    voice_sub = voice.add_subparsers(dest="subcommand", required=True)
    vl = voice_sub.add_parser("list")
    vl.add_argument("--limit", type=int, default=20)
    vl.set_defaults(func=_cmd_voice_list)
    vg = voice_sub.add_parser("get")
    vg.add_argument("execution_id")
    vg.set_defaults(func=_cmd_voice_get)

    aoc = sub.add_parser("aoc", help="AutoCompany cognitive-loop ops")
    aoc_sub = aoc.add_subparsers(dest="subcommand", required=True)
    aoc_sub.add_parser("list").set_defaults(func=_cmd_aoc_list)
    s = aoc_sub.add_parser("stop")
    s.add_argument("run_id")
    s.set_defaults(func=_cmd_aoc_stop)

    # 0.6.2 — connect a connector (best-effort browser-based OAuth).
    p = sub.add_parser("connect", help="Open the platform's OAuth flow for a connector (Slack, HubSpot, Notion, …)")
    p.add_argument("provider", help="Connector name, e.g. slack / hubspot / notion / gmail / github")
    p.add_argument("--check", action="store_true",
                   help="Skip browser; just verify whether <provider> is already connected")
    p.set_defaults(func=_cmd_connect)

    # 0.6.2 — diagnose the local tool surface (namespace filter, catalog status, etc).
    p = sub.add_parser("tools", help="List MCP tools currently exposed by this install")
    p.add_argument("--filter", help="Substring filter on tool names")
    p.add_argument("--count-only", action="store_true", help="Print count only")
    p.set_defaults(func=_cmd_tools)

    p = sub.add_parser(
        "connector-conformance",
        help="Verify primitive connector contracts and optional hosted schema drift",
    )
    p.add_argument(
        "--live",
        action="store_true",
        help="Compare with authenticated hosted Tool schemas without invoking vendors",
    )
    p.set_defaults(func=_cmd_connector_conformance)

    improve = sub.add_parser(
        "improve-workflows",
        help="Evaluate business primitives continuously and prepare approval-gated SDK work packets",
    )
    improve_sub = improve.add_subparsers(dest="improvement_command", required=True)

    p = improve_sub.add_parser("run", help="Run one proposal-only improvement cycle")
    p.add_argument("--output-dir", default=str(Path(".lightbulb") / "workflow-improvement"))
    p.add_argument("--observed-outcomes", help="JSON file with sanitized runtime outcome summaries")
    p.set_defaults(func=_cmd_improvement_run)

    p = improve_sub.add_parser("watch", help="Run a finite supervisor until a budget or STOP ends it")
    p.add_argument("--output-dir", default=str(Path(".lightbulb") / "workflow-improvement"))
    p.add_argument("--observed-outcomes", help="JSON file re-read before each cycle")
    p.add_argument("--interval-seconds", type=float, default=900)
    p.add_argument(
        "--max-iterations",
        type=int,
        default=96,
        help="Finite cycle limit (default: 96; unbounded mode is not supported)",
    )
    p.add_argument(
        "--max-elapsed-seconds",
        type=int,
        default=86_400,
        help="Finite wall-time limit (default: 86400)",
    )
    p.add_argument(
        "--max-no-progress-runs",
        type=int,
        default=2,
        help="Stop after this many stable no-progress cycles (default: 2)",
    )
    p.add_argument("--stop-file", help="Create this file to request a clean stop")
    p.add_argument("--sync-server", action="store_true", help="Persist every cycle to the authenticated scoped ledger")
    p.set_defaults(func=_cmd_improvement_watch)

    p = improve_sub.add_parser("status", help="Read the latest local improvement-loop state")
    p.add_argument("--output-dir", default=str(Path(".lightbulb") / "workflow-improvement"))
    p.set_defaults(func=_cmd_improvement_status)

    p = improve_sub.add_parser("queue", help="List proposal or approved SDK work packets")
    p.add_argument("--output-dir", default=str(Path(".lightbulb") / "workflow-improvement"))
    p.add_argument("--status", choices=["proposed", "approved", "rejected", "completed"])
    p.set_defaults(func=_cmd_improvement_queue)

    p = improve_sub.add_parser("sync", help="Sync latest local evidence to the authenticated scoped ledger")
    p.add_argument("--output-dir", default=str(Path(".lightbulb") / "workflow-improvement"))
    p.set_defaults(func=_cmd_improvement_sync)

    improve_sub.add_parser("server-status", help="Read durable scoped improvement status").set_defaults(
        func=_cmd_improvement_server_status)

    p = improve_sub.add_parser("server-queue", help="List durable scoped improvement packets")
    p.add_argument("--status")
    p.add_argument("--limit", type=int, default=50)
    p.set_defaults(func=_cmd_improvement_server_queue)

    p = improve_sub.add_parser("decide", help="Record one immutable approval decision")
    p.add_argument("packet_id")
    p.add_argument("approval_scope", choices=["implementation", "publish", "deploy"])
    p.add_argument("decision", choices=["approved", "rejected"])
    p.add_argument("--rationale")
    p.add_argument("--evidence", default="{}", help="Sanitized JSON evidence object")
    p.set_defaults(func=_cmd_improvement_decide)

    p = improve_sub.add_parser("audit", help="Read a packet's immutable audit trail")
    p.add_argument("packet_id")
    p.set_defaults(func=_cmd_improvement_audit)

    p = improve_sub.add_parser("deliver", help="Start approved isolated branch and staging delivery")
    p.add_argument("packet_id")
    p.add_argument("--environment", required=True, help="staging, staging-*, or disposable-*")
    p.add_argument("--repository-ref")
    p.add_argument("--base-branch", default="main")
    p.set_defaults(func=_cmd_improvement_deliver)

    p = improve_sub.add_parser("delivery-event", help="Record branch, PR, CI, staging, canary, or rollback evidence")
    p.add_argument("delivery_id")
    p.add_argument("event_type", choices=[
        "branch_created", "implementation_completed", "pull_request_opened", "ci_passed", "ci_failed",
        "staging_deployed", "canary_started", "canary_evaluated",
        "rollback_completed", "staging_cleaned",
    ])
    p.add_argument("--rationale")
    p.add_argument("--evidence", default="{}", help="Sanitized JSON evidence object")
    p.set_defaults(func=_cmd_improvement_delivery_event)

    p = improve_sub.add_parser("delivery-status", help="Read one delivery state")
    p.add_argument("delivery_id")
    p.set_defaults(func=_cmd_improvement_delivery_status)

    return parser


def _names_company_command(arguments: Sequence[str]) -> bool:
    """Whether argparse dispatches these arguments to ``lightbulb company``.

    The top-level parser takes only -h/--help, so the command is the first positional argument: the first
    token that is ``-`` or does not start with ``-``, or the first one after ``--``.
    """
    after_separator = False
    for token in arguments:
        if after_separator or token == "-" or not token.startswith("-"):
            return token == "company"
        after_separator = token == "--"
    return False


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else list(argv)
    # Every other command, and the top-level help, only need the company entry itself.
    parser = build_parser(company_subcommands=_names_company_command(arguments))
    args = parser.parse_args(arguments)
    # No subcommand → run `status` so a bare `lightbulb` is useful.
    if not getattr(args, "command", None):
        args.func = _cmd_status
    try:
        return args.func(args)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

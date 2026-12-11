"""Files in folders the person shares from their own computer through the Lightbulb desktop app.

The appliance answers these by asking the desktop app on that computer; it confines every request to the shared folders and never
serves credential files. Reads run freely. ``local_files_write`` only proposes: the change waits for the person's approval in the
Lightbulb app, with the change shown to them, and an assistant can never approve it.
"""

from __future__ import annotations

import json
from typing import Any, Callable

from mcp.types import ToolAnnotations

LOCAL_FILES_MCP_TOOLS = frozenset({"local_files_list", "local_files_read", "local_files_search", "local_files_write"})
_LIMIT = 200_000


def _json(payload: Any) -> str:
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if len(encoded) <= _LIMIT:
        return encoded
    if isinstance(payload, dict) and isinstance(payload.get("content"), str):
        trimmed = dict(payload, content=payload["content"][: _LIMIT // 2], truncated=True)
        return json.dumps(trimmed, ensure_ascii=False, separators=(",", ":"))
    return json.dumps({"error": "TOO_LARGE", "message": "That answer is too large. Narrow the folder, path or search."})


def _failure(exc: Exception) -> str:
    return json.dumps({"error": getattr(exc, "code", None) or type(exc).__name__, "message": str(exc)[:600]})


def register_local_files_tools(mcp: Any, *, get_client: Callable[[], Any]) -> None:
    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def local_files_list(folder: str = "", path: str = "", offset: int = 0) -> str:
        """List the folders the person shares from their own computer, or the files in one of them.

        Without folder, returns each shared folder's reference, computer, access (read only, or read and write with
        approval) and whether the computer is online. With folder, lists one page (500 entries) of that folder or
        of path inside it.
        """
        try:
            client = get_client()
            if not folder:
                return _json(client.local_files_folders())
            return _json(client.local_files_list(folder, path, offset=offset or None))
        except Exception as exc:  # noqa: BLE001 - reported to the model as data
            return _failure(exc)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def local_files_read(folder: str, path: str, max_bytes: int = 0) -> str:
        """Read one text file in a shared folder. Long files come back truncated; PDFs and other documents are binary."""
        try:
            return _json(get_client().local_files_read(folder, path, max_bytes=max_bytes or None))
        except Exception as exc:  # noqa: BLE001
            return _failure(exc)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def local_files_search(query: str, folder: str = "", path: str = "", types: list[str] | None = None) -> str:
        """Search file names and text in the shared folders, live on the computer. Returns paths, lines and snippets."""
        try:
            return _json(get_client().local_files_search(query, folder=folder or None, path=path or None, types=types))
        except Exception as exc:  # noqa: BLE001
            return _failure(exc)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def local_files_write(folder: str, path: str, operation: str = "write", content: str = "", to: str = "", reason: str = "") -> str:
        """Propose writing, creating, moving or deleting a file (or creating a folder) in a read and write shared folder.

        Nothing changes until the person approves it in the Lightbulb app, where they see the change. operation is
        write (create or replace, with the whole new text in content), create (new file only), mkdir, move (with to)
        or delete. Say why in reason; the person sees it.
        """
        try:
            return _json(get_client().propose_local_file_change(
                folder, path, operation=operation or "write",
                content=content if operation in ("write", "create", "") else None, to=to or None, reason=reason or None,
            ))
        except Exception as exc:  # noqa: BLE001
            return _failure(exc)

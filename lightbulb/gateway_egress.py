"""The one way a coding agent's commands reach the project gateway: a local proxy that tunnels to its host and nothing else.

The runner's supervisor starts one for a live gateway run, on loopback, outside the agent's sandbox. The sandbox sends
the commands' traffic to it (Claude Code's ``httpProxyPort`` and ``socksProxyPort``), and it allows exactly one thing:
an HTTPS ``CONNECT`` to the gateway's host on port 443. Every other method, host or port is refused. The host is resolved
here, every address it resolves to must be public, and the tunnel goes to the vetted address, so a name that resolves to
loopback, a private network or this device (DNS rebinding included) is refused rather than reached. Inside the tunnel,
the TLS ClientHello must name the gateway's host (SNI) and carry no Encrypted Client Hello, so the tunnel cannot be
used to reach another site served from the same addresses (domain fronting); anything else closes it.

Standard library only: the supervisor runs isolated (``python -I``) and loads this file by path.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import threading
from typing import Any, Callable

_MAX_HEADER_BYTES = 8192
_CONNECT_TIMEOUT_SECONDS = 10.0
_IDLE_TIMEOUT_SECONDS = 300.0
_MAX_TUNNELS = 16
_MAX_CLIENT_HELLO_BYTES = 16 * 1024 + 5
# Encrypted Client Hello, and the draft ESNI before it: the real name would be hidden from this check.
_HIDDEN_NAME_EXTENSIONS = {0xFE0D, 0xFFCE}
_HOST = re.compile(r"^(?=.{4,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")

Resolver = Callable[[str, int], list[str]]


def _resolve(host: str, port: int) -> list[str]:
    return [str(info[4][0]) for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]


def public_address(address: str) -> bool:
    """Only an address on the public internet: never loopback, private, link-local, shared, multicast or reserved."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(ip.is_global) and not (ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast
                                       or ip.is_reserved or ip.is_unspecified)


def client_hello_server_name(data: bytes) -> str | None:
    """The SNI host name in a complete TLS ClientHello, or None when there is none, it is hidden (ECH or ESNI), or the
    bytes are not one ClientHello. Only a single host_name entry is accepted."""
    try:
        handshake = b""
        offset = 0
        while offset < len(data):
            if data[offset] != 0x16 or offset + 5 > len(data):
                return None
            length = int.from_bytes(data[offset + 3:offset + 5], "big")
            handshake += data[offset + 5:offset + 5 + length]
            offset += 5 + length
        if not handshake or handshake[0] != 0x01:
            return None
        body_length = int.from_bytes(handshake[1:4], "big")
        body = handshake[4:4 + body_length]
        if len(body) != body_length:
            return None
        at = 2 + 32
        at += 1 + body[at]  # session id
        at += 2 + int.from_bytes(body[at:at + 2], "big")  # cipher suites
        at += 1 + body[at]  # compression methods
        end = at + 2 + int.from_bytes(body[at:at + 2], "big")
        if end != len(body):
            return None
        at += 2
        names: list[str] = []
        seen: set[int] = set()
        while at < end:
            kind = int.from_bytes(body[at:at + 2], "big")
            size = int.from_bytes(body[at + 2:at + 4], "big")
            value = body[at + 4:at + 4 + size]
            at += 4 + size
            if kind in _HIDDEN_NAME_EXTENSIONS or kind in seen or len(value) != size:
                return None
            seen.add(kind)
            if kind == 0x0000:
                listed = int.from_bytes(value[0:2], "big")
                if listed != len(value) - 2 or len(value) < 5 or value[2] != 0x00:
                    return None
                name_length = int.from_bytes(value[3:5], "big")
                if 5 + name_length != len(value):
                    return None  # More than one entry, or a malformed one.
                names.append(value[5:].decode("ascii"))
        return names[0].lower() if len(names) == 1 else None
    except (IndexError, UnicodeDecodeError):
        return None


def _hello_complete(data: bytes) -> bool:
    """Whether the bytes hold the whole first handshake message, across however many records it took."""
    handshake = b""
    offset = 0
    while offset + 5 <= len(data):
        length = int.from_bytes(data[offset + 3:offset + 5], "big")
        if offset + 5 + length > len(data):
            return False
        handshake += data[offset + 5:offset + 5 + length]
        offset += 5 + length
        if len(handshake) >= 4 and len(handshake) >= 4 + int.from_bytes(handshake[1:4], "big"):
            return True  # Anything after it makes the hello check fail, which closes the tunnel.
    return False


def gateway_host_allowed(host: str) -> bool:
    """A public DNS name: never an address literal, never a local or private name."""
    host = (host or "").lower()
    return bool(_HOST.fullmatch(host) and re.search(r"[a-z]", host.rsplit(".", 1)[-1])
                and not host.endswith((".localhost", ".local", ".internal", ".lan", ".home", ".arpa")))


class GatewayEgressProxy:
    """CONNECT-only proxy to one host on port 443. ``start`` binds loopback; ``port`` is where it listens."""

    def __init__(self, host: str, *, port: int = 0, resolver: Resolver | None = None,
                 connect: Callable[[tuple[str, int], float], socket.socket] | None = None):
        host = (host or "").strip().lower()
        if not gateway_host_allowed(host):
            raise ValueError("The gateway host must be a public DNS name")
        self.host = host
        self._requested_port = int(port)
        self._resolve = resolver or _resolve
        self._connect = connect or (lambda address, timeout: socket.create_connection(address, timeout=timeout))
        self._listener: socket.socket | None = None
        self._stopped = threading.Event()
        self._slots = threading.BoundedSemaphore(_MAX_TUNNELS)
        self.refused: list[str] = []  # Why each refused request was refused, for tests and the run's log. No URLs kept.

    @property
    def port(self) -> int:
        return self._listener.getsockname()[1] if self._listener else 0

    def start(self) -> "GatewayEgressProxy":
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(("127.0.0.1", self._requested_port))
        listener.listen(32)
        listener.settimeout(0.5)
        self._listener = listener
        threading.Thread(target=self._serve, name="lightbulb-gateway-egress", daemon=True).start()
        return self

    def stop(self) -> None:
        self._stopped.set()
        if self._listener is not None:
            try:
                self._listener.close()
            except OSError:
                pass

    def __enter__(self) -> "GatewayEgressProxy":
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.stop()

    def _serve(self) -> None:
        while not self._stopped.is_set():
            try:
                client, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            if not self._slots.acquire(blocking=False):
                self._refuse(client, 503, "too many tunnels")
                continue
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _refuse(self, client: socket.socket, status: int, reason: str) -> None:
        self.refused.append(reason)
        try:
            client.sendall(f"HTTP/1.1 {status} Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode("ascii"))
        except OSError:
            pass
        finally:
            client.close()

    def _handle(self, client: socket.socket) -> None:
        try:
            self._tunnel(client)
        finally:
            self._slots.release()

    def _read_head(self, client: socket.socket) -> bytes | None:
        client.settimeout(_CONNECT_TIMEOUT_SECONDS)
        data = b""
        while b"\r\n\r\n" not in data:
            if len(data) > _MAX_HEADER_BYTES:
                return None
            try:
                chunk = client.recv(1024)
            except OSError:
                return None
            if not chunk:
                return None
            data += chunk
        head, _, rest = data.partition(b"\r\n\r\n")
        return head if not rest else None  # A client that sends tunnel bytes before the answer is not a CONNECT client.

    def _tunnel(self, client: socket.socket) -> None:
        head = self._read_head(client)
        if head is None:
            return self._refuse(client, 400, "malformed request")
        try:
            request_line = head.split(b"\r\n", 1)[0].decode("ascii")
        except UnicodeDecodeError:
            return self._refuse(client, 400, "malformed request")
        parts = request_line.split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
            return self._refuse(client, 400, "malformed request")
        method, target, _ = parts
        if method != "CONNECT":
            return self._refuse(client, 405, "only CONNECT")  # No plain HTTP: nothing readable goes out.
        host, _, port = target.rpartition(":")
        if host.lower() != self.host:
            return self._refuse(client, 403, "not the gateway host")
        if port != "443":
            return self._refuse(client, 403, "not port 443")
        try:
            addresses = self._resolve(self.host, 443)
        except OSError:
            return self._refuse(client, 502, "gateway host did not resolve")
        # Every answer must be public, so a rebinding name cannot slip one private address in among public ones.
        if not addresses or not all(public_address(address) for address in addresses):
            return self._refuse(client, 403, "gateway host resolves to a local or private address")
        try:
            client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        except OSError:
            client.close()
            return None
        # Nothing reaches the gateway until the client's TLS hello names it.
        hello = self._read_hello(client)
        if hello is None or client_hello_server_name(hello) != self.host:
            self.refused.append("TLS hello does not name the gateway host")
            client.close()
            return None
        try:
            upstream = self._connect((addresses[0], 443), _CONNECT_TIMEOUT_SECONDS)
            upstream.sendall(hello)
        except OSError:
            self.refused.append("gateway host unreachable")
            client.close()
            return None
        self._pipe(client, upstream)
        return None

    @staticmethod
    def _read_hello(client: socket.socket) -> bytes | None:
        data = b""
        while not _hello_complete(data):
            if len(data) > _MAX_CLIENT_HELLO_BYTES or (data and data[0] != 0x16):
                return None
            try:
                chunk = client.recv(4096)
            except OSError:
                return None
            if not chunk:
                return None
            data += chunk
        return data

    def _pipe(self, client: socket.socket, upstream: socket.socket) -> None:
        for end in (client, upstream):
            end.settimeout(_IDLE_TIMEOUT_SECONDS)

        def copy(source: socket.socket, target: socket.socket) -> None:
            try:
                while not self._stopped.is_set():
                    data = source.recv(65536)
                    if not data:
                        break
                    target.sendall(data)
            except OSError:
                pass
            finally:
                for end in (source, target):
                    try:
                        end.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

        other = threading.Thread(target=copy, args=(upstream, client), daemon=True)
        other.start()
        copy(client, upstream)
        other.join(timeout=_IDLE_TIMEOUT_SECONDS)
        client.close()
        upstream.close()


def free_loopback_port() -> int:
    """A port nothing listens on now, for the driver to name in the sandbox settings before the supervisor binds it."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]
    finally:
        probe.close()

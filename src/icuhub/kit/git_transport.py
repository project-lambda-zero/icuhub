"""Connect-time egress pinning for the Git executable's HTTPS transport.

Git retains the configured HTTPS origin, including its Host header and TLS SNI.
A loopback-only, single-destination CONNECT proxy performs DNS resolution and
opens upstream sockets exclusively to the validated numeric addresses.
"""

from __future__ import annotations

import asyncio
import ipaddress
from typing import Any
from urllib.parse import urlsplit

from icuhub.kit._urls import Origin, normalize_host
from icuhub.kit.errors import TransientVendorError, UnsafeUrl
from icuhub.kit.http import EgressPolicy, EgressResolver, _system_resolver

__all__ = ["PinnedGitTransport"]

_MAX_HEADER_BYTES = 16 * 1024
_STREAM_CHUNK = 64 * 1024


class PinnedGitTransport:
    """A per-operation CONNECT tunnel bound to one validated HTTPS origin."""

    def __init__(
        self,
        base_url: str,
        *,
        policy: EgressPolicy,
        resolver: EgressResolver | None = None,
        timeout_s: float = 30.0,
    ) -> None:
        self._base_url = base_url
        self._policy = policy
        self._resolver = _system_resolver if resolver is None else resolver
        self._timeout_s = timeout_s
        self._origin: Origin | None = None
        self._addresses: tuple[str, ...] = ()
        self._server: asyncio.AbstractServer | None = None
        self._proxy_port: int | None = None
        self._handlers: set[asyncio.Task[Any]] = set()

    @property
    def proxy_url(self) -> str:
        if self._proxy_port is None:
            raise RuntimeError("Git egress transport is not active")
        return f"http://127.0.0.1:{self._proxy_port}"

    async def __aenter__(self) -> PinnedGitTransport:
        origin = self._policy.validate_url(self._base_url)
        if origin.scheme != "https":
            raise UnsafeUrl("generic git egress requires HTTPS")
        try:
            literal = ipaddress.ip_address(origin.host)
        except ValueError:
            addresses = await asyncio.wait_for(
                self._policy.resolve(origin.host, origin.port, self._resolver),
                timeout=self._timeout_s,
            )
        else:
            self._policy.validate_address(origin.host, literal.compressed)
            addresses = (literal.compressed,)
        self._origin = origin
        self._addresses = addresses
        try:
            self._server = await asyncio.start_server(self._handle_client, host="127.0.0.1", port=0)
        except OSError as exc:
            raise TransientVendorError("generic git egress transport could not be started") from exc
        sockets = self._server.sockets
        if not sockets:
            await self.aclose()
            raise TransientVendorError("generic git egress transport has no listening socket")
        self._proxy_port = int(sockets[0].getsockname()[1])
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        server, self._server = self._server, None
        if server is not None:
            server.close()
            await server.wait_closed()
        current = asyncio.current_task()
        handlers = [task for task in self._handlers if task is not current and not task.done()]
        for task in handlers:
            task.cancel()
        if handlers:
            await asyncio.gather(*handlers, return_exceptions=True)
        self._proxy_port = None

    async def _open_upstream(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if self._origin is None:
            raise RuntimeError("Git egress transport is not active")
        last_error: OSError | None = None
        for address in self._addresses:
            try:
                return await asyncio.wait_for(
                    asyncio.open_connection(address, self._origin.port),
                    timeout=self._timeout_s,
                )
            except (OSError, TimeoutError) as exc:
                last_error = exc
        raise TransientVendorError("generic git pinned destination is unavailable") from last_error

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._handlers.add(task)
        upstream_writer: asyncio.StreamWriter | None = None
        try:
            try:
                authority = await self._read_connect(reader)
            except (UnsafeUrl, ValueError):
                await self._reject(writer, 403)
                return
            if self._origin is None or authority != (self._origin.host, self._origin.port):
                await self._reject(writer, 403)
                return
            try:
                upstream_reader, upstream_writer = await self._open_upstream()
            except (OSError, TransientVendorError, TimeoutError):
                await self._reject(writer, 502)
                return
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await self._tunnel(reader, writer, upstream_reader, upstream_writer)
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            writer.close()
            if upstream_writer is not None:
                upstream_writer.close()
            await asyncio.gather(
                self._wait_closed(writer),
                self._wait_closed(upstream_writer),
                return_exceptions=True,
            )
            if task is not None:
                self._handlers.discard(task)

    async def _read_connect(self, reader: asyncio.StreamReader) -> tuple[str, int]:
        total = 0
        lines: list[bytes] = []
        while True:
            line = await reader.readline()
            total += len(line)
            if total > _MAX_HEADER_BYTES or len(line) > _MAX_HEADER_BYTES:
                raise ValueError("CONNECT headers exceeded the bounded request size")
            if not line:
                raise ValueError("incomplete CONNECT request")
            lines.append(line)
            if line == b"\r\n":
                break
            if not line.endswith(b"\r\n"):
                raise ValueError("malformed CONNECT line ending")
        try:
            request = lines[0][:-2].decode("ascii")
            method, raw_authority, version = request.split(" ")
        except (UnicodeDecodeError, ValueError):
            raise ValueError("malformed CONNECT request") from None
        if method != "CONNECT" or version not in {"HTTP/1.0", "HTTP/1.1"} or not raw_authority:
            raise ValueError("only HTTP CONNECT is supported")
        try:
            parts = urlsplit(f"https://{raw_authority}")
            port = parts.port
        except ValueError:
            raise ValueError("malformed CONNECT authority") from None
        if (
            parts.hostname is None
            or parts.username is not None
            or parts.password is not None
            or parts.path
            or parts.query
            or parts.fragment
            or port is None
        ):
            raise ValueError("CONNECT requires an exact host and port")
        return normalize_host(parts.hostname), port

    async def _reject(self, writer: asyncio.StreamWriter, status: int) -> None:
        reason = "Forbidden" if status == 403 else "Bad Gateway"
        writer.write(f"HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".encode("ascii"))
        await writer.drain()

    async def _tunnel(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
    ) -> None:
        async def relay(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            while chunk := await reader.read(_STREAM_CHUNK):
                writer.write(chunk)
                await writer.drain()

        tasks = [
            asyncio.create_task(relay(client_reader, upstream_writer)),
            asyncio.create_task(relay(upstream_reader, client_writer)),
        ]
        try:
            _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    @staticmethod
    async def _wait_closed(writer: asyncio.StreamWriter | None) -> None:
        if writer is None:
            return
        try:
            await writer.wait_closed()
        except (ConnectionError, OSError):
            pass

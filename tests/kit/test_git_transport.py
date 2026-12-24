"""Generic Git egress uses validated DNS answers and numeric connect destinations."""

from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from icuhub.kit.errors import UnsafeUrl
from icuhub.kit.git_transport import PinnedGitTransport
from icuhub.kit.http import EgressPolicy

PUBLIC_IP = "93.184.216.34"
HOST = "scm.example"


def test_git_literal_loopback_is_rejected_before_resolution_or_listen() -> None:
    async def resolver(host: str, port: int) -> list[str]:
        raise AssertionError("a literal IP must not be resolved as DNS")

    async def scenario() -> None:
        async with PinnedGitTransport(
            "https://127.0.0.1/group/project.git",
            policy=EgressPolicy(),
            resolver=resolver,
        ):
            pass

    with pytest.raises(UnsafeUrl, match="loopback egress"):
        asyncio.run(scenario())


def test_git_private_literal_is_allowed_only_by_the_explicit_base_policy() -> None:
    url = "https://10.0.0.8/group/project.git"

    async def denied() -> None:
        async with PinnedGitTransport(url, policy=EgressPolicy()):
            pass

    async def allowed() -> None:
        async with PinnedGitTransport(
            url,
            policy=EgressPolicy().with_base_url(url),
        ) as transport:
            assert transport._addresses == ("10.0.0.8",)
            assert transport._origin is not None
            assert transport._origin.host == "10.0.0.8"

    with pytest.raises(UnsafeUrl, match="private network egress"):
        asyncio.run(denied())
    asyncio.run(allowed())


def test_git_dns_rebinding_is_blocked_before_any_rebound_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = [PUBLIC_IP]
    connections: list[tuple[str, int]] = []

    async def resolver(host: str, port: int) -> list[str]:
        assert (host, port) == (HOST, 443)
        return list(answers)

    async def open_connection(host: str, port: int) -> tuple[Any, Any]:
        connections.append((host, port))
        return object(), object()

    async def scenario() -> None:
        transport = PinnedGitTransport(
            f"https://{HOST}/group/project.git",
            policy=EgressPolicy(),
            resolver=resolver,
        )
        async with transport:
            monkeypatch.setattr(asyncio, "open_connection", open_connection)
            await transport._open_upstream()
        assert connections == [(PUBLIC_IP, 443)]
        answers[:] = ["127.0.0.1"]
        with pytest.raises(UnsafeUrl, match="loopback egress"):
            async with PinnedGitTransport(
                f"https://{HOST}/group/project.git",
                policy=EgressPolicy(),
                resolver=resolver,
            ):
                pass
        assert connections == [(PUBLIC_IP, 443)]

    asyncio.run(scenario())


def _tls_context(tmp_path: Path, sni: list[str | None]) -> ssl.SSLContext:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_path = tmp_path / "git-test-key.pem"
    certificate_path = tmp_path / "git-test-certificate.pem"
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate_path, key_path)

    def record_sni(_socket: Any, server_name: str | None, _context: Any) -> None:
        sni.append(server_name)

    context.set_servername_callback(record_sni)
    return context


def test_git_tunnel_preserves_origin_host_header_and_tls_sni(tmp_path: Path) -> None:
    requests: list[bytes] = []
    sni: list[str | None] = []

    async def scenario() -> None:
        async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                requests.append(await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2))
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(
            serve,
            host="127.0.0.1",
            port=0,
            ssl=_tls_context(tmp_path, sni),
        )
        port = server.sockets[0].getsockname()[1]

        async def resolver(host: str, resolved_port: int) -> list[str]:
            assert (host, resolved_port) == (HOST, port)
            return ["127.0.0.1"]

        try:
            async with PinnedGitTransport(
                f"https://{HOST}:{port}/group/project.git",
                policy=EgressPolicy(loopback_hosts={HOST}),
                resolver=resolver,
            ) as transport:
                proxy_port = int(transport.proxy_url.rsplit(":", 1)[1])

                def git_tls_client() -> None:
                    with socket.create_connection(("127.0.0.1", proxy_port), timeout=2) as raw:
                        raw.sendall(f"CONNECT {HOST}:{port} HTTP/1.1\r\n\r\n".encode("ascii"))
                        response = bytearray()
                        while not response.endswith(b"\r\n\r\n"):
                            chunk = raw.recv(4096)
                            if not chunk:
                                raise AssertionError("CONNECT tunnel closed before establishment")
                            response.extend(chunk)
                        assert bytes(response).startswith(b"HTTP/1.1 200 ")
                        client_context = ssl.create_default_context()
                        client_context.check_hostname = False
                        client_context.verify_mode = ssl.CERT_NONE
                        with client_context.wrap_socket(raw, server_hostname=HOST) as tls:
                            tls.sendall(
                                f"GET /group/project.git/info/refs HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n".encode(
                                    "ascii"
                                )
                            )
                            assert tls.recv(4096).startswith(b"HTTP/1.1 200 ")

                await asyncio.wait_for(asyncio.to_thread(git_tls_client), timeout=5)
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())
    assert sni == [HOST]
    assert len(requests) == 1
    assert f"Host: {HOST}:".encode("ascii") in requests[0]
    assert b"/group/project.git/info/refs" in requests[0]

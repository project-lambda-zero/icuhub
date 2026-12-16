"""Vendor egress: canonical origins, fail-closed DNS, connect-time pinning, and credential containment."""

from __future__ import annotations

import asyncio
import ssl
import uuid
from collections.abc import Iterable
from typing import Any, cast

import httpcore2
import httpx2
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from icuhub.connectors.archer import Archer
from icuhub.core import runtime as runtime_module
from icuhub.core.runtime import ConnectorRuntime
from icuhub.kit._urls import Origin, normalize_base_url, origin_of, require_https, resolve_request_url
from icuhub.kit.auth import BearerToken, OAuth2ClientCredentials
from icuhub.kit.errors import ConfigError, UnsafeUrl
from icuhub.kit.http import EgressPolicy, PinnedAsyncHTTPTransport, VendorHttp, build_http
from icuhub.kit.testing import RouteTransport
from icuhub.kit.types import ConnectorConfig

BASE = "https://api.example.test"
TOKEN = "egress-test-secret"
PUBLIC_IP = "93.184.216.34"


def _http(handler: Any, **kwargs: Any) -> VendorHttp:
    return build_http(
        ConnectorConfig(base_url=BASE),
        BearerToken(token=TOKEN),
        transport=httpx2.MockTransport(handler),
        **kwargs,
    )


def test_origin_and_base_canonicalize_case_and_one_trailing_dot() -> None:
    assert origin_of("HTTPS://API.Example.TEST.:443/resource") == Origin("https", "api.example.test", 443)
    assert (
        normalize_base_url("HTTPS://API.Example.TEST.:443/root", allow_plain_http_loopback=False)
        == "https://api.example.test:443/root/"
    )


@pytest.mark.parametrize(
    "url",
    [
        "/relative",
        "//evil.example.test/steal",
        "ftp://api.example.test/resource",
        "https://user:password@api.example.test/resource",
        "https://api.example.test:bad/resource",
        "https://api.example.test:/resource",
        "https://api.example.test:0/resource",
        "https://api.example.test:65536/resource",
        "https:\\api.example.test/resource",
        "https://api.example.test/resource#fragment",
        "https://127.1/resource",
        "https://0177.0.0.1/resource",
        "https://0x7f.0.0.1/resource",
        "https://2130706433/resource",
        "https://[0:0:0:0:0:0:0:1]/resource",
        "https://[fe80::1%25eth0]/resource",
        "https://bad_host.example.test/resource",
        "https://api.example.test../resource",
    ],
)
def test_ambiguous_or_malformed_absolute_urls_are_rejected(url: str) -> None:
    with pytest.raises(UnsafeUrl):
        origin_of(url)


@pytest.mark.parametrize("suffix", ["?next=1", "?", "#fragment", "#"])
def test_base_url_rejects_query_and_fragment_delimiters(suffix: str) -> None:
    with pytest.raises(ConfigError):
        normalize_base_url(f"{BASE}/api{suffix}", allow_plain_http_loopback=False)


def test_token_https_validation_rejects_userinfo_and_fragments() -> None:
    with pytest.raises(ConfigError) as userinfo:
        require_https(f"https://client:{TOKEN}@auth.example.test/token")
    assert TOKEN not in str(userinfo.value)
    with pytest.raises(ConfigError):
        require_https("https://auth.example.test/token#fragment")


def test_bare_extra_host_allows_only_the_default_effective_port() -> None:
    allowed = resolve_request_url(
        BASE,
        "https://CDN.example.test./archive",
        extra_hosts=frozenset({"cdn.example.test"}),
        allow_plain_http_loopback=False,
    )
    assert allowed == "https://cdn.example.test/archive"
    with pytest.raises(UnsafeUrl):
        resolve_request_url(
            BASE,
            "https://cdn.example.test:444/archive",
            extra_hosts=frozenset({"cdn.example.test"}),
            allow_plain_http_loopback=False,
        )


def test_explicit_extra_origin_requires_scheme_and_port_equality() -> None:
    with pytest.raises(UnsafeUrl):
        resolve_request_url(
            BASE,
            "https://cdn.example.test/archive",
            extra_hosts=frozenset({"cdn.example.test:444"}),
            allow_plain_http_loopback=False,
        )
    with pytest.raises(UnsafeUrl):
        resolve_request_url(
            BASE,
            "https://cdn.example.test:444/archive",
            extra_hosts=frozenset({"http://cdn.example.test:444"}),
            allow_plain_http_loopback=False,
        )
    assert (
        resolve_request_url(
            BASE,
            "https://cdn.example.test:444/archive",
            extra_hosts=frozenset({"https://cdn.example.test:444"}),
            allow_plain_http_loopback=False,
        )
        == "https://cdn.example.test:444/archive"
    )


def test_extra_host_with_wrong_port_never_reaches_auth_or_transport() -> None:
    calls: list[httpx2.Request] = []
    http = _http(lambda request: calls.append(request) or httpx2.Response(200), extra_hosts=("cdn.example.test",))

    async def go() -> None:
        try:
            with pytest.raises(UnsafeUrl):
                await http.request("GET", "https://cdn.example.test:444/archive")
        finally:
            await http.aclose()

    asyncio.run(go())
    assert calls == []


def test_mock_transport_allows_approved_private_literal_without_dns() -> None:
    calls: list[httpx2.Request] = []

    async def resolver(host: str, port: int) -> Iterable[str]:
        raise AssertionError("an injected MockTransport must not perform DNS")

    http = build_http(
        ConnectorConfig(base_url="https://10.0.0.8:8443/api"),
        BearerToken(token=TOKEN),
        transport=httpx2.MockTransport(lambda request: calls.append(request) or httpx2.Response(200)),
        resolver=resolver,
    )

    async def go() -> None:
        try:
            response = await http.request("GET", "status")
            assert response.status == 200
        finally:
            await http.aclose()

    asyncio.run(go())
    assert calls[0].url.host == "10.0.0.8"


def test_route_transport_and_loopback_development_mode_do_not_require_dns() -> None:
    async def resolver(host: str, port: int) -> Iterable[str]:
        raise AssertionError("an injected RouteTransport must not perform DNS")

    transport = RouteTransport({("GET", "/status"): lambda request: {"status": 200, "json": {"ok": True}}})
    http = build_http(
        ConnectorConfig(base_url="http://127.0.0.1:8080", allow_plain_http_loopback=True),
        BearerToken(token=TOKEN),
        transport=transport,
        resolver=resolver,
    )

    async def go() -> None:
        try:
            result = await http.request("GET", "/status")
            assert result.json() == {"ok": True}
        finally:
            await http.aclose()

    asyncio.run(go())


def test_explicit_loopback_development_mode_is_host_scoped() -> None:
    policy = EgressPolicy(loopback_hosts={"localhost"})

    async def resolve(host: str) -> tuple[str, ...]:
        async def resolver(requested_host: str, port: int) -> Iterable[str]:
            return ["127.0.0.1"]

        return await policy.resolve(host, 443, resolver)

    assert asyncio.run(resolve("localhost")) == ("127.0.0.1",)
    with pytest.raises(UnsafeUrl):
        asyncio.run(resolve("public.example.test"))


@pytest.mark.parametrize(
    "address",
    [
        "0.0.0.0",
        "127.0.0.1",
        "10.0.0.8",
        "169.254.1.1",
        "224.0.0.1",
        "240.0.0.1",
        "::",
        "::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "::ffff:7f00:1",
    ],
)
def test_public_hostname_resolving_to_blocked_address_classes_fails_closed(address: str) -> None:
    async def resolver(host: str, port: int) -> Iterable[str]:
        return [PUBLIC_IP, address]

    async def go() -> None:
        await EgressPolicy().resolve("public.example.test", 443, resolver)

    with pytest.raises(UnsafeUrl):
        asyncio.run(go())


def test_explicit_private_on_prem_hostname_does_not_widen_other_hosts() -> None:
    policy = EgressPolicy(private_hosts={"onprem.example.test"})

    async def resolve(host: str) -> tuple[str, ...]:
        async def resolver(requested_host: str, port: int) -> Iterable[str]:
            return ["10.0.0.8"]

        return await policy.resolve(host, 443, resolver)

    assert asyncio.run(resolve("onprem.example.test")) == ("10.0.0.8",)
    with pytest.raises(UnsafeUrl):
        asyncio.run(resolve("public.example.test"))


def test_runtime_applies_only_connection_private_hosts_to_dns_egress(monkeypatch: pytest.MonkeyPatch) -> None:
    class Broker:
        async def resolve(self, *args: Any, **kwargs: Any) -> bytes:
            return b"password"

    connection = runtime_module.Connection(
        id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        owner_user_id=uuid.uuid4(),
        kind="archer",
        display_name="Archer on-prem",
        status="active",
        config_json={
            "base_url": "https://archer.internal.example",
            "instance_name": "default",
            "user": "api-user",
            "password": {"ref": "vault:archer-password"},
            "private_hosts": ["archer.internal.example"],
        },
    )
    captured: dict[str, Any] = {}

    async def get_connection(*args: Any) -> Any:
        return connection

    def capture_http(config: ConnectorConfig, auth: Any, **kwargs: Any) -> VendorHttp:
        captured["policy"] = kwargs["egress_policy"]
        return cast(VendorHttp, object())

    monkeypatch.setattr(runtime_module, "build_http", capture_http)
    runtime = ConnectorRuntime(cast(Any, Broker()), settings=object(), registry={"archer": Archer})
    monkeypatch.setattr(runtime, "_connection", get_connection)

    asyncio.run(runtime.open(cast(AsyncSession, object()), cast(Any, object()), connection.id))

    policy = captured["policy"]
    assert policy.private_hosts == frozenset({"archer.internal.example"})

    async def resolver(host: str, port: int) -> Iterable[str]:
        return ["10.0.0.8"]

    assert asyncio.run(policy.resolve("archer.internal.example", 443, resolver)) == ("10.0.0.8",)
    with pytest.raises(UnsafeUrl):
        asyncio.run(policy.resolve("unapproved.internal.example", 443, resolver))


def test_resolution_failure_and_empty_answers_fail_closed_without_leaking_details() -> None:
    async def failing_resolver(host: str, port: int) -> Iterable[str]:
        raise OSError(f"resolver exposed {TOKEN}")

    async def empty_resolver(host: str, port: int) -> Iterable[str]:
        return []

    async def fail() -> None:
        await EgressPolicy().resolve("public.example.test", 443, failing_resolver)

    async def empty() -> None:
        await EgressPolicy().resolve("public.example.test", 443, empty_resolver)

    with pytest.raises(UnsafeUrl) as failure:
        asyncio.run(fail())
    assert TOKEN not in str(failure.value)
    with pytest.raises(UnsafeUrl):
        asyncio.run(empty())


class _RecordingStream(httpcore2.AsyncMockStream):
    def __init__(self, owner: _RecordingBackend) -> None:
        super().__init__([b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"])
        self._owner = owner

    async def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore2.AsyncNetworkStream:
        self._owner.sni.append(server_hostname)
        return self

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self._owner.writes.append(bytes(buffer))


class _RecordingBackend(httpcore2.AsyncNetworkBackend):
    def __init__(self) -> None:
        self.connections: list[tuple[str, int]] = []
        self.sni: list[str | None] = []
        self.writes: list[bytes] = []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore2.SOCKET_OPTION] | None = None,
    ) -> httpcore2.AsyncNetworkStream:
        self.connections.append((host, port))
        return _RecordingStream(self)

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore2.SOCKET_OPTION] | None = None,
    ) -> httpcore2.AsyncNetworkStream:
        raise AssertionError("vendor transport must not use Unix-domain sockets")

    async def sleep(self, seconds: float) -> None:
        return None


async def _send_on_pinned_transport(
    transport: PinnedAsyncHTTPTransport,
    url: str = "https://vendor.example.test/resource",
) -> None:
    request = httpx2.Request("GET", url, headers={"Authorization": f"Bearer {TOKEN}"})
    response = await transport.handle_async_request(request)
    await response.aread()
    await response.aclose()
    assert response.status_code == 200


def test_connect_tcp_uses_pinned_ip_while_host_header_and_tls_sni_stay_canonical() -> None:
    backend = _RecordingBackend()

    async def resolver(host: str, port: int) -> Iterable[str]:
        assert host == "vendor.example.test"
        return [PUBLIC_IP]

    transport = PinnedAsyncHTTPTransport(
        verify=ssl.create_default_context(),
        policy=EgressPolicy(),
        resolver=resolver,
        network_backend=backend,
    )

    async def go() -> None:
        try:
            await _send_on_pinned_transport(transport)
        finally:
            await transport.aclose()

    asyncio.run(go())
    assert backend.connections == [(PUBLIC_IP, 443)]
    assert backend.sni == ["vendor.example.test"]
    wire = b"".join(backend.writes).lower()
    assert b"host: vendor.example.test" in wire
    assert f"bearer {TOKEN}".lower().encode() in wire


def test_dns_rebinding_is_blocked_before_second_connect_and_credentials_stay_unsent() -> None:
    backend = _RecordingBackend()
    answers = [PUBLIC_IP]

    async def resolver(host: str, port: int) -> Iterable[str]:
        return answers

    first = PinnedAsyncHTTPTransport(
        verify=ssl.create_default_context(),
        policy=EgressPolicy(),
        resolver=resolver,
        network_backend=backend,
    )

    async def go() -> None:
        try:
            await _send_on_pinned_transport(first)
        finally:
            await first.aclose()
        answers[:] = ["127.0.0.1"]
        connections_before = list(backend.connections)
        writes_before = list(backend.writes)
        rebound = PinnedAsyncHTTPTransport(
            verify=ssl.create_default_context(),
            policy=EgressPolicy(),
            resolver=resolver,
            network_backend=backend,
        )
        try:
            with pytest.raises(UnsafeUrl) as failure:
                await _send_on_pinned_transport(rebound)
            assert TOKEN not in str(failure.value)
            assert backend.connections == connections_before
            assert backend.writes == writes_before
        finally:
            await rebound.aclose()

    asyncio.run(go())
    assert backend.connections == [(PUBLIC_IP, 443)]


def test_redirect_is_returned_without_following_or_sending_credentials_to_location() -> None:
    seen: list[tuple[str, str]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append((request.url.host, request.headers.get("Authorization", "")))
        if request.url.path == "/start":
            return httpx2.Response(302, headers={"Location": "https://evil.example.test/steal"})
        return httpx2.Response(200, json={"unexpected": True})

    http = _http(handler)

    async def go() -> None:
        try:
            response = await http.request("GET", "/start", expected=(302,))
            assert response.status == 302
        finally:
            await http.aclose()

    asyncio.run(go())
    assert seen == [("api.example.test", f"Bearer {TOKEN}")]


def test_default_oauth_transport_is_independently_closeable_and_pinned() -> None:
    auth = OAuth2ClientCredentials(
        token_url="https://auth.example.test/oauth/token",
        client_id="client",
        client_secret=TOKEN,
        scope="",
    )
    http = build_http(ConnectorConfig(base_url=BASE), auth)
    bound = auth._bound
    assert bound is not None
    token_transport = bound.transport
    assert isinstance(token_transport, PinnedAsyncHTTPTransport)
    assert token_transport is not http._client._transport

    async def close() -> None:
        await http.aclose()
        await token_transport.aclose()

    asyncio.run(close())

"""Authenticated, retrying, rate-limited HTTP client for vendor APIs.

``import httpx2`` is confined to this module, ``auth.py``, and ``testing.py``.
Redirects are never followed. TLS verification cannot be disabled.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import random
import socket
import ssl
import tempfile
from collections.abc import Awaitable, Callable, Collection, Iterable, Mapping
from contextlib import AbstractAsyncContextManager, nullcontext
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from json import loads as json_loads
from typing import TYPE_CHECKING, Any, Literal, cast
from urllib.parse import urljoin, urlsplit, urlunsplit

import anyio
import httpcore2
import httpx2
from tenacity import (
    AsyncRetrying,
    RetryCallState,
    retry_if_exception_type,
    retry_if_result,
    stop_after_attempt,
    stop_before_delay,
)

from icuhub.kit._urls import Origin, normalize_base_url, normalize_host, origin_of, resolve_request_url
from icuhub.kit.auth import AuthStrategy, Clock, TokenHttp, bind_token_transport, utc_now
from icuhub.kit.errors import (
    AuthFailed,
    BudgetExhausted,
    ConfigError,
    Conflict,
    ConnectorError,
    NotFound,
    OutcomeUnknown,
    PermissionDenied,
    RateLimited,
    TransientVendorError,
    UnsafeUrl,
    VendorContractError,
)
from icuhub.kit.types import ConnectorConfig

if TYPE_CHECKING:
    from aiolimiter import AsyncLimiter

__all__ = [
    "EgressPolicy",
    "EgressResolver",
    "HttpResult",
    "IdempotencyMode",
    "PinnedAsyncHTTPTransport",
    "VendorHttp",
    "build_http",
    "create_egress_transport",
]

IdempotencyMode = Literal["safe_read", "idempotent_write", "non_idempotent"]

_RETRYABLE_STATUSES = frozenset({408, 429, 500, 502, 503, 504})
_MAX_ATTEMPTS = 4
_TOTAL_BUDGET_S = 120.0
_BASE_BACKOFF_S = 0.5
_MAX_BACKOFF_S = 20.0
_DOWNLOAD_CHUNK = 64 * 1024

_Response = httpx2.Response

EgressResolver = Callable[[str, int], Awaitable[Iterable[str]]]


@dataclass(frozen=True)
class EgressPolicy:
    """Address policy shared by request validation and the connect-time DNS pin.

    Public, globally routable unicast addresses are allowed by default. Private
    and loopback addresses are allowed only for the exact canonical hosts named
    in their respective allowlists. Other non-global address classes are always
    denied. The allowlists contain hosts, not origins or ports.
    """

    private_hosts: frozenset[str]
    loopback_hosts: frozenset[str]

    def __init__(
        self,
        *,
        private_hosts: Iterable[str] = (),
        loopback_hosts: Iterable[str] = (),
    ) -> None:
        object.__setattr__(self, "private_hosts", frozenset(normalize_host(host) for host in private_hosts))
        object.__setattr__(self, "loopback_hosts", frozenset(normalize_host(host) for host in loopback_hosts))

    @classmethod
    def for_base_url(
        cls,
        base_url: str,
        *,
        allow_plain_http_loopback: bool = False,
        private_hosts: Iterable[str] = (),
    ) -> EgressPolicy:
        """Derive an explicit on-prem exception from an approved literal base host."""
        return cls(private_hosts=private_hosts).with_base_url(
            base_url,
            allow_plain_http_loopback=allow_plain_http_loopback,
        )

    def with_base_url(self, base_url: str, *, allow_plain_http_loopback: bool = False) -> EgressPolicy:
        """Return a policy that also admits this literal private or development base host."""
        origin = origin_of(base_url)
        private = set(self.private_hosts)
        loopback = set(self.loopback_hosts)
        try:
            address = ipaddress.ip_address(origin.host)
        except ValueError:
            address = None
        if address is not None and address.is_private and not (
            address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_reserved
            or address.is_unspecified
        ):
            private.add(origin.host)
        if allow_plain_http_loopback and (origin.host == "localhost" or (address and address.is_loopback)):
            loopback.add(origin.host)
        return EgressPolicy(private_hosts=private, loopback_hosts=loopback)

    def validate_url(self, url: str) -> Origin:
        """Validate an absolute request URL and its literal IP without doing DNS."""
        origin = origin_of(url)
        if origin.scheme == "http" and origin.host not in self.loopback_hosts:
            raise UnsafeUrl("plain http egress is allowed only for an explicitly approved loopback host")
        try:
            address = ipaddress.ip_address(origin.host)
        except ValueError:
            return origin
        self.validate_address(origin.host, address.compressed)
        return origin

    def validate_address(self, host: str, address: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        """Return a canonical IP address when ``host`` may receive it."""
        canonical_host = normalize_host(host)
        if "%" in address:
            raise UnsafeUrl("scoped or ambiguous egress addresses are blocked")
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            raise UnsafeUrl("egress resolver returned an invalid address") from None
        if isinstance(parsed, ipaddress.IPv6Address):
            classified = parsed.ipv4_mapped or parsed
        else:
            classified = parsed
        if (
            classified.is_unspecified
            or classified.is_link_local
            or classified.is_multicast
            or classified.is_reserved
        ):
            raise UnsafeUrl("egress address class is blocked")
        if classified.is_loopback:
            if canonical_host not in self.loopback_hosts:
                raise UnsafeUrl("loopback egress is not approved for this host")
            return parsed
        if classified.is_private:
            if canonical_host not in self.private_hosts:
                raise UnsafeUrl("private network egress is not approved for this host")
            return parsed
        if not classified.is_global:
            raise UnsafeUrl("egress address class is blocked")
        return parsed

    async def resolve(self, host: str, port: int, resolver: EgressResolver) -> tuple[str, ...]:
        """Resolve and validate every address, failing closed before any socket opens."""
        canonical_host = normalize_host(host)
        try:
            resolved = await resolver(canonical_host, port)
        except Exception:  # noqa: BLE001 -- arbitrary resolver failures must never fall back to system DNS.
            raise UnsafeUrl("egress name resolution failed") from None
        addresses: list[str] = []
        seen: set[str] = set()
        for value in resolved:
            parsed = self.validate_address(canonical_host, value)
            canonical = parsed.compressed
            if canonical not in seen:
                seen.add(canonical)
                addresses.append(canonical)
        if not addresses:
            raise UnsafeUrl("egress name resolution returned no addresses")
        return tuple(addresses)


async def _system_resolver(host: str, port: int) -> Iterable[str]:
    records = await anyio.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [record[4][0] for record in records]


class _PinnedNetworkBackend(httpcore2.AsyncNetworkBackend):
    """Resolve once, validate the complete answer, and connect only to that numeric address."""

    def __init__(
        self,
        policy: EgressPolicy,
        resolver: EgressResolver | None,
        backend: httpcore2.AsyncNetworkBackend | None = None,
    ) -> None:
        self._policy = policy
        self._resolver = _system_resolver if resolver is None else resolver
        self._backend: httpcore2.AsyncNetworkBackend = (
            cast(httpcore2.AsyncNetworkBackend, httpcore2.AnyIOBackend()) if backend is None else backend
        )

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore2.SOCKET_OPTION] | None = None,
    ) -> httpcore2.AsyncNetworkStream:
        addresses = await self._policy.resolve(host, port, self._resolver)
        last_error: Exception | None = None
        for address in addresses:
            try:
                return await self._backend.connect_tcp(
                    address,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore2.ConnectError, httpcore2.ConnectTimeout) as exc:
                last_error = exc
        if last_error is not None:
            raise last_error
        raise UnsafeUrl("egress name resolution returned no addresses")

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore2.SOCKET_OPTION] | None = None,
    ) -> httpcore2.AsyncNetworkStream:
        raise UnsafeUrl("Unix-domain socket egress is not supported")

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


class PinnedAsyncHTTPTransport(httpx2.AsyncHTTPTransport):
    """Direct HTTP transport that pins validated DNS answers at ``connect_tcp``.

    The HTTP origin remains unchanged, so httpcore retains the original Host and
    TLS SNI. A forward proxy cannot provide this guarantee for its remote DNS
    lookup and is therefore rejected on the real network transport.
    """

    def __init__(
        self,
        *,
        verify: ssl.SSLContext,
        proxy: str | None = None,
        policy: EgressPolicy | None = None,
        resolver: EgressResolver | None = None,
        network_backend: httpcore2.AsyncNetworkBackend | None = None,
    ) -> None:
        if proxy is not None:
            raise ConfigError("proxy_url cannot provide connect-time DNS pinning; use direct vendor egress")
        super().__init__(verify=verify, trust_env=False)
        self._egress_policy = EgressPolicy() if policy is None else policy
        self._pool._network_backend = _PinnedNetworkBackend(self._egress_policy, resolver, network_backend)

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        self._egress_policy.validate_url(str(request.url))
        return await super().handle_async_request(request)


def create_egress_transport(
    *,
    verify: ssl.SSLContext,
    proxy: str | None = None,
    policy: EgressPolicy | None = None,
    resolver: EgressResolver | None = None,
) -> PinnedAsyncHTTPTransport:
    """Create an independently closeable pinned transport for API or token HTTP."""
    return PinnedAsyncHTTPTransport(verify=verify, proxy=proxy, policy=policy, resolver=resolver)


def _pin_injected_network_transport(
    transport: httpx2.AsyncBaseTransport,
    policy: EgressPolicy,
    resolver: EgressResolver | None,
) -> httpx2.AsyncBaseTransport:
    """Retain test transports, but pin a directly injected standard network transport."""
    if not isinstance(transport, httpx2.AsyncHTTPTransport):
        return transport
    if isinstance(transport, PinnedAsyncHTTPTransport):
        return transport
    pool = transport._pool
    if isinstance(pool, httpcore2.AsyncHTTPProxy | httpcore2.AsyncSOCKSProxy):
        raise ConfigError("an injected proxy transport cannot provide connect-time DNS pinning")
    pool._network_backend = _PinnedNetworkBackend(policy, resolver)
    return transport


@dataclass(frozen=True)
class HttpResult:
    """A completed response whose status matched the request's ``expected`` set."""

    status: int
    headers: httpx2.Headers
    url: str
    links: Mapping[str, str]
    encoding: str
    content: bytes = field(repr=False)

    @property
    def text(self) -> str:
        return self.content.decode(self.encoding, errors="replace")

    def json(self) -> Any:
        try:
            return json_loads(self.content)
        except ValueError as exc:
            raise VendorContractError(f"response from {_strip_query(self.url)} is not valid JSON") from exc


@dataclass(frozen=True)
class _Call:
    method: str
    url: str
    params: Mapping[str, Any] | None
    json: Any
    content: bytes | None
    files: Mapping[str, tuple[str, bytes, str]] | None
    headers: Mapping[str, str]
    pool: str
    authenticate: bool = True


def _strip_query(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _describe(method: str, url: str) -> str:
    return f"{method.upper()} {_strip_query(url)}"


def _retry_after_seconds(value: str | None, now: datetime) -> float | None:
    """Parse a Retry-After header (delta seconds or HTTP date) into a non-negative delay."""
    if value is None:
        return None
    text = value.strip()
    if text.isdigit():
        return float(text)
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - now).total_seconds())


def _idempotency_key(headers: Mapping[str, str]) -> str | None:
    for name, value in headers.items():
        if name.lower() == "idempotency-key":
            return value
    return None


def _jitter_delay(attempt_number: int) -> float:
    """Full-jitter exponential backoff: uniform over ``[0, min(cap, base * 2**(attempt - 1))]``."""
    ceiling = min(_MAX_BACKOFF_S, _BASE_BACKOFF_S * (2 ** max(0, attempt_number - 1)))
    return random.uniform(0.0, ceiling)


def _is_retryable(response: _Response) -> bool:
    return response.status_code in _RETRYABLE_STATUSES


def _final_outcome(retry_state: RetryCallState) -> Any:
    """Return the last response when the budget ends on a retryable status; re-raise the last transport error."""
    if retry_state.outcome is None:
        raise RuntimeError("retry budget ended without an outcome")
    return retry_state.outcome.result()


def _to_result(response: httpx2.Response, content: bytes | None = None) -> HttpResult:
    url = str(response.url)
    links = {
        rel: urljoin(url, info["url"])
        for rel, info in response.links.items()
        if rel is not None and "url" in info
    }
    return HttpResult(
        status=response.status_code,
        headers=response.headers,
        url=url,
        links=links,
        encoding=response.encoding or "utf-8",
        content=response.content if content is None else content,
    )


class VendorHttp:
    """Authenticated vendor HTTP client. Construct with ``build_http``.

    Retries apply to ``safe_read`` and ``idempotent_write`` requests only. A
    ``non_idempotent`` request is sent once. When ``limiters`` is supplied, every
    request must name a pool in it (``ConfigError`` otherwise). When it is None,
    requests are unthrottled.
    """

    def __init__(
        self,
        *,
        client: httpx2.AsyncClient,
        auth: AuthStrategy,
        base_url: str,
        extra_hosts: frozenset[str],
        allow_plain_http_loopback: bool,
        egress_policy: EgressPolicy,
        limiters: Mapping[str, AsyncLimiter] | None,
        clock: Clock,
        quota_hook: Callable[[httpx2.Headers], None] | None,
        sleep: Callable[[float], Awaitable[None]],
    ) -> None:
        self._client = client
        self._auth = auth
        self._base_url = base_url
        self._extra_hosts = extra_hosts
        self._allow_plain_http_loopback = allow_plain_http_loopback
        self._egress_policy = egress_policy
        self._limiters = None if limiters is None else dict(limiters)
        self._clock = clock
        self._quota_hook = quota_hook
        self._sleep = sleep

    async def aclose(self) -> None:
        await self._client.aclose()

    async def request(
        self,
        method: str,
        path_or_url: str,
        *,
        params: Mapping[str, Any] | None = None,
        json: Any = None,
        content: bytes | None = None,
        files: Mapping[str, tuple[str, bytes, str]] | None = None,
        headers: Mapping[str, str] | None = None,
        idempotency: IdempotencyMode = "safe_read",
        expected: Collection[int] = (200,),
        pool: str = "default",
        authenticate: bool = True,
    ) -> HttpResult:
        """Send one logical request and return its result when the status is in ``expected``.

        ``files`` maps form field names to ``(filename, bytes, content_type)`` and sends a
        ``multipart/form-data`` body. It cannot be combined with ``json`` or ``content``.
        ``authenticate=False`` skips the auth strategy and the 401 refresh. Use it only
        for the strategy's own login call (SessionLogin holds its lock while logging in).
        """
        if files is not None and (json is not None or content is not None):
            raise ValueError("files cannot be combined with json or content")
        call = _Call(
            method=method,
            url=self._resolve(path_or_url),
            params=params,
            json=json,
            content=content,
            files=files,
            headers=dict(headers or {}),
            pool=pool,
            authenticate=authenticate,
        )
        response = await self._execute(call, idempotency)
        if authenticate and response.status_code == 401 and await self._auth.refresh():
            await response.aclose()
            response = await self._execute(call, idempotency)
        if response.status_code in expected:
            return _to_result(response)
        raise self._status_error(response, call, idempotency)

    async def stream_download(
        self,
        method: str,
        url: str,
        *,
        max_bytes: int,
        headers: Mapping[str, str] | None = None,
    ) -> bytes:
        """Download a response body capped at ``max_bytes``. This path is not retried."""
        result = await self.stream_download_result(method, url, max_bytes=max_bytes, headers=headers, expected=None)
        return result.content

    async def stream_download_result(
        self,
        method: str,
        url: str,
        *,
        max_bytes: int,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        json: Any = None,
        expected: Collection[int] | None = (200,),
        authenticate: bool = True,
        extra_hosts: Iterable[str] = (),
    ) -> HttpResult:
        """Stream a bounded download while preserving its status for asynchronous vendor contracts.

        ``expected=None`` retains the legacy behavior of accepting every 2xx response. Otherwise
        only the listed statuses are accepted; a 202 can therefore be handled without mistaking its
        JSON status body for a completed artifact. ``json`` supplies an optional POST request body.
        ``authenticate=False`` and per-call ``extra_hosts`` support a validated vendor redirect without
        forwarding Authorization to the download origin. Expected non-2xx responses carry no body.
        """
        call = _Call(
            method=method,
            url=self._resolve(url, extra_hosts=extra_hosts),
            params=params,
            json=json,
            content=None,
            files=None,
            headers=dict(headers or {}),
            pool="default",
            authenticate=authenticate,
        )
        try:
            response = await self._send_once(call, stream=True)
            if call.authenticate and response.status_code == 401 and await self._auth.refresh():
                await response.aclose()
                response = await self._send_once(call, stream=True)
            try:
                if expected is not None and response.status_code not in expected:
                    await response.aread()
                    raise self._status_error(response, call, "safe_read")
                if not 200 <= response.status_code < 300:
                    return _to_result(response, content=b"")
                content = await self._read_capped(response, call, max_bytes)
                return _to_result(response, content=content)
            finally:
                await response.aclose()
        except httpx2.TransportError as exc:
            raise TransientVendorError(f"{_describe(call.method, call.url)} failed at the transport layer") from exc

    def _resolve(self, path_or_url: str, *, extra_hosts: Iterable[str] = ()) -> str:
        return resolve_request_url(
            self._base_url,
            path_or_url,
            extra_hosts=self._extra_hosts.union(host.lower() for host in extra_hosts),
            allow_plain_http_loopback=self._allow_plain_http_loopback,
        )

    async def _execute(self, call: _Call, idempotency: IdempotencyMode) -> _Response:
        try:
            if idempotency == "non_idempotent":
                return await self._send_once(call, stream=False)
            return await self._send_with_retries(call)
        except httpx2.TransportError as exc:
            if idempotency == "non_idempotent":
                raise OutcomeUnknown(idempotency_key=_idempotency_key(call.headers)) from exc
            raise TransientVendorError(f"{_describe(call.method, call.url)} failed at the transport layer") from exc

    async def _send_with_retries(self, call: _Call) -> _Response:
        retrying = AsyncRetrying(
            stop=stop_after_attempt(_MAX_ATTEMPTS) | stop_before_delay(_TOTAL_BUDGET_S),
            wait=self._backoff,
            retry=retry_if_exception_type(httpx2.TransportError) | retry_if_result(_is_retryable),
            retry_error_callback=_final_outcome,
            sleep=self._sleep,
        )
        return await retrying(self._send_once, call, stream=False)

    def _backoff(self, retry_state: RetryCallState) -> float:
        outcome = retry_state.outcome
        if outcome is not None and not outcome.failed:
            response = outcome.result()
            hinted = _retry_after_seconds(response.headers.get("retry-after"), self._clock())
            if hinted is not None:
                return hinted
        return _jitter_delay(retry_state.attempt_number)

    def _limiter_for(self, pool: str) -> AbstractAsyncContextManager[Any]:
        if self._limiters is None:
            return nullcontext()
        limiter = self._limiters.get(pool)
        if limiter is None:
            raise ConfigError(f"no rate limiter is configured for pool {pool!r}")
        return limiter

    async def _send_once(self, call: _Call, *, stream: bool) -> _Response:
        self._egress_policy.validate_url(call.url)
        gate = self._limiter_for(call.pool)
        request_headers = dict(call.headers)
        if call.authenticate:
            await self._auth.apply(request_headers, call.method, call.url)
        request = self._client.build_request(
            call.method,
            call.url,
            params=call.params,
            json=call.json,
            content=call.content,
            files=call.files,
            headers=request_headers,
        )
        async with gate:
            response = await self._client.send(request, stream=stream)
        if self._quota_hook is not None:
            self._quota_hook(response.headers)
        return response

    async def _read_capped(
        self,
        response: httpx2.Response,
        call: _Call,
        max_bytes: int,
    ) -> bytes:
        if not 200 <= response.status_code < 300:
            await response.aread()
            raise self._status_error(response, call, "safe_read")
        where = _describe(call.method, call.url)
        declared = response.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > max_bytes:
            raise BudgetExhausted(f"{where} declares {declared} bytes, above the {max_bytes} byte cap")
        buffer = bytearray()
        async for chunk in response.aiter_bytes(_DOWNLOAD_CHUNK):
            buffer.extend(chunk)
            if len(buffer) > max_bytes:
                raise BudgetExhausted(f"{where} exceeded the {max_bytes} byte cap")
        return bytes(buffer)

    def _status_error(
        self,
        response: httpx2.Response,
        call: _Call,
        idempotency: IdempotencyMode,
    ) -> ConnectorError:
        status = response.status_code
        where = _describe(call.method, call.url)
        if status == 401:
            return AuthFailed(f"{where} rejected authentication")
        if status == 403:
            return PermissionDenied(message=f"{where} is forbidden for this identity")
        if status == 404:
            return NotFound(f"{where} was not found")
        if status in (409, 412):
            return Conflict(f"{where} conflicts with current vendor state")
        if status == 429:
            return RateLimited(
                retry_after_s=_retry_after_seconds(response.headers.get("retry-after"), self._clock()),
                message=f"{where} remained rate limited",
            )
        if status >= 500 and idempotency == "non_idempotent":
            return OutcomeUnknown(idempotency_key=_idempotency_key(call.headers))
        if status == 408 or status >= 500:
            return TransientVendorError(f"{where} returned status {status}")
        return VendorContractError(f"{where} returned unexpected status {status}")


def _ssl_context(
    config: ConnectorConfig,
    client_cert_pem: bytes | None,
    client_key_pem: bytes | None,
) -> ssl.SSLContext:
    if config.ca_bundle_pem:
        try:
            context = ssl.create_default_context(cadata=config.ca_bundle_pem)
        except (ssl.SSLError, ValueError) as exc:
            raise ConfigError("ca_bundle_pem is not a valid PEM certificate bundle") from exc
    else:
        context = ssl.create_default_context()
    configured = config.client_cert is not None
    if (config.client_key is not None) != configured:
        raise ConfigError("client_cert and client_key must be configured together")
    if (client_cert_pem is None) != (client_key_pem is None):
        raise ConfigError("client certificate and key must be supplied together")
    if (client_cert_pem is not None) != configured:
        raise ConfigError("client certificate material must match the client_cert and client_key configuration")
    if client_cert_pem is not None and client_key_pem is not None:
        _load_client_chain(context, client_cert_pem, client_key_pem)
    return context


def _load_client_chain(context: ssl.SSLContext, cert_pem: bytes, key_pem: bytes) -> None:
    """Load a client certificate chain.

    The stdlib accepts only file paths, so the PEM pair is written to a private
    temporary file that is removed before this function returns.
    """
    descriptor, path = tempfile.mkstemp(prefix="icuhub-client-", suffix=".pem")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(cert_pem + b"\n" + key_pem)
        context.load_cert_chain(path)
    except (OSError, ValueError):
        raise ConfigError("client certificate or key could not be loaded") from None
    finally:
        os.remove(path)


def build_http(
    config: ConnectorConfig,
    auth: AuthStrategy,
    *,
    transport: httpx2.AsyncBaseTransport | None = None,
    egress_policy: EgressPolicy | None = None,
    resolver: EgressResolver | None = None,
    limiter: Mapping[str, AsyncLimiter] | None = None,
    clock: Clock | None = None,
    extra_hosts: Iterable[str] = (),
    client_cert_pem: bytes | None = None,
    client_key_pem: bytes | None = None,
    quota_hook: Callable[[httpx2.Headers], None] | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> VendorHttp:
    """Build the authenticated vendor client for ``config``.

    ``transport`` replaces the network transport (tests), and token requests
    issued by ``auth`` use it too. ``sleep`` performs retry backoff waits (tests
    inject a recorder so no real time passes). ``limiter`` maps pool names to
    rate limiters; when supplied, every request must name a pool in it. When None,
    requests are unthrottled. ``extra_hosts`` lists additional hostnames or
    explicit origins that absolute URLs may target; ports must match exactly.
    ``egress_policy`` adds exact-host private/loopback exceptions and ``resolver``
    overrides asynchronous DNS resolution. Both are applied at connect time to
    real API and token traffic; injected in-memory transports never perform DNS.
    ``client_cert_pem`` and ``client_key_pem`` carry the client credential
    material resolved from the ``client_cert`` and ``client_key`` references.

    The connector's CA bundle, client certificate, proxy, and timeout are bound
    into ``auth`` so token fetches use the same TLS and proxy settings as vendor
    requests. An auth strategy binds to one connector only.
    """
    base_url = normalize_base_url(config.base_url, allow_plain_http_loopback=config.allow_plain_http_loopback)
    verify = _ssl_context(config, client_cert_pem, client_key_pem)
    policy = (EgressPolicy() if egress_policy is None else egress_policy).with_base_url(
        base_url,
        allow_plain_http_loopback=config.allow_plain_http_loopback,
    )
    if transport is None:
        api_transport = create_egress_transport(
            verify=verify,
            proxy=config.proxy_url,
            policy=policy,
            resolver=resolver,
        )
        token_transport: httpx2.AsyncBaseTransport = create_egress_transport(
            verify=verify,
            proxy=config.proxy_url,
            policy=policy,
            resolver=resolver,
        )
    else:
        api_transport = _pin_injected_network_transport(transport, policy, resolver)
        token_transport = transport
    bind_token_transport(
        auth,
        TokenHttp(
            verify=verify,
            proxy=config.proxy_url,
            timeout_s=config.timeout_s,
            allow_plain_http_loopback=config.allow_plain_http_loopback,
            transport=token_transport,
        ),
    )
    client = httpx2.AsyncClient(
        verify=verify,
        transport=api_transport,
        proxy=config.proxy_url,
        timeout=httpx2.Timeout(config.timeout_s),
        follow_redirects=False,
        trust_env=False,
    )
    return VendorHttp(
        client=client,
        auth=auth,
        base_url=base_url,
        extra_hosts=frozenset(host.lower() for host in extra_hosts),
        allow_plain_http_loopback=config.allow_plain_http_loopback,
        egress_policy=policy,
        limiters=None if limiter is None else dict(limiter),
        clock=clock if clock is not None else utc_now,
        quota_hook=quota_hook,
        sleep=sleep,
    )

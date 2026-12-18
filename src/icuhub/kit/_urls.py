"""URL normalisation and origin checks for vendor HTTP.

Stdlib only. This module MUST NOT import httpx2.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import SplitResult, urljoin, urlsplit, urlunsplit

from icuhub.kit.errors import ConfigError, ConnectorError, UnsafeUrl

__all__ = [
    "Origin",
    "normalize_base_url",
    "normalize_host",
    "is_loopback_host",
    "origin_of",
    "require_https",
    "resolve_request_url",
]

_LOOPBACK_HOSTS = frozenset({"localhost"})
_DEFAULT_PORTS = {"https": 443, "http": 80}
_NUMERIC_HOST_LABEL = re.compile(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)\Z")
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


@dataclass(frozen=True)
class Origin:
    """Scheme, canonical host, and effective port of an absolute URL."""

    scheme: str
    host: str
    port: int


def _split(url: str, error: type[ConnectorError]) -> SplitResult:
    if any(ord(char) < 32 or ord(char) == 127 or char.isspace() for char in url):
        raise error("URL must not contain whitespace or control characters")
    try:
        return urlsplit(url)
    except (UnicodeError, ValueError):
        raise error("URL is malformed") from None


def _normalize_host(host: str, error: type[ConnectorError]) -> str:
    if not host or "%" in host or host.endswith(".."):
        raise error("URL host is invalid or ambiguous")
    host = host[:-1] if host.endswith(".") else host
    if not host:
        raise error("URL host is invalid or ambiguous")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        canonical = address.compressed
        if host.lower() != canonical.lower():
            raise error("IP literals must use their canonical form")
        return canonical

    try:
        canonical = host.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        raise error("URL host is invalid or ambiguous") from None
    labels = canonical.split(".")
    if all(_NUMERIC_HOST_LABEL.fullmatch(label) for label in labels):
        raise error("numeric hosts must be canonical IP literals")
    if len(canonical) > 253 or any(not _DNS_LABEL.fullmatch(label) for label in labels):
        raise error("URL host is invalid or ambiguous")
    if labels[-1].isdigit():
        raise error("numeric hosts must be canonical IP literals")
    return canonical


def normalize_host(host: str) -> str:
    """Return a canonical DNS name or IP literal, rejecting ambiguous host forms."""
    return _normalize_host(host, UnsafeUrl)


def _origin(url: str, error: type[ConnectorError]) -> Origin:
    if "\\" in url or url.startswith("//"):
        raise error("protocol-relative or backslash URLs are not allowed")
    if "#" in url:
        raise error("URL fragments are not allowed")
    parts = _split(url, error)
    scheme = parts.scheme.lower()
    raw_host = parts.hostname or ""
    if scheme not in _DEFAULT_PORTS or not raw_host:
        raise error("URL must be an absolute http or https URL")
    if parts.username is not None or parts.password is not None:
        raise error("URL must not embed credentials")
    host = _normalize_host(raw_host, error)
    if parts.netloc.rsplit("@", 1)[-1].endswith(":"):
        raise error("URL port is invalid")
    try:
        explicit = parts.port
    except ValueError:
        raise error("URL port is invalid") from None
    if explicit == 0:
        raise error("URL port is invalid")
    port = explicit if explicit is not None else _DEFAULT_PORTS[scheme]
    return Origin(scheme=scheme, host=host, port=port)


def _check_scheme(origin: Origin, error: type[ConnectorError], *, allow_plain_http_loopback: bool) -> None:
    if origin.scheme == "https":
        return
    if allow_plain_http_loopback and is_loopback_host(origin.host):
        return
    raise error("plain http is allowed only for loopback hosts when allow_plain_http_loopback is set")


def is_loopback_host(host: str) -> bool:
    if host in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _canonical_url(url: str, error: type[ConnectorError]) -> str:
    parts = _split(url, error)
    origin = _origin(url, error)
    host = f"[{origin.host}]" if ":" in origin.host else origin.host
    if parts.port is not None:
        host = f"{host}:{origin.port}"
    return urlunsplit((origin.scheme, host, parts.path, parts.query, ""))


def origin_of(url: str) -> Origin:
    """Return the canonical origin of an absolute http or https URL."""
    return _origin(url, UnsafeUrl)


def require_https(url: str) -> str:
    """Return ``url`` unchanged when it is an absolute, unambiguous https URL."""
    if _origin(url, ConfigError).scheme != "https":
        raise ConfigError("URL must use https")
    return url


def normalize_base_url(base_url: str, *, allow_plain_http_loopback: bool) -> str:
    """Validate a connector base URL and return its canonical form with a trailing slash."""
    if "?" in base_url or "#" in base_url:
        raise ConfigError("base_url must not contain a query or fragment")
    origin = _origin(base_url, ConfigError)
    _check_scheme(origin, ConfigError, allow_plain_http_loopback=allow_plain_http_loopback)
    normalized = _canonical_url(base_url, ConfigError)
    parts = _split(normalized, ConfigError)
    path = parts.path if parts.path.endswith("/") else f"{parts.path}/"
    return urlunsplit((origin.scheme, parts.netloc, path, "", ""))


def _extra_origin(
    value: str,
    base: Origin,
    *,
    allow_plain_http_loopback: bool,
) -> Origin:
    if "://" in value:
        parts = _split(value, UnsafeUrl)
        if "?" in value or "#" in value or parts.path not in ("", "/"):
            raise UnsafeUrl("extra_hosts entries must contain only an origin")
        origin = _origin(value, UnsafeUrl)
    else:
        if not value or any(char in value for char in "/?#"):
            raise UnsafeUrl("extra_hosts entries must contain only a host and optional port")
        origin = _origin(f"{base.scheme}://{value}", UnsafeUrl)
    _check_scheme(origin, UnsafeUrl, allow_plain_http_loopback=allow_plain_http_loopback)
    return origin


def resolve_request_url(
    base_url: str,
    path_or_url: str,
    *,
    extra_hosts: frozenset[str],
    allow_plain_http_loopback: bool,
) -> str:
    """Resolve a request path or absolute URL against ``base_url``.

    Relative paths join onto ``base_url``. Absolute URLs must equal the complete
    base origin or an entry in ``extra_hosts``. A bare extra-host entry admits
    only the base scheme's default port; an explicit port or origin admits only
    that effective origin. Protocol-relative, backslash, and fragment forms are
    rejected before credentials can be attached.
    """
    if "\\" in path_or_url or path_or_url.startswith("//"):
        raise UnsafeUrl("protocol-relative or backslash URLs are not allowed")
    parts = _split(path_or_url, UnsafeUrl)
    if not parts.scheme and not parts.netloc:
        resolved = urljoin(base_url, path_or_url.lstrip("/"))
        return _canonical_url(resolved, UnsafeUrl)
    target = _origin(path_or_url, UnsafeUrl)
    _check_scheme(target, UnsafeUrl, allow_plain_http_loopback=allow_plain_http_loopback)
    base = _origin(base_url, UnsafeUrl)
    allowed = target == base or any(
        target
        == _extra_origin(
            value,
            base,
            allow_plain_http_loopback=allow_plain_http_loopback,
        )
        for value in extra_hosts
    )
    if not allowed:
        raise UnsafeUrl("absolute URL origin does not match the connector base_url or an allowed extra origin")
    return _canonical_url(path_or_url, UnsafeUrl)

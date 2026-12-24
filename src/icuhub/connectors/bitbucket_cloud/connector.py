"""Bitbucket Cloud personal connector pinned to REST API 2.0."""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from typing import Any, ClassVar
from urllib.parse import quote, unquote, urljoin, urlsplit

from pydantic import BaseModel

from icuhub.connectors.bitbucket_cloud import operations
from icuhub.connectors.bitbucket_cloud.models import BitbucketCloudConfig, VendorResult
from icuhub.kit.auth import AuthStrategy, BasicAuth, BearerToken
from icuhub.kit.connector import Connector, operation
from icuhub.kit.errors import (
    AuthFailed,
    BudgetExhausted,
    ConfigError,
    ConnectorError,
    PaginationLoop,
    VendorContractError,
)
from icuhub.kit.http import HttpResult
from icuhub.kit.paginate import Page
from icuhub.kit.source import (
    SOURCE_ARCHIVE_OPERATION,
    SourceArchive,
    SourceArchiveMetadata,
    SourceArchiveRequest,
    build_source_archive,
    parse_repository,
)
from icuhub.kit.types import CapabilityHealth, HealthReport, Scope

__all__ = ["BitbucketCloud"]

_ARCHIVE_HOST = "bitbucket.org"
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


def _declare_operation(name: str, input_model: type[BaseModel]):
    @operation(name, input_model=input_model, output_model=VendorResult, capability="SourceControl")
    async def execute(connector: BitbucketCloud, args: BaseModel) -> VendorResult:
        """Execute a bounded Bitbucket Cloud REST read."""
        return await operations.execute_operation(connector, name, args)

    return execute


def _secret_text(raw: bytes, label: str, *, ascii_only: bool = False) -> str:
    try:
        value = raw.decode("ascii" if ascii_only else "utf-8")
    except UnicodeDecodeError as exc:
        encoding = "ASCII" if ascii_only else "UTF-8"
        raise ConfigError(f"Bitbucket Cloud {label} must be {encoding}") from exc
    if (
        not value
        or value != value.strip()
        or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise ConfigError(f"Bitbucket Cloud {label} must be non-empty and contain no whitespace or control characters")
    return value


def _commit_id(body: Any) -> str:
    value = body.get("hash") if isinstance(body, dict) else None
    if not isinstance(value, str) or len(value) not in (40, 64) or any(
        char not in "0123456789abcdefABCDEF" for char in value
    ):
        raise VendorContractError("Bitbucket Cloud commit response has no full hexadecimal hash")
    return value.lower()


def _page_values(body: Any) -> list[dict[str, Any]]:
    values = body.get("values") if isinstance(body, dict) else None
    if not isinstance(values, list) or any(not isinstance(value, dict) for value in values):
        raise VendorContractError("Bitbucket Cloud page response must contain an object-valued values array")
    return values


class BitbucketCloud(Connector):
    """Native Bitbucket Cloud reads; no governed writes or webhook support are declared."""

    kind: ClassVar[str] = "bitbucket_cloud"
    version: ClassVar[str] = "0.1.0"
    display_name: ClassVar[str] = "Bitbucket Cloud"
    config_model: ClassVar[type[BitbucketCloudConfig]] = BitbucketCloudConfig
    config: BitbucketCloudConfig
    auth_modes: ClassVar[tuple[str, ...]] = ("BearerToken", "BasicAuth")
    capabilities: ClassVar[tuple[str, ...]] = ("SourceControl",)
    scopes: ClassVar[tuple[Scope, ...]] = (
        Scope(name="repository_read", probe="GET /2.0/repositories/{workspace}", required_by=("SourceControl",)),
        Scope(
            name="pullrequest_read",
            probe="GET /2.0/repositories/{workspace}/{repo_slug}/pullrequests",
            required_by=("SourceControl",),
        ),
    )
    flows: ClassVar[tuple[str, ...]] = ("F-203",)

    for _name, (_input_model, _handler) in operations._OPERATIONS.items():  # noqa: SLF001 - binding contract
        locals()[f"operation_{_name}"] = _declare_operation(_name, _input_model)
    del _name, _input_model, _handler

    def _config(self) -> BitbucketCloudConfig:
        return self.config

    def api_root(self) -> str:
        return self._config().base_url.rstrip("/")

    def rest_url(self, path: str) -> str:
        return f"{self.api_root()}{path}"

    @staticmethod
    def api_headers() -> dict[str, str]:
        return {"Accept": "application/json"}

    async def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
    ) -> HttpResult:
        if path.startswith("/"):
            url = self.rest_url(path)
        elif path.startswith("https://"):
            # Bitbucket's ``next`` is absolute; VendorHttp still enforces the pinned API origin.
            url = path
        else:
            raise ConfigError("Bitbucket Cloud REST paths must be relative or pinned HTTPS URLs")
        return await self.http.request(
            method,
            url,
            params=params,
            headers=self.api_headers(),
            idempotency="safe_read",
        )

    async def pages(
        self,
        path: str,
        params: Mapping[str, Any] | None = None,
    ) -> AsyncIterator[Page]:
        """Follow Bitbucket's absolute ``next`` URLs with origin, loop, and page bounds."""
        config = self._config()
        query: dict[str, Any] | None = {**dict(params or {}), "pagelen": config.page_size}
        target = path
        seen = {target}
        fetched = 0
        while True:
            if fetched >= config.max_pages:
                raise BudgetExhausted(f"pagination of {path} exceeded {config.max_pages} pages")
            result = await self.request("GET", target, params=query)
            fetched += 1
            body = result.json()
            values = _page_values(body)
            if not values:
                return
            yield values, result
            next_url = body.get("next")
            if next_url is None:
                return
            if not isinstance(next_url, str) or not next_url:
                raise VendorContractError("Bitbucket Cloud pagination next must be an absolute URL string")
            if next_url in seen:
                raise PaginationLoop(f"pagination link repeated for {path}")
            seen.add(next_url)
            target = next_url
            query = None

    async def build_auth(self) -> AuthStrategy:
        config = self._config()
        if config.access_token is not None:
            raw = await self.ctx.secrets.resolve(config.access_token)
            return BearerToken(_secret_text(raw, "access token", ascii_only=True))
        assert config.username is not None and config.app_password is not None
        raw = await self.ctx.secrets.resolve(config.app_password)
        return BasicAuth(config.username, _secret_text(raw, "app password"))

    async def check(self) -> HealthReport:
        try:
            response = await self.request("GET", "/user")
            body = response.json()
            if not isinstance(body, dict):
                raise VendorContractError("Bitbucket Cloud identity response must be a JSON object")
        except AuthFailed:
            return HealthReport(
                status="failing",
                capabilities={"SourceControl": CapabilityHealth(status="failing", reason="AuthFailed")},
            )
        except (ConnectorError, OSError, TimeoutError, RuntimeError) as exc:
            reason = type(exc).__name__
            return HealthReport(
                status="degraded",
                capabilities={"SourceControl": CapabilityHealth(status="degraded", reason=reason)},
            )
        return HealthReport(
            status="healthy",
            capabilities={"SourceControl": CapabilityHealth(status="healthy")},
        )

    @staticmethod
    def _archive_redirect(response: HttpResult, repository: str, resolved_ref: str) -> str:
        location = response.headers.get("location")
        if not location:
            raise VendorContractError("Bitbucket Cloud archive redirect has no Location header")
        target = urljoin(str(response.url), location)
        parts = urlsplit(target)
        if parts.username is not None or parts.password is not None or parts.fragment:
            raise VendorContractError("Bitbucket Cloud archive redirect contains forbidden URL components")
        try:
            port = parts.port
        except ValueError as exc:
            raise VendorContractError("Bitbucket Cloud archive redirect has an invalid port") from exc
        if (
            parts.scheme != "https"
            or (parts.hostname or "").rstrip(".").lower() != _ARCHIVE_HOST
            or port not in (None, 443)
        ):
            raise VendorContractError("Bitbucket Cloud archive redirect names an untrusted origin")
        path_parts = [unquote(part) for part in parts.path.split("/") if part]
        if (
            len(path_parts) != 4
            or path_parts[:3] != [*repository.split("/"), "get"]
            or path_parts[3] != f"{resolved_ref}.zip"
        ):
            raise VendorContractError("Bitbucket Cloud archive redirect names a different repository or commit")
        return target

    @operation(
        SOURCE_ARCHIVE_OPERATION,
        input_model=SourceArchiveRequest,
        output_model=SourceArchiveMetadata,
        capability="SourceControl",
        binary=True,
    )
    async def source_archive(self, args: SourceArchiveRequest) -> SourceArchive:
        """Resolve one immutable commit and materialize its bounded native ZIP archive."""
        repository = parse_repository(args.repository, "bitbucket_cloud")
        workspace, repo_slug = repository.split("/")
        repo_path = f"/repositories/{quote(workspace, safe='')}/{quote(repo_slug, safe='')}"
        requested_ref = args.ref or "HEAD"
        commit = await self.request("GET", f"{repo_path}/commit/{quote(requested_ref, safe='')}")
        resolved_ref = _commit_id(commit.json())
        archive_path = f"/{quote(workspace, safe='')}/{quote(repo_slug, safe='')}/get/{resolved_ref}.zip"
        response = await self.http.stream_download_result(
            "GET",
            f"https://{_ARCHIVE_HOST}{archive_path}",
            max_bytes=self._config().max_download_bytes,
            authenticate=True,
            extra_hosts=(_ARCHIVE_HOST,),
            expected=(200, *_REDIRECT_STATUSES),
        )
        if response.status in _REDIRECT_STATUSES:
            target = self._archive_redirect(response, repository, resolved_ref)
            response = await self.http.stream_download_result(
                "GET",
                target,
                max_bytes=self._config().max_download_bytes,
                authenticate=True,
                extra_hosts=(_ARCHIVE_HOST,),
            )
        return build_source_archive(response.content, resolved_ref=resolved_ref, repository=repository)

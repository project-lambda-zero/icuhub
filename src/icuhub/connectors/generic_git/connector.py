"""Generic HTTPS Git connector with a bounded, credential-safe Git CLI helper."""

from __future__ import annotations

import asyncio
import base64
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, ClassVar

from icuhub.connectors.generic_git.models import GenericGitConfig
from icuhub.kit.connector import Connector, operation
from icuhub.kit.errors import (
    AuthFailed,
    BudgetExhausted,
    ConfigError,
    ConnectorError,
    NotFound,
    TransientVendorError,
    VendorContractError,
)
from icuhub.kit.git_transport import PinnedGitTransport
from icuhub.kit.http import EgressPolicy, EgressResolver
from icuhub.kit.source import (
    SOURCE_ARCHIVE_OPERATION,
    ResolvedSourceRef,
    SourceArchive,
    SourceArchiveMetadata,
    SourceArchiveRequest,
    build_source_archive,
)
from icuhub.kit.types import CapabilityHealth, ConnectorConfig, HealthReport

__all__ = ["GenericGit"]

_GIT_STDERR_CAP = 4096
_GIT_STDOUT_CAP = 4096
_GIT_CHUNK = 64 * 1024


class _NoAuth:
    async def apply(self, request_headers: dict[str, str], method: str, url: str) -> None:
        return

    async def refresh(self) -> bool:
        return False


async def _read_stderr(stream: asyncio.StreamReader | None) -> bytes:
    if stream is None:
        return b""
    retained = bytearray()
    while chunk := await stream.read(_GIT_CHUNK):
        if len(retained) < _GIT_STDERR_CAP:
            retained.extend(chunk[: _GIT_STDERR_CAP - len(retained)])
    return bytes(retained)


async def _read_stdout(stream: asyncio.StreamReader | None, max_bytes: int) -> bytes:
    if stream is None:
        return b""
    output = bytearray()
    while chunk := await stream.read(_GIT_CHUNK):
        output.extend(chunk)
        if len(output) > max_bytes:
            raise BudgetExhausted("generic git output exceeded the configured byte cap")
    return bytes(output)


def _resolved_commit(output: bytes) -> str:
    try:
        value = output.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise VendorContractError("git rev-parse returned a non-ASCII commit id") from exc
    if len(value) not in (40, 64) or any(char not in "0123456789abcdef" for char in value):
        raise VendorContractError("git rev-parse did not return one full hexadecimal commit id")
    return value


class GenericGit(Connector):
    """Fetch one fixed HTTPS repository without checkout, submodules, shell, or credential argv."""

    kind: ClassVar[str] = "generic_git"
    version: ClassVar[str] = "0.1.0"
    display_name: ClassVar[str] = "Generic HTTPS Git"
    config_model: ClassVar[type[ConnectorConfig]] = GenericGitConfig
    auth_modes: ClassVar[tuple[str, ...]] = ("BasicAuth",)
    capabilities: ClassVar[tuple[str, ...]] = ("SourceControl",)
    uses_http: ClassVar[bool] = False
    flows: ClassVar[tuple[str, ...]] = ("F-237",)

    def __init__(
        self,
        config: GenericGitConfig,
        ctx: Any,
        *,
        egress_resolver: EgressResolver | None = None,
    ) -> None:
        super().__init__(config, ctx)
        self._authorization: str | None = None
        self._egress_resolver = egress_resolver

    def _config(self) -> GenericGitConfig:
        config = self.config
        assert isinstance(config, GenericGitConfig)
        return config

    async def build_auth(self) -> _NoAuth:
        config = self._config()
        self._authorization = None
        if config.access_token is not None:
            raw = await self.ctx.secrets.resolve(config.access_token)
            try:
                token = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ConfigError("generic_git access token must be UTF-8") from exc
            if not token or any(char in "\r\n\x00" for char in token):
                raise ConfigError("generic_git access token must be non-empty and contain no control characters")
            username = config.username or "oauth2"
            basic = base64.b64encode(f"{username}:{token}".encode()).decode("ascii")
            self._authorization = f"Basic {basic}"
        return _NoAuth()

    def _environment(self, temporary: Path, *, proxy_url: str | None = None) -> dict[str, str]:
        config = self._config()
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(temporary),
            "XDG_CONFIG_HOME": str(temporary),
            "LC_ALL": "C",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ALLOW_PROTOCOL": "https",
        }
        for name in ("SystemRoot", "WINDIR", "PATHEXT"):
            if value := os.environ.get(name):
                env[name] = value
        settings = [
            ("credential.helper", ""),
            ("core.hooksPath", str(temporary / "disabled-hooks")),
            ("core.autocrlf", "false"),
            ("fetch.recurseSubmodules", "false"),
            ("submodule.recurse", "false"),
            ("http.followRedirects", "false"),
            ("protocol.file.allow", "never"),
            ("protocol.http.allow", "never"),
            ("protocol.ssh.allow", "never"),
            ("protocol.git.allow", "never"),
            ("protocol.ext.allow", "never"),
            ("protocol.https.allow", "always"),
        ]
        if proxy_url is not None:
            settings.append(("http.proxy", proxy_url))
            env["HTTPS_PROXY"] = proxy_url
            env["https_proxy"] = proxy_url
        if self._authorization is not None:
            settings.append((f"http.{config.base_url}.extraHeader", f"Authorization: {self._authorization}"))
        env["GIT_CONFIG_COUNT"] = str(len(settings))
        for index, (key, value) in enumerate(settings):
            env[f"GIT_CONFIG_KEY_{index}"] = key
            env[f"GIT_CONFIG_VALUE_{index}"] = value
        return env

    async def _run_git(
        self,
        executable: str,
        args: list[str],
        *,
        cwd: Path,
        env: dict[str, str],
        max_stdout: int,
        stage: str,
    ) -> bytes:
        try:
            process = await asyncio.create_subprocess_exec(
                executable,
                *args,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(cwd),
                env=env,
            )
        except (OSError, ValueError) as exc:
            raise TransientVendorError("generic git executable could not be started") from exc
        stdout_task = asyncio.create_task(_read_stdout(process.stdout, max_stdout))
        stderr_task = asyncio.create_task(_read_stderr(process.stderr))
        try:
            await asyncio.wait_for(
                asyncio.gather(process.wait(), stdout_task, stderr_task),
                timeout=self._config().timeout_s,
            )
        except TimeoutError as exc:
            if process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
            await process.wait()
            await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
            raise TransientVendorError(f"generic git {stage} timed out") from exc
        except (Exception, asyncio.CancelledError):
            if process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
            await process.wait()
            await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
            raise
        stdout = stdout_task.result()
        stderr = stderr_task.result().decode("utf-8", errors="replace").lower()
        if process.returncode != 0:
            if any(text in stderr for text in ("authentication failed", "invalid username or password", "401", "403")):
                raise AuthFailed("generic git authentication failed")
            if any(text in stderr for text in ("repository not found", "couldn't find remote ref", "not found")):
                raise NotFound("generic git repository or ref was not found")
            raise TransientVendorError(f"generic git {stage} failed")
        return stdout

    async def _resolve(self, ref: str | None, *, archive: bool) -> tuple[str, bytes | None]:
        config = self._config()
        requested_ref = ref or config.default_ref or "HEAD"
        executable = shutil.which("git")
        if executable is None:
            raise TransientVendorError("generic git executable is unavailable")
        policy = EgressPolicy().with_base_url(
            config.base_url,
            allow_plain_http_loopback=config.allow_plain_http_loopback,
        )
        temporary_root = Path(tempfile.gettempdir())
        temporary_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        async with PinnedGitTransport(
            config.base_url,
            policy=policy,
            resolver=self._egress_resolver,
            timeout_s=config.timeout_s,
        ) as transport:
            with tempfile.TemporaryDirectory(prefix="icuhub-source-", dir=temporary_root) as raw_directory:
                temporary = Path(raw_directory)
                repository_dir = temporary / "repository"
                repository_dir.mkdir()
                env = self._environment(temporary, proxy_url=transport.proxy_url)
                await self._run_git(
                    executable,
                    ["init", "--quiet", "--no-template", "."],
                    cwd=repository_dir,
                    env=env,
                    max_stdout=_GIT_STDOUT_CAP,
                    stage="init",
                )
                await self._run_git(
                    executable,
                    ["remote", "add", "origin", config.base_url],
                    cwd=repository_dir,
                    env=env,
                    max_stdout=_GIT_STDOUT_CAP,
                    stage="remote configuration",
                )
                await self._run_git(
                    executable,
                    ["fetch", "--depth=1", "--no-tags", "--", "origin", requested_ref],
                    cwd=repository_dir,
                    env=env,
                    max_stdout=_GIT_STDOUT_CAP,
                    stage="fetch",
                )
                resolved_ref = _resolved_commit(
                    await self._run_git(
                        executable,
                        ["rev-parse", "--verify", "FETCH_HEAD^{commit}"],
                        cwd=repository_dir,
                        env=env,
                        max_stdout=_GIT_STDOUT_CAP,
                        stage="commit resolution",
                    )
                )
                if not archive:
                    return resolved_ref, None
                content = await self._run_git(
                    executable,
                    ["archive", "--format=zip", "FETCH_HEAD"],
                    cwd=repository_dir,
                    env=env,
                    max_stdout=config.archive_max_bytes,
                    stage="archive",
                )
                return resolved_ref, content

    @operation(
        "resolve_ref",
        input_model=SourceArchiveRequest,
        output_model=ResolvedSourceRef,
        capability="SourceControl",
    )
    async def resolve_ref(self, args: SourceArchiveRequest) -> ResolvedSourceRef:
        """Resolve the configured repository's branch, tag, or commit without archive bytes."""
        if args.repository is not None:
            raise ConfigError("generic_git uses its configured base_url; repository must be null")
        requested_ref = args.ref or self._config().default_ref or "HEAD"
        resolved_ref, _ = await self._resolve(args.ref, archive=False)
        return ResolvedSourceRef(
            repository=self._config().base_url,
            requested_ref=requested_ref,
            resolved_ref=resolved_ref,
        )

    @operation(
        SOURCE_ARCHIVE_OPERATION,
        input_model=SourceArchiveRequest,
        output_model=SourceArchiveMetadata,
        capability="SourceControl",
        binary=True,
    )
    async def source_archive(self, args: SourceArchiveRequest) -> SourceArchive:
        """Fetch and ZIP one commit with bounded stdout and no checkout or submodules."""
        if args.repository is not None:
            raise ConfigError("generic_git uses its configured base_url; repository must be null")
        resolved_ref, content = await self._resolve(args.ref, archive=True)
        assert content is not None
        return build_source_archive(content, resolved_ref=resolved_ref, repository=self._config().base_url)

    async def check(self) -> HealthReport:
        try:
            await self._resolve(None, archive=False)
        except (ConnectorError, OSError, TimeoutError, RuntimeError):
            return HealthReport(
                status="degraded",
                capabilities={"SourceControl": CapabilityHealth(status="degraded", reason="source resolution failed")},
            )
        return HealthReport(status="healthy", capabilities={"SourceControl": CapabilityHealth(status="healthy")})

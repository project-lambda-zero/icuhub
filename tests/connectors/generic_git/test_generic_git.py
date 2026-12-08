"""Deterministic generic_git validation, subprocess, and archive tests."""

from __future__ import annotations

import asyncio
import base64
import io
import os
import shutil
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

from icuhub.api.mcp import _json_operations
from icuhub.connectors import CONNECTORS
from icuhub.connectors.generic_git import GenericGit, GenericGitConfig
from icuhub.kit.errors import BudgetExhausted, ConfigError, TransientVendorError, UnsafeUrl
from icuhub.kit.source import SourceArchiveRequest, build_source_archive
from icuhub.kit.testing import RouteTransport, make_connector

SHA = "c" * 40
SECRET = "generic-git-secret"
URL = "https://scm.example/group/project.git"


def _zip() -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("project-main/README.md", "source\n")
    return output.getvalue()


ZIP = _zip()
PUBLIC_IP = "93.184.216.34"


async def _public_resolver(host: str, port: int) -> list[str]:
    assert (host, port) == ("scm.example", 443)
    return [PUBLIC_IP]


def _connector(**config: Any) -> GenericGit:
    connector = make_connector(
        GenericGit,
        {
            "base_url": URL,
            "username": "git-user",
            "access_token": {"ref": "token"},
            "default_ref": "main",
            **config,
        },
        RouteTransport({}),
        {"token": SECRET.encode()},
    )
    assert isinstance(connector, GenericGit)
    connector._egress_resolver = _public_resolver
    return connector


def test_generic_git_archive_has_no_secret_in_argv_and_scopes_auth_to_exact_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connector = _connector()
    calls: list[tuple[list[str], dict[str, str], str]] = []

    async def fake_run(
        executable: str,
        args: list[str],
        *,
        cwd: Path,
        env: dict[str, str],
        max_stdout: int,
        stage: str,
    ) -> bytes:
        del executable, cwd, max_stdout
        calls.append((args, env, stage))
        if args[0] == "rev-parse":
            return f"{SHA}\n".encode()
        if args[0] == "archive":
            return ZIP
        return b""

    monkeypatch.setattr(connector, "_run_git", fake_run)
    archive = asyncio.run(connector.source_archive(SourceArchiveRequest()))

    assert archive.content == ZIP
    assert archive.resolved_ref == SHA
    assert calls[2][0] == ["fetch", "--depth=1", "--no-tags", "--", "origin", "main"]
    assert calls[3][0] == ["rev-parse", "--verify", "FETCH_HEAD^{commit}"]
    assert calls[4][0] == ["archive", "--format=zip", "FETCH_HEAD"]
    for args, env, _ in calls:
        assert all(SECRET not in argument for argument in args)
        assert env["GIT_TERMINAL_PROMPT"] == "0"
        assert env["GIT_ALLOW_PROTOCOL"] == "https"
        assert env["GIT_CONFIG_VALUE_4"] == "false"
        basic = base64.b64encode(f"git-user:{SECRET}".encode()).decode()
        secret_values = [key for key, value in env.items() if basic in value]
        assert len(secret_values) == 1
        auth_index = secret_values[0].removeprefix("GIT_CONFIG_VALUE_")
        assert env[f"GIT_CONFIG_KEY_{auth_index}"] == f"http.{URL}.extraHeader"


def test_generic_git_resolve_ref_is_mcp_safe_but_archive_is_not(monkeypatch: pytest.MonkeyPatch) -> None:
    connector = _connector()

    async def fake_run(
        executable: str,
        args: list[str],
        *,
        cwd: Path,
        env: dict[str, str],
        max_stdout: int,
        stage: str,
    ) -> bytes:
        del executable, cwd, env, max_stdout, stage
        return f"{SHA}\n".encode() if args[0] == "rev-parse" else b""

    monkeypatch.setattr(connector, "_run_git", fake_run)
    resolved = asyncio.run(connector.resolve_ref(SourceArchiveRequest(ref="tags/v1")))

    assert resolved.requested_ref == "tags/v1"
    assert resolved.resolved_ref == SHA
    assert set(_json_operations(GenericGit)) == {"resolve_ref"}
    assert CONNECTORS["generic_git"] is GenericGit


@pytest.mark.parametrize("base_url", ["https://127.0.0.1/group/project.git", "https://[::1]/group/project.git"])
def test_generic_git_literal_loopback_never_starts_git(monkeypatch: pytest.MonkeyPatch, base_url: str) -> None:
    connector = _connector(base_url=base_url)
    calls: list[list[str]] = []

    async def fake_run(executable: str, args: list[str], **kwargs: Any) -> bytes:
        calls.append(args)
        return b""

    monkeypatch.setattr(connector, "_run_git", fake_run)
    with pytest.raises(UnsafeUrl):
        asyncio.run(connector.resolve_ref(SourceArchiveRequest()))
    assert calls == []


def test_generic_git_dns_rebinding_blocks_the_next_operation_without_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connector = _connector()
    answers = [PUBLIC_IP]
    calls: list[tuple[list[str], dict[str, str]]] = []

    async def resolver(host: str, port: int) -> list[str]:
        assert (host, port) == ("scm.example", 443)
        return list(answers)

    async def fake_run(
        executable: str,
        args: list[str],
        *,
        env: dict[str, str],
        **kwargs: Any,
    ) -> bytes:
        calls.append((args, env))
        return f"{SHA}\n".encode() if args[0] == "rev-parse" else b""

    connector._egress_resolver = resolver
    monkeypatch.setattr(connector, "_run_git", fake_run)

    async def scenario() -> None:
        await connector.resolve_ref(SourceArchiveRequest())
        answers[:] = ["127.0.0.1"]
        with pytest.raises(UnsafeUrl, match="loopback egress"):
            await connector.resolve_ref(SourceArchiveRequest())

    asyncio.run(scenario())
    assert len(calls) == 4
    for _, env in calls:
        proxy_settings = [
            value
            for key, value in env.items()
            if key.startswith("GIT_CONFIG_KEY_") and value == "http.proxy"
        ]
        assert len(proxy_settings) == 1
        assert env["HTTPS_PROXY"].startswith("http://127.0.0.1:")


def test_generic_git_rejects_repository_override() -> None:
    connector = _connector()
    with pytest.raises(ConfigError, match="repository must be null"):
        asyncio.run(connector.source_archive(SourceArchiveRequest(repository="other/repo")))


@pytest.mark.parametrize(
    "url",
    [
        "http://scm.example/group/project.git",
        "ssh://git@scm.example/group/project.git",
        "file:///tmp/project.git",
        "https://token@scm.example/group/project.git",
        "https://scm.example/group/project.git?token=secret",
        "https://scm.example/group/project.git#fragment",
    ],
)
def test_generic_git_rejects_unsafe_clone_urls(url: str) -> None:
    with pytest.raises(ValueError):
        GenericGitConfig(base_url=url)


@pytest.mark.parametrize("ref", ["-c", "main:refs/heads/main", "main..other", "bad ref", "refs//main"])
def test_ref_validation_rejects_options_refspecs_and_malformed_refs(ref: str) -> None:
    with pytest.raises(ValueError):
        SourceArchiveRequest(ref=ref)


def test_generic_git_rejects_ignored_auth_tls_and_proxy_settings() -> None:
    with pytest.raises(ValueError, match="username requires access_token"):
        GenericGitConfig(base_url=URL, username="user")
    with pytest.raises(ValueError, match="ca_bundle_pem or proxy_url"):
        GenericGitConfig(base_url=URL, ca_bundle_pem="certificate")
    with pytest.raises(ValueError, match="ca_bundle_pem or proxy_url"):
        GenericGitConfig(base_url=URL, proxy_url="https://proxy.example")


def test_subprocess_output_cap_kills_the_child() -> None:
    connector = _connector()
    with pytest.raises(BudgetExhausted):
        asyncio.run(
            connector._run_git(
                sys.executable,
                ["-c", "print('x' * 1024)"],
                cwd=Path.cwd(),
                env=dict(os.environ),
                max_stdout=8,
                stage="archive",
            )
        )


def test_subprocess_timeout_is_a_typed_vendor_failure() -> None:
    connector = _connector(timeout_s=0.02)
    with pytest.raises(TransientVendorError, match="timed out"):
        asyncio.run(
            connector._run_git(
                sys.executable,
                ["-c", "import time; time.sleep(5)"],
                cwd=Path.cwd(),
                env=dict(os.environ),
                max_stdout=8,
                stage="fetch",
            )
        )


def test_real_local_git_archive_logic_uses_no_network(tmp_path: Path) -> None:
    executable = shutil.which("git")
    if executable is None:
        pytest.skip("git is not installed")
    connector = _connector()
    env = connector._environment(tmp_path)

    async def materialize() -> bytes:
        await connector._run_git(
            executable,
            ["init", "--quiet", "--no-template", "."],
            cwd=tmp_path,
            env=env,
            max_stdout=128,
            stage="init",
        )
        (tmp_path / "source.txt").write_bytes(b"local source\n")
        await connector._run_git(
            executable,
            ["add", "--", "source.txt"],
            cwd=tmp_path,
            env=env,
            max_stdout=128,
            stage="add",
        )
        await connector._run_git(
            executable,
            [
                "-c",
                "user.name=ICUHUB Test",
                "-c",
                "user.email=icuhub@example.invalid",
                "commit",
                "--quiet",
                "--no-gpg-sign",
                "-m",
                "initial",
            ],
            cwd=tmp_path,
            env=env,
            max_stdout=128,
            stage="commit",
        )
        commit = await connector._run_git(
            executable,
            ["rev-parse", "HEAD"],
            cwd=tmp_path,
            env=env,
            max_stdout=128,
            stage="resolve",
        )
        content = await connector._run_git(
            executable,
            ["archive", "--format=zip", "HEAD"],
            cwd=tmp_path,
            env=env,
            max_stdout=1024,
            stage="archive",
        )
        archive = build_source_archive(content, resolved_ref=commit.decode().strip(), repository=URL)
        return archive.content

    content = asyncio.run(materialize())
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        assert archive.read("source.txt") == b"local source\n"

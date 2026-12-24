"""Real vendor enrollment, resource selection, rotation, revocation, and secret redaction."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import ssl
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import delete, select

from icuhub.connectors.gitlab import GitLab
from icuhub.connectors.jira_cloud import JiraCloud
from icuhub.core.connections import create_connection, get_connection
from icuhub.core.credentials import CredentialNotFound
from icuhub.core.services import configure
from icuhub.core.vendor_oauth import VendorOAuthService, refresh_coordinator_for_session
from icuhub.kit.auth import OAuth2RefreshToken, TokenHttp, bind_token_transport
from icuhub.kit.errors import TransientVendorError
from icuhub.kit.oauth import OAuthAttemptError
from icuhub.kit.testing import RouteTransport
from icuhub.kit.types import SecretRef
from icuhub.settings import Settings
from icuhub.storage.db import session_scope
from icuhub.storage.models import Credential, Tenant
from icuhub.storage.vendor_oauth_models import VendorOAuthAttempt, VendorOAuthGrant
from tests.core.helpers import caller_for, ensure_end_user

HUB = "https://hub.example.test"
AILA = "https://aila.example.test"
CALLBACK = "/v1/oauth/vendor/{kind}/callback"


def _services(transport: RouteTransport, kek: Path, registry: dict[str, Any]) -> Any:
    if not kek.exists():
        kek.write_bytes(os.urandom(32))
    return configure(
        Settings(
            database_url=os.environ["ICUHUB_DATABASE_URL"],
            kek_provider="file",
            kek_file_path=kek,
            public_base_url=HUB,
            aila_origin=AILA,
        ),
        registry=registry,
        transport=transport,
    )


async def _create(services: Any, registry: dict[str, Any], tenant_id: uuid.UUID, kind: str, config: dict[str, Any]) -> Any:
    async with session_scope(tenant_id) as session:
        session.add(Tenant(id=tenant_id, slug=f"t-{tenant_id.hex[:8]}", display_name="T"))
        await ensure_end_user(session, tenant_id)
        return await create_connection(
            session,
            caller_for(tenant_id),
            kind=kind,
            slug=kind,
            display_name=kind,
            config=config,
            secrets={"client_secret": "client-secret"},
            registry=registry,
            broker=services.broker,
        )


def _state(url: str) -> str:
    return parse_qs(urlsplit(url).query)["state"][0]


async def _enrolled_gitlab(
    tmp_path: Path,
    transport: RouteTransport,
    revoke_handler: Any,
) -> tuple[Any, VendorOAuthService, uuid.UUID, Any]:
    def token(request: Any) -> dict[str, Any]:
        return {"status": 200, "json": {"access_token": "at-1", "refresh_token": "rt-1", "expires_in": 3600}}

    for key, handler in (("POST", "/oauth/token"), token), (("POST", "/oauth/revoke"), revoke_handler):
        transport._routes[key] = handler
    registry = {"gitlab": GitLab}
    services = _services(transport, tmp_path / "kek", registry)
    service = VendorOAuthService(services.broker, registry, public_base_url=HUB, transport=transport)
    tenant_id = uuid.uuid4()
    connection = await _create(
        services,
        registry,
        tenant_id,
        "gitlab",
        {
            "base_url": "https://gitlab.com/api/v4",
            "auth_method": "oauth2_authorization_code",
            "principal_kind": "oauth",
            "client_id": "client-id",
        },
    )
    async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
        started = await service.authorize(session, caller_for(tenant_id), connection.id, {})
    assert await service.callback(kind="gitlab", state=_state(started.authorization_url), code="vendor-code", error="") == "authorized"
    return services, service, tenant_id, connection


def test_jira_callback_requires_selected_accessible_resource_and_revokes(
    tmp_path: Path,
    clean_database: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    posts: list[dict[str, Any]] = []

    def token(request: Any) -> dict[str, Any]:
        posts.append(json.loads(request.content))
        return {"status": 200, "json": {"access_token": "at-1", "refresh_token": "rt-1", "expires_in": 3600}}

    transport = RouteTransport(
        {
            ("POST", "/oauth/token"): token,
            ("GET", "/oauth/token/accessible-resources"): {
                "status": 200,
                "json": [
                    {"id": "other-cloud", "url": "https://other.atlassian.net", "name": "Other", "scopes": []},
                    {
                        "id": "cloud-1",
                        "url": "https://selected.atlassian.net",
                        "name": "Selected",
                        "scopes": ["read:jira-work", "write:jira-work"],
                    },
                ],
            },
            ("GET", "/ex/jira/cloud-1/rest/api/3/myself"): {"status": 200, "json": {"accountId": "owner"}},
        }
    )
    registry = {"jira_cloud": JiraCloud}

    async def scenario() -> None:
        services = _services(transport, tmp_path / "kek", registry)
        service = VendorOAuthService(services.broker, registry, public_base_url=HUB, transport=transport)
        tenant_id = uuid.uuid4()
        connection = await _create(
            services,
            registry,
            tenant_id,
            "jira_cloud",
            {
                "base_url": "https://api.atlassian.com",
                "auth_method": "oauth2_3lo",
                "cloud_id": "cloud-1",
                "client_id": "client-id",
            },
        )
        async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
            started = await service.authorize(session, caller_for(tenant_id), connection.id, {})
            assert set(started.__dict__) == {"authorization_url", "attempt_id", "expires_at"}
            query = parse_qs(urlsplit(started.authorization_url).query)
            assert query["redirect_uri"] == [f"{HUB}/v1/oauth/vendor/jira_cloud/callback"]
            assert query["scope"] == ["read:jira-work write:jira-work manage:jira-webhook offline_access"]
            assert "code_challenge" not in query
            current = await get_connection(session, caller_for(tenant_id), connection.id)
            assert current.status == "paused"

        outcome = await service.callback(kind="jira_cloud", state=_state(started.authorization_url), code="vendor-code", error="")
        assert outcome == "authorized"
        assert posts[0]["code"] == "vendor-code"
        assert posts[0]["redirect_uri"] == f"{HUB}/v1/oauth/vendor/jira_cloud/callback"

        async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
            current = await get_connection(session, caller_for(tenant_id), connection.id)
            assert current.status == "active"
            assert current.config_json["base_url"] == "https://api.atlassian.com/ex/jira/cloud-1"
            assert "refresh_token" not in current.config_json
            attempt = await session.scalar(select(VendorOAuthAttempt).where(VendorOAuthAttempt.connection_id == connection.id))
            grant = await session.scalar(select(VendorOAuthGrant).where(VendorOAuthGrant.connection_id == connection.id))
            assert attempt is not None and attempt.state == "active"
            assert grant is not None and grant.state == "active"
            assert grant.resource_json["cloud_id"] == "cloud-1"
            persisted = await services.broker.resolve(
                tenant_id,
                SecretRef(ref=grant.refresh_token_ref),
                owner_user_id=connection.owner_user_id,
                connection_id=connection.id,
                field_name="refresh_token",
                session=session,
            )
            assert persisted == b"rt-1"
            await service.revoke(session, caller_for(tenant_id), connection.id)
            assert current.status == "disabled"
            assert grant.state == "revoked"

        with pytest.raises(OAuthAttemptError):
            await service.callback(kind="jira_cloud", state=_state(started.authorization_url), code="vendor-code", error="")

    caplog.set_level(logging.DEBUG)
    asyncio.run(scenario())
    logged = "\n".join(record.getMessage() for record in caplog.records)
    for secret in ("vendor-code", "client-secret", "rt-1", "at-1"):
        assert secret not in logged


def test_gitlab_pkce_refresh_single_flight_and_vendor_revocation(
    tmp_path: Path,
    clean_database: None,
) -> None:
    authorization_posts: list[dict[str, str]] = []
    refresh_posts: list[dict[str, str]] = []
    revoked: list[dict[str, str]] = []

    def form(request: Any) -> dict[str, str]:
        return {key: values[0] for key, values in parse_qs(request.content.decode("utf-8")).items()}

    def token(request: Any) -> dict[str, Any]:
        payload = form(request)
        if payload["grant_type"] == "authorization_code":
            authorization_posts.append(payload)
            return {"status": 200, "json": {"access_token": "at-1", "refresh_token": "rt-1", "expires_in": 3600}}
        refresh_posts.append(payload)
        return {"status": 200, "json": {"access_token": "at-2", "refresh_token": "rt-2", "expires_in": 3600}}

    def revoke(request: Any) -> dict[str, Any]:
        revoked.append(form(request))
        return {"status": 200, "json": {}}

    transport = RouteTransport({("POST", "/oauth/token"): token, ("POST", "/oauth/revoke"): revoke})
    registry = {"gitlab": GitLab}

    async def scenario() -> None:
        services = _services(transport, tmp_path / "kek", registry)
        service = VendorOAuthService(services.broker, registry, public_base_url=HUB, transport=transport)
        tenant_id = uuid.uuid4()
        connection = await _create(
            services,
            registry,
            tenant_id,
            "gitlab",
            {
                "base_url": "https://gitlab.com/api/v4",
                "auth_method": "oauth2_authorization_code",
                "principal_kind": "oauth",
                "client_id": "client-id",
            },
        )
        async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
            started = await service.authorize(session, caller_for(tenant_id), connection.id, {})
            query = parse_qs(urlsplit(started.authorization_url).query)
            assert query["code_challenge_method"] == ["S256"]
            assert query["code_challenge"]
            assert "code_verifier" not in query
            assert query["redirect_uri"] == [f"{HUB}/v1/oauth/vendor/gitlab/callback"]

        assert await service.callback(kind="gitlab", state=_state(started.authorization_url), code="vendor-code", error="") == "authorized"
        assert authorization_posts[0]["code_verifier"]
        assert authorization_posts[0]["redirect_uri"] == f"{HUB}/v1/oauth/vendor/gitlab/callback"

        async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
            grant = await session.scalar(select(VendorOAuthGrant).where(VendorOAuthGrant.connection_id == connection.id))
            assert grant is not None
            grant.access_expires_at = datetime.now(UTC) - timedelta(minutes=1)

        async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
            current = await get_connection(session, caller_for(tenant_id), connection.id)
            auth_one = OAuth2RefreshToken(
                token_url="https://gitlab.com/oauth/token",
                client_id="client-id",
                client_secret="client-secret",
                coordinator=refresh_coordinator_for_session(services.broker, current, session),
                token_payload="form",
            )
            auth_two = OAuth2RefreshToken(
                token_url="https://gitlab.com/oauth/token",
                client_id="client-id",
                client_secret="client-secret",
                coordinator=refresh_coordinator_for_session(services.broker, current, session),
                token_payload="form",
            )
            bound = TokenHttp(verify=ssl.create_default_context(), proxy=None, timeout_s=30, transport=transport)
            bind_token_transport(auth_one, bound)
            bind_token_transport(auth_two, bound)
            first: dict[str, str] = {}
            second: dict[str, str] = {}
            await asyncio.gather(
                auth_one.apply(first, "GET", "https://gitlab.com/api/v4/user"),
                auth_two.apply(second, "GET", "https://gitlab.com/api/v4/user"),
            )
            assert first["Authorization"] == second["Authorization"] == "Bearer at-2"

        assert len(refresh_posts) == 1
        assert refresh_posts[0]["refresh_token"] == "rt-1"
        assert refresh_posts[0]["redirect_uri"] == f"{HUB}/v1/oauth/vendor/gitlab/callback"

        async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
            grant = await session.scalar(select(VendorOAuthGrant).where(VendorOAuthGrant.connection_id == connection.id))
            assert grant is not None and grant.state == "active" and grant.version == 1
            persisted = await services.broker.resolve(
                tenant_id,
                SecretRef(ref=grant.refresh_token_ref),
                owner_user_id=connection.owner_user_id,
                connection_id=connection.id,
                field_name="refresh_token",
                session=session,
            )
            assert persisted == b"rt-2"
            await service.revoke(session, caller_for(tenant_id), connection.id)
            assert grant.state == "revoked"

        assert revoked == [
            {
                "client_id": "client-id",
                "client_secret": "client-secret",
                "token": "rt-2",
            }
        ]

    asyncio.run(scenario())


def test_remote_revocation_failure_cannot_roll_back_local_erasure(tmp_path: Path, clean_database: None) -> None:
    vendor_body = "vendor-private-response-canary"
    remote_calls: list[Any] = []

    def revoke(request: Any) -> dict[str, Any]:
        remote_calls.append(request)
        return {"status": 500, "json": {"detail": vendor_body}}

    async def scenario() -> None:
        transport = RouteTransport({})
        services, service, tenant_id, connection = await _enrolled_gitlab(tmp_path, transport, revoke)
        with pytest.raises(TransientVendorError) as caught:
            async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
                await service.revoke(session, caller_for(tenant_id), connection.id)
        assert str(caught.value) == "vendor OAuth remote revocation could not be confirmed; local access is disabled"
        assert vendor_body not in str(caught.value)
        assert len(remote_calls) == 1

        async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
            current = await get_connection(session, caller_for(tenant_id), connection.id)
            grant = await session.scalar(select(VendorOAuthGrant).where(VendorOAuthGrant.connection_id == connection.id))
            assert current.status == "disabled"
            assert grant is not None
            assert grant.state == "revoked"
            assert grant.revoked_at is not None
            assert grant.error_class == "RemoteRevocationFailed"
            for field_name, ref, old in (
                ("refresh_token", grant.refresh_token_ref, b"rt-1"),
                ("access_token", grant.access_token_ref, b"at-1"),
            ):
                erased = await services.broker.resolve(
                    tenant_id,
                    SecretRef(ref=ref),
                    owner_user_id=connection.owner_user_id,
                    connection_id=connection.id,
                    field_name=field_name,
                    session=session,
                )
                assert len(erased) == 48
                assert erased != old

    asyncio.run(scenario())


def test_missing_oauth_credential_still_disables_and_revokes_locally(tmp_path: Path, clean_database: None) -> None:
    remote_calls: list[Any] = []

    def revoke(request: Any) -> dict[str, Any]:
        remote_calls.append(request)
        return {"status": 200, "json": {}}

    async def scenario() -> None:
        transport = RouteTransport({})
        services, service, tenant_id, connection = await _enrolled_gitlab(tmp_path, transport, revoke)
        async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
            grant = await session.scalar(select(VendorOAuthGrant).where(VendorOAuthGrant.connection_id == connection.id))
            assert grant is not None
            credential_id = uuid.UUID(grant.refresh_token_ref.removeprefix("cred:"))
            result = await session.execute(delete(Credential).where(Credential.id == credential_id))
            assert result.rowcount == 1

        with pytest.raises(TransientVendorError) as caught:
            async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
                await service.revoke(session, caller_for(tenant_id), connection.id)
        assert "Credential not found" not in str(caught.value)
        assert remote_calls == []

        async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
            current = await get_connection(session, caller_for(tenant_id), connection.id)
            grant = await session.scalar(select(VendorOAuthGrant).where(VendorOAuthGrant.connection_id == connection.id))
            assert current.status == "disabled"
            assert grant is not None
            assert grant.state == "revoked"
            assert grant.error_class == "CredentialResolutionFailed"
            with pytest.raises(CredentialNotFound):
                await services.broker.resolve(
                    tenant_id,
                    SecretRef(ref=grant.refresh_token_ref),
                    owner_user_id=connection.owner_user_id,
                    connection_id=connection.id,
                    field_name="refresh_token",
                    session=session,
                )
            erased_access = await services.broker.resolve(
                tenant_id,
                SecretRef(ref=grant.access_token_ref),
                owner_user_id=connection.owner_user_id,
                connection_id=connection.id,
                field_name="access_token",
                session=session,
            )
            assert len(erased_access) == 48
            assert erased_access != b"at-1"

    asyncio.run(scenario())


def test_pending_denied_expired_and_exchange_failed_states(tmp_path: Path, clean_database: None) -> None:
    transport = RouteTransport({("POST", "/oauth/token"): {"status": 400, "json": {"error": "invalid_grant"}}})
    registry = {"jira_cloud": JiraCloud}

    async def scenario() -> None:
        services = _services(transport, tmp_path / "kek", registry)
        service = VendorOAuthService(services.broker, registry, public_base_url=HUB, transport=transport)
        tenant_id = uuid.uuid4()
        connection = await _create(
            services,
            registry,
            tenant_id,
            "jira_cloud",
            {
                "base_url": "https://api.atlassian.com",
                "auth_method": "oauth2_3lo",
                "cloud_id": "cloud-1",
                "client_id": "client-id",
            },
        )
        async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
            denied = await service.authorize(session, caller_for(tenant_id), connection.id, {})
        assert await service.callback(kind="jira_cloud", state=_state(denied.authorization_url), code="", error="access_denied") == "cancelled"

        async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
            attempt = await session.get(VendorOAuthAttempt, uuid.UUID(denied.attempt_id))
            assert attempt is not None and attempt.state == "denied"
            expired = await service.authorize(session, caller_for(tenant_id), connection.id, {})
            row = await session.get(VendorOAuthAttempt, uuid.UUID(expired.attempt_id))
            assert row is not None
            row.created_at = datetime.now(UTC) - timedelta(minutes=20)
            row.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        assert await service.callback(kind="jira_cloud", state=_state(expired.authorization_url), code="unused", error="") == "failed"

        async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
            attempt = await session.get(VendorOAuthAttempt, uuid.UUID(expired.attempt_id))
            assert attempt is not None and attempt.state == "expired"
            failed = await service.authorize(session, caller_for(tenant_id), connection.id, {})
        assert await service.callback(kind="jira_cloud", state=_state(failed.authorization_url), code="rejected-code", error="") == "failed"

        async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
            attempt = await session.get(VendorOAuthAttempt, uuid.UUID(failed.attempt_id))
            current = await get_connection(session, caller_for(tenant_id), connection.id)
            assert attempt is not None and attempt.state == "exchange_failed"
            assert attempt.error_class == "AuthFailed"
            assert current.status == "paused"
            assert await session.scalar(select(VendorOAuthGrant).where(VendorOAuthGrant.connection_id == connection.id)) is None

    asyncio.run(scenario())

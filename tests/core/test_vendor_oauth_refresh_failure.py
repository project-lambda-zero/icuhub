"""Refresh persistence failures never adopt an undurable access token."""

from __future__ import annotations

import asyncio
import os
import ssl
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest
from sqlalchemy import select

from icuhub.connectors.gitlab import GitLab
from icuhub.core.connections import create_connection
from icuhub.core.credentials import CredentialBroker, CredentialError
from icuhub.core.services import configure
from icuhub.core.vendor_oauth import refresh_coordinator_for_session
from icuhub.kit.auth import OAuth2RefreshToken, TokenHttp, bind_token_transport
from icuhub.kit.connector import Connector
from icuhub.kit.errors import RefreshTokenNotPersisted
from icuhub.kit.testing import RouteTransport
from icuhub.kit.types import SecretRef
from icuhub.settings import Settings
from icuhub.storage.db import session_scope
from icuhub.storage.models import Tenant
from icuhub.storage.vendor_oauth_models import VendorOAuthGrant
from tests.core.helpers import caller_for, ensure_end_user


class _FailingRotateBroker:
    def __init__(self, real: Any) -> None:
        self._real = real

    async def resolve(self, *args: Any, **kwargs: Any) -> bytes:
        return await self._real.resolve(*args, **kwargs)

    async def rotate(self, *args: Any, **kwargs: Any) -> SecretRef:
        raise CredentialError("synthetic persistence failure")


def test_refresh_rotation_persistence_failure_fails_closed(tmp_path: Path, clean_database: None) -> None:
    transport = RouteTransport(
        {
            ("POST", "/oauth/token"): {
                "status": 200,
                "json": {"access_token": "new-access", "refresh_token": "new-refresh", "expires_in": 3600},
            }
        }
    )

    async def scenario() -> None:
        kek = tmp_path / "kek"
        kek.write_bytes(os.urandom(32))
        registry: dict[str, type[Connector]] = {"gitlab": GitLab}
        services = configure(
            Settings(database_url=os.environ["ICUHUB_DATABASE_URL"], kek_provider="file", kek_file_path=kek),
            registry=registry,
            transport=transport,
        )
        tenant_id = uuid.uuid4()
        async with session_scope(tenant_id) as session:
            session.add(Tenant(id=tenant_id, slug=f"t-{tenant_id.hex[:8]}", display_name="T"))
            await ensure_end_user(session, tenant_id)
            connection = await create_connection(
                session,
                caller_for(tenant_id),
                kind="gitlab",
                slug="gitlab",
                display_name="GitLab",
                config={
                    "base_url": "https://gitlab.com/api/v4",
                    "auth_method": "oauth2_authorization_code",
                    "principal_kind": "oauth",
                    "client_id": "client-id",
                },
                secrets={"client_secret": "client-secret"},
                registry=registry,
                broker=services.broker,
            )
            owner = connection.owner_user_id
            assert owner is not None
            refresh_ref = await services.broker.store(
                tenant_id,
                "gitlab.refresh_token",
                b"old-refresh",
                owner_user_id=owner,
                connection_id=connection.id,
                field_name="refresh_token",
                session=session,
            )
            access_ref = await services.broker.store(
                tenant_id,
                "gitlab.access_token",
                b"old-access",
                owner_user_id=owner,
                connection_id=connection.id,
                field_name="access_token",
                session=session,
            )
            session.add(
                VendorOAuthGrant(
                    id=uuid.uuid4(),
                    tenant_id=tenant_id,
                    owner_user_id=owner,
                    connection_id=connection.id,
                    kind="gitlab",
                    state="active",
                    refresh_token_ref=refresh_ref.ref,
                    access_token_ref=access_ref.ref,
                    access_expires_at=datetime.now(UTC) - timedelta(minutes=1),
                    callback_url="https://hub.example.test/v1/oauth/vendor/gitlab/callback",
                    resource_json={},
                    version=0,
                    revoked_at=None,
                )
            )

        failing = _FailingRotateBroker(services.broker)
        async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
            auth = OAuth2RefreshToken(
                token_url="https://gitlab.com/oauth/token",
                client_id="client-id",
                client_secret="client-secret",
                coordinator=refresh_coordinator_for_session(cast(CredentialBroker, failing), connection, session),
                token_payload="form",
            )
            bind_token_transport(
                auth,
                TokenHttp(verify=ssl.create_default_context(), proxy=None, timeout_s=30, transport=transport),
            )
            with pytest.raises(RefreshTokenNotPersisted):
                await auth.apply({}, "GET", "https://gitlab.com/api/v4/user")
            assert auth._token is None
            assert auth.refresh_token == ""

        async with session_scope(tenant_id, user_id=connection.owner_user_id) as session:
            grant = await session.scalar(select(VendorOAuthGrant).where(VendorOAuthGrant.connection_id == connection.id))
            assert grant is not None and grant.state == "refresh_failed"
            persisted = await services.broker.resolve(
                tenant_id,
                SecretRef(ref=grant.refresh_token_ref),
                owner_user_id=owner,
                connection_id=connection.id,
                field_name="refresh_token",
                session=session,
            )
            assert persisted == b"old-refresh"

    asyncio.run(scenario())

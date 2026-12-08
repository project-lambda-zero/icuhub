"""Jira OAuth refresh-token rotation through the real credential broker."""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from icuhub.kit.testing import RouteTransport
from icuhub.kit.types import SecretRef
from icuhub.storage.db import session_scope
from icuhub.storage.models import Tenant
from icuhub.storage.vendor_oauth_models import VendorOAuthGrant
from tests.core.helpers import caller_for, make_services, new_connection


def test_jira_rotated_refresh_token_is_durable_for_a_fresh_connector(
    tmp_path: Any,
    clean_database: None,
) -> None:
    grants: list[dict[str, Any]] = []
    api_auth: list[str | None] = []
    responses = iter(
        (
            {"access_token": "at-1", "refresh_token": "rt-2", "expires_in": 3600},
            {"access_token": "at-2", "expires_in": 3600},
        )
    )

    def token(request: Any) -> dict[str, Any]:
        grants.append(json.loads(request.content))
        return {"status": 200, "json": next(responses)}

    def myself(request: Any) -> dict[str, Any]:
        api_auth.append(request.headers.get("authorization"))
        return {"status": 200, "json": {"accountId": "service-account"}}

    transport = RouteTransport(
        {
            ("POST", "/oauth/token"): token,
            ("GET", "/ex/jira/cloud-1/rest/api/3/myself"): myself,
        }
    )

    async def scenario() -> None:
        services = make_services(transport, tmp_path / "kek")
        tenant_id = uuid.uuid4()
        config = {
            "base_url": "https://api.atlassian.com/ex/jira/cloud-1",
            "auth_method": "oauth2_3lo",
            "cloud_id": "cloud-1",
            "client_id": "synthetic-client",
        }
        async with session_scope(tenant_id) as session:
            session.add(Tenant(id=tenant_id, slug=f"t-{tenant_id.hex[:8]}", display_name="T"))
            await session.flush()
            connection = await new_connection(
                session,
                services,
                tenant_id,
                kind="jira_cloud",
                config=config,
                secrets={"client_secret": "client-secret"},
            )
            assert connection.owner_user_id is not None
            owner_id = connection.owner_user_id
            refresh_ref = await services.broker.store(
                tenant_id,
                "jira-cloud.refresh_token",
                b"rt-1",
                owner_user_id=owner_id,
                connection_id=connection.id,
                field_name="refresh_token",
                session=session,
            )
            access_ref = await services.broker.store(
                tenant_id,
                "jira-cloud.access_token",
                b"stale-access",
                owner_user_id=owner_id,
                connection_id=connection.id,
                field_name="access_token",
                session=session,
            )
            grant_id = uuid.uuid4()
            session.add(
                VendorOAuthGrant(
                    id=grant_id,
                    tenant_id=tenant_id,
                    owner_user_id=owner_id,
                    connection_id=connection.id,
                    kind="jira_cloud",
                    state="active",
                    refresh_token_ref=refresh_ref.ref,
                    access_token_ref=access_ref.ref,
                    access_expires_at=datetime.now(UTC) - timedelta(minutes=1),
                    callback_url="https://hub.example.test/v1/oauth/vendor/jira_cloud/callback",
                    resource_json={"cloud_id": "cloud-1"},
                )
            )

        async with session_scope(tenant_id, user_id=owner_id) as session:
            connector = await services.runtime.open(session, caller_for(tenant_id), connection.id)
            report = await connector.check()
            assert report.status == "healthy"

        async with session_scope(tenant_id, user_id=owner_id) as session:
            persisted = await services.broker.resolve(
                tenant_id,
                SecretRef(ref=refresh_ref.ref),
                owner_user_id=connection.owner_user_id,
                connection_id=connection.id,
                field_name="refresh_token",
                session=session,
            )
            assert persisted == b"rt-2"

        async with session_scope(tenant_id, user_id=owner_id) as session:
            grant = await session.get(VendorOAuthGrant, grant_id)
            assert grant is not None
            grant.access_expires_at = datetime.now(UTC) - timedelta(minutes=1)

        async with session_scope(tenant_id, user_id=owner_id) as session:
            fresh = await services.runtime.open(session, caller_for(tenant_id), connection.id)
            report = await fresh.check()
            assert report.status == "healthy"

        assert [grant["refresh_token"] for grant in grants] == ["rt-1", "rt-2"]
        assert api_auth == ["Bearer at-1", "Bearer at-2"]

    asyncio.run(scenario())

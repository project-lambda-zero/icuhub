"""Runtime broker secrets bind enrolled grants to durable refresh coordination."""

from __future__ import annotations

import uuid
from typing import Any, cast

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from icuhub.connectors.jira_cloud import JiraCloud
from icuhub.core import runtime as runtime_module
from icuhub.core.credentials import CredentialBroker
from icuhub.core.runtime import _BrokerSecrets
from icuhub.kit.auth import RefreshCoordinator
from icuhub.storage.models import Connection


def test_broker_secrets_exposes_connection_bound_refresh_coordinator(monkeypatch: pytest.MonkeyPatch) -> None:
    connection = Connection(
        id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        owner_user_id=uuid.uuid4(),
        kind="jira_cloud",
        display_name="Jira",
        config_json={},
    )
    broker = cast(CredentialBroker, object())
    session = cast(AsyncSession, object())
    coordinator = cast(RefreshCoordinator, object())
    seen: dict[str, Any] = {}

    def bind(bound_broker: CredentialBroker, bound_connection: Connection, bound_session: AsyncSession) -> RefreshCoordinator:
        seen.update(broker=bound_broker, connection=bound_connection, session=bound_session)
        return coordinator

    monkeypatch.setattr(runtime_module, "refresh_coordinator_for_session", bind)
    secrets = _BrokerSecrets(broker, connection, JiraCloud, session)
    assert secrets.oauth_refresh_coordinator() is coordinator
    assert seen == {"broker": broker, "connection": connection, "session": session}

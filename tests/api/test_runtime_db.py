"""DB-backed REST tests: real Postgres, real auth rows, recorded vendor transport."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from authlib.jose import JsonWebKey, jwt
from sqlalchemy import select, text
from starlette.requests import Request

import icuhub.api.auth as auth
from icuhub.api.app import create_app
from icuhub.api.auth import MCP_CALLER_SCOPE_KEY, api_key_hash
from icuhub.api.mcp import CONSUMER_READ_SCOPE, _list_tools
from icuhub.connectors import CONNECTORS
from icuhub.core.auth_types import Caller
from icuhub.core.sync import run_import_job
from icuhub.kit.types import SecretRef
from icuhub.settings import get_settings
from icuhub.storage.db import admin_session, session_scope
from icuhub.storage.models import Connection, Credential, EndUser, ServiceAccount, UserIdentity
from icuhub.workers.main import run_once
from tests.core.helpers import REGISTRY, finding, make_services, vendor_transport

ADMIN_TOKEN = "icuhub_abcdefghi_adminsecret"
APPROVER_TOKEN = "icuhub_jklmnopqr_approversecret"
OIDC_ISSUER = "https://idp.example.test"
OIDC_AUDIENCE = "icuhub-api"
OIDC_JWKS = "https://idp.example.test/jwks.json"
OIDC_SUBJECT = "runtime-db-user"


def _json(data: Any) -> tuple[dict[str, str], bytes]:
    return {"content-type": "application/json"}, json.dumps(data).encode()


def _auth(token: str, **headers: str) -> dict[str, str]:
    return {"authorization": f"Bearer {token}", **headers}


def _account(tenant_id: uuid.UUID, name: str, token: str, roles: list[str]) -> ServiceAccount:
    return ServiceAccount(
        tenant_id=tenant_id,
        name=name,
        key_prefix=token[:16],
        key_hash=api_key_hash(token),
        roles=roles,
        groups=["secops"],
    )


def _oidc_token(private_key: Any, subject: str = OIDC_SUBJECT) -> str:
    now = int(time.time())
    claims = {
        "iss": OIDC_ISSUER,
        "aud": OIDC_AUDIENCE,
        "sub": subject,
        "iat": now,
        "exp": now + 300,
    }
    token = jwt.encode({"alg": "RS256"}, claims, private_key)
    return token.decode("ascii") if isinstance(token, bytes) else token


@pytest.fixture
def api_env(tmp_path: Any, clean_database: None, monkeypatch: Any, asgi: Any) -> Any:
    state: dict[str, Any] = {"issues": [], "findings": [finding("api-1")]}
    services = make_services(vendor_transport(state), tmp_path / "kek")
    for kind, cls in REGISTRY.items():
        monkeypatch.setitem(CONNECTORS, kind, cls)

    private_key = JsonWebKey.generate_key("RSA", 2048, is_private=True)
    jwks = {"keys": [private_key.as_dict(is_private=False)]}
    configured = get_settings().model_copy(
        update={"oidc_issuer": OIDC_ISSUER, "oidc_audience": OIDC_AUDIENCE, "oidc_jwks_url": OIDC_JWKS}
    )
    monkeypatch.setattr(auth, "get_settings", lambda: configured)

    async def fixed_jwks(_url: str) -> dict[str, Any]:
        return jwks

    monkeypatch.setattr(auth, "_jwks", fixed_jwks)
    app = create_app()
    call = asgi(app)
    user_token = _oidc_token(private_key)

    headers, payload = _json({"display_name": "Runtime API User"})
    status, _, body = call("POST", "/v1/users/bootstrap", _auth(user_token, **headers), payload)
    assert status == 201, body
    user = json.loads(body)["user"]
    tenant_id = uuid.UUID(user["tenant_id"])
    user_id = uuid.UUID(user["id"])

    async def seed_service_accounts() -> None:
        async with session_scope(tenant_id) as session:
            session.add(_account(tenant_id, "admin", ADMIN_TOKEN, ["admin"]))
            session.add(_account(tenant_id, "approver", APPROVER_TOKEN, ["approver"]))

    asyncio.run(seed_service_accounts())
    return {
        "services": services,
        "tenant_id": tenant_id,
        "user_id": user_id,
        "user_token": user_token,
        "private_key": private_key,
        "state": state,
        "app": app,
    }


def _connection_body(kind: str, slug: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "slug": slug,
        "display_name": "Sample",
        "config": {"base_url": "http://127.0.0.1:9", "allow_plain_http_loopback": True},
        "secrets": {"api_token": "test-token"},
    }


def _post_connection(call: Any, token: str, body: dict[str, Any]) -> tuple[int, bytes]:
    headers, payload = _json(body)
    status, _, response = call("POST", "/v1/connections", _auth(token, **headers), payload)
    return status, response


def _bootstrap_user(call: Any, private_key: Any, subject: str) -> tuple[str, dict[str, Any]]:
    token = _oidc_token(private_key, subject)
    headers, payload = _json({"display_name": subject})
    status, _, body = call("POST", "/v1/users/bootstrap", _auth(token, **headers), payload)
    assert status == 201, body
    return token, json.loads(body)["user"]


def _linked_owner(api_env: Any, subject: str) -> tuple[str, uuid.UUID]:
    user_id = uuid.uuid4()

    async def seed() -> None:
        async with session_scope(api_env["tenant_id"]) as session:
            session.add(
                EndUser(
                    id=user_id,
                    tenant_id=api_env["tenant_id"],
                    display_name=subject,
                    roles=["admin", "operator"],
                    groups=[],
                    disabled_at=None,
                )
            )
            session.add(
                UserIdentity(
                    id=uuid.uuid4(),
                    user_id=user_id,
                    oidc_issuer=OIDC_ISSUER,
                    oidc_subject=subject,
                )
            )

    asyncio.run(seed())
    return _oidc_token(api_env["private_key"], subject), user_id


async def _credential_for(connection_id: uuid.UUID) -> Credential:
    async with admin_session() as session:
        result = await session.execute(select(Credential).where(Credential.connection_id == connection_id))
        return result.scalar_one()


async def _set_connection_state(connection_id: uuid.UUID, *, status: str, quarantine_reason: str | None) -> None:
    async with admin_session() as session:
        connection = await session.get(Connection, connection_id)
        assert connection is not None
        connection.status = status
        connection.quarantine_reason = quarantine_reason


def test_connection_create_list_delete_use_the_committed_owner_map(asgi: Any, api_env: Any) -> None:
    call = asgi(api_env["app"])
    user_token = api_env["user_token"]
    headers, payload = _json(_connection_body("sample_scanner", "owner-map-lifecycle"))
    status, _, body = call("POST", "/v1/connections", _auth(user_token, **headers), payload)
    assert status == 201, body
    connection_id = uuid.UUID(json.loads(body)["id"])

    async def mapped_owners() -> list[uuid.UUID]:
        async with admin_session() as session:
            result = await session.execute(
                text(
                    "SELECT owner_user_id FROM personal_connection_owner_map "
                    "WHERE connection_id = :connection_id ORDER BY owner_user_id"
                ),
                {"connection_id": connection_id},
            )
            return list(result.scalars())

    assert asyncio.run(mapped_owners()) == [api_env["user_id"]]
    status, _, body = call("GET", "/v1/connections", _auth(user_token))
    assert status == 200, body
    assert [row["id"] for row in json.loads(body)] == [str(connection_id)]

    other_user_id = uuid.uuid4()
    other_subject = "runtime-db-other-owner"

    async def seed_other_owner() -> None:
        async with session_scope(api_env["tenant_id"]) as session:
            session.add(
                EndUser(
                    id=other_user_id,
                    tenant_id=api_env["tenant_id"],
                    display_name="Other Runtime API User",
                    roles=["user", "operator"],
                    groups=[],
                    disabled_at=None,
                )
            )
            session.add(
                UserIdentity(
                    id=uuid.uuid4(),
                    user_id=other_user_id,
                    oidc_issuer=OIDC_ISSUER,
                    oidc_subject=other_subject,
                )
            )

    asyncio.run(seed_other_owner())
    other_token = _oidc_token(api_env["private_key"], other_subject)
    status, _, body = call("GET", "/v1/connections", _auth(other_token))
    assert status == 200, body
    assert json.loads(body) == []
    status, _, body = call("DELETE", f"/v1/connections/{connection_id}", _auth(other_token))
    assert status == 404, body

    status, _, body = call("DELETE", f"/v1/connections/{connection_id}", _auth(user_token))
    assert status == 204, body
    status, _, body = call("GET", "/v1/connections", _auth(user_token))
    assert status == 200, body
    assert json.loads(body) == []
    assert asyncio.run(mapped_owners()) == []


def test_credential_catalog_is_metadata_only_and_owner_tenant_scoped(asgi: Any, api_env: Any) -> None:
    call = asgi(api_env["app"])
    user_token = api_env["user_token"]
    source_body = _connection_body("sample_scanner", "catalog-source")
    source_body["display_name"] = "Catalog Source"
    source_body["secret_names"] = {"api_token": "Catalog token"}
    status, response = _post_connection(call, user_token, source_body)
    assert status == 201, response
    source_id = uuid.UUID(json.loads(response)["id"])
    source_credential = asyncio.run(_credential_for(source_id))

    status, _, response = call("GET", "/v1/credentials", _auth(user_token))
    assert status == 200, response
    rows = json.loads(response)
    assert len(rows) == 1
    row = rows[0]
    assert set(row) == {
        "id",
        "name",
        "field_name",
        "connection_id",
        "connection_name",
        "connection_kind",
        "created_at",
        "rotated_at",
    }
    assert row["id"] == str(source_credential.id)
    assert row["name"] == "Catalog token"
    assert row["field_name"] == "api_token"
    assert row["connection_id"] == str(source_id)
    assert row["connection_name"] == "Catalog Source"
    assert row["connection_kind"] == "sample_scanner"
    assert row["created_at"]
    assert row["rotated_at"] is None
    assert "test-token" not in response.decode()

    other_owner_token, _ = _linked_owner(api_env, "catalog-other-owner")
    status, _, response = call("GET", "/v1/credentials", _auth(other_owner_token))
    assert status == 200, response
    assert json.loads(response) == []
    other_tenant_token, _ = _bootstrap_user(call, api_env["private_key"], "catalog-other-tenant")
    status, _, response = call("GET", "/v1/credentials", _auth(other_tenant_token))
    assert status == 200, response
    assert json.loads(response) == []

    asyncio.run(_set_connection_state(source_id, status="paused", quarantine_reason=None))
    status, _, response = call("GET", "/v1/credentials", _auth(user_token))
    assert status == 200 and json.loads(response) == []
    asyncio.run(_set_connection_state(source_id, status="disabled", quarantine_reason="test-quarantine"))
    status, _, response = call("GET", "/v1/credentials", _auth(user_token))
    assert status == 200 and json.loads(response) == []

    asyncio.run(_set_connection_state(source_id, status="active", quarantine_reason=None))

    async def quarantine_credential() -> None:
        async with admin_session() as session:
            credential = await session.get(Credential, source_credential.id)
            assert credential is not None
            credential.quarantine_reason = "test-quarantine"

    asyncio.run(quarantine_credential())
    status, _, response = call("GET", "/v1/credentials", _auth(user_token))
    assert status == 200 and json.loads(response) == []


def test_connection_create_reuses_secret_under_a_fresh_target_binding(asgi: Any, api_env: Any) -> None:
    call = asgi(api_env["app"])
    user_token = api_env["user_token"]
    status, response = _post_connection(call, user_token, _connection_body("sample_scanner", "reuse-source"))
    assert status == 201, response
    source_connection_id = uuid.UUID(json.loads(response)["id"])
    source = asyncio.run(_credential_for(source_connection_id))
    assert source.name == "sample_scanner.api_token"
    source_snapshot = (source.kek_id, source.dek_wrapped, source.nonce, source.ciphertext, source.rotated_at)

    target_body = _connection_body("sample_scanner", "reuse-target")
    target_body["secrets"] = {}
    target_body["credential_ids"] = {"api_token": str(source.id)}
    target_body["secret_names"] = {"api_token": "Target rename must not win"}
    status, response = _post_connection(call, user_token, target_body)
    assert status == 201, response
    target_connection_id = uuid.UUID(json.loads(response)["id"])
    target = asyncio.run(_credential_for(target_connection_id))

    assert target.id != source.id
    assert target.name == source.name
    assert target.tenant_id == api_env["tenant_id"]
    assert target.owner_user_id == api_env["user_id"]
    assert target.connection_id == target_connection_id
    assert target.field_name == "api_token"
    assert target.aad_version == 2
    assert target.quarantine_reason is None

    named_body = _connection_body("sample_scanner", "inline-credential-name")
    named_body["secret_names"] = {"api_token": "Inline API token"}
    status, response = _post_connection(call, user_token, named_body)
    assert status == 201, response
    named_connection_id = uuid.UUID(json.loads(response)["id"])
    named = asyncio.run(_credential_for(named_connection_id))
    assert named.name == "Inline API token"

    async def resolve_secrets() -> tuple[bytes, bytes, tuple[Any, ...], dict[str, Any]]:
        async with admin_session() as session:
            target_connection = await session.get(Connection, target_connection_id)
            source_connection = await session.get(Connection, source_connection_id)
            current_source = await session.get(Credential, source.id)
            assert target_connection is not None and source_connection is not None and current_source is not None
            target_secret = await api_env["services"].broker.resolve(
                api_env["tenant_id"],
                SecretRef(ref=target_connection.config_json["api_token"]["ref"]),
                owner_user_id=api_env["user_id"],
                connection_id=target_connection_id,
                field_name="api_token",
                session=session,
            )
            source_secret = await api_env["services"].broker.resolve(
                api_env["tenant_id"],
                SecretRef(ref=source_connection.config_json["api_token"]["ref"]),
                owner_user_id=api_env["user_id"],
                connection_id=source_connection_id,
                field_name="api_token",
                session=session,
            )
            snapshot = (
                current_source.kek_id,
                current_source.dek_wrapped,
                current_source.nonce,
                current_source.ciphertext,
                current_source.rotated_at,
            )
            return target_secret, source_secret, snapshot, target_connection.config_json

    target_secret, source_secret, current_snapshot, target_config = asyncio.run(resolve_secrets())
    assert target_secret == source_secret == b"test-token"
    assert current_snapshot == source_snapshot
    assert target_config["api_token"] == {"ref": f"cred:{target.id}"}


def test_connection_create_reuse_rejects_invalid_sources_without_partial_writes(asgi: Any, api_env: Any) -> None:
    call = asgi(api_env["app"])
    user_token = api_env["user_token"]

    def create_source(token: str, slug: str) -> tuple[uuid.UUID, uuid.UUID]:
        status, response = _post_connection(call, token, _connection_body("sample_scanner", slug))
        assert status == 201, response
        connection_id = uuid.UUID(json.loads(response)["id"])
        return connection_id, asyncio.run(_credential_for(connection_id)).id

    _, active_credential_id = create_source(user_token, "reuse-active-source")
    paused_connection_id, paused_credential_id = create_source(user_token, "reuse-paused-source")
    asyncio.run(_set_connection_state(paused_connection_id, status="paused", quarantine_reason=None))
    quarantined_connection_id, quarantined_credential_id = create_source(user_token, "reuse-quarantined-source")
    asyncio.run(
        _set_connection_state(quarantined_connection_id, status="disabled", quarantine_reason="test-quarantine")
    )
    _, quarantined_secret_id = create_source(user_token, "reuse-quarantined-credential")

    async def quarantine_credential() -> None:
        async with admin_session() as session:
            credential = await session.get(Credential, quarantined_secret_id)
            assert credential is not None
            credential.quarantine_reason = "test-quarantine"

    asyncio.run(quarantine_credential())
    other_owner_token, _ = _linked_owner(api_env, "reuse-other-owner")
    _, other_owner_credential_id = create_source(other_owner_token, "reuse-other-owner-source")
    other_tenant_token, _ = _bootstrap_user(call, api_env["private_key"], "reuse-other-tenant")
    _, other_tenant_credential_id = create_source(other_tenant_token, "reuse-other-tenant-source")

    async def original_counts() -> tuple[int, int, int]:
        async with admin_session() as session:
            result = await session.execute(
                text(
                    "SELECT "
                    "(SELECT count(*) FROM connection WHERE tenant_id = :tenant_id AND owner_user_id = :owner_id), "
                    "(SELECT count(*) FROM credential WHERE tenant_id = :tenant_id AND owner_user_id = :owner_id), "
                    "(SELECT count(*) FROM personal_connection_owner_map m JOIN connection c ON c.id = m.connection_id "
                    "WHERE c.tenant_id = :tenant_id AND c.owner_user_id = :owner_id)"
                ),
                {"tenant_id": api_env["tenant_id"], "owner_id": api_env["user_id"]},
            )
            row = result.one()
            return int(row[0]), int(row[1]), int(row[2])

    before = asyncio.run(original_counts())
    invalid_sources = (
        uuid.uuid4(),
        paused_credential_id,
        quarantined_credential_id,
        quarantined_secret_id,
        other_owner_credential_id,
        other_tenant_credential_id,
    )
    for index, credential_id in enumerate(invalid_sources):
        body = _connection_body("sample_scanner", f"invalid-source-{index}")
        body["secrets"] = {}
        body["credential_ids"] = {"api_token": str(credential_id)}
        status, response = _post_connection(call, user_token, body)
        assert status == 404, response

    rejected_bodies: list[dict[str, Any]] = []
    conflict = _connection_body("sample_scanner", "raw-existing-conflict")
    conflict["credential_ids"] = {"api_token": str(active_credential_id)}
    rejected_bodies.append(conflict)
    unknown = _connection_body("sample_scanner", "unknown-secret-field")
    unknown["secrets"] = {}
    unknown["credential_ids"] = {"unknown": str(active_credential_id)}
    rejected_bodies.append(unknown)
    non_secret = _connection_body("sample_scanner", "non-secret-field")
    non_secret["secrets"] = {}
    non_secret["credential_ids"] = {"base_url": str(active_credential_id)}
    rejected_bodies.append(non_secret)
    injected = _connection_body("sample_scanner", "injected-secret-ref")
    injected["secrets"] = {}
    injected["config"]["api_token"] = {"ref": f"cred:{active_credential_id}"}
    rejected_bodies.append(injected)

    for body in rejected_bodies:
        status, response = _post_connection(call, user_token, body)
        assert status == 422, response

    assert asyncio.run(original_counts()) == before


def test_consumer_reuse_requires_source_connection_grant(
    asgi: Any, api_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    call = asgi(api_env["app"])
    status, response = _post_connection(
        call, api_env["user_token"], _connection_body("sample_scanner", "consumer-grant-source")
    )
    assert status == 201, response
    source_connection_id = uuid.UUID(json.loads(response)["id"])
    source = asyncio.run(_credential_for(source_connection_id))
    decrypts = 0
    original_unwrap = api_env["services"].broker._kek.unwrap

    async def counted_unwrap(wrapped_dek: bytes, **kwargs: Any) -> bytes:
        nonlocal decrypts
        decrypts += 1
        return await original_unwrap(wrapped_dek, **kwargs)

    monkeypatch.setattr(api_env["services"].broker._kek, "unwrap", counted_unwrap)

    async def write_counts() -> tuple[int, int, int]:
        async with admin_session() as session:
            result = await session.execute(
                text(
                    "SELECT (SELECT count(*) FROM connection), (SELECT count(*) FROM credential), "
                    "(SELECT count(*) FROM personal_connection_owner_map)"
                )
            )
            row = result.one()
            return int(row[0]), int(row[1]), int(row[2])

    before = asyncio.run(write_counts())
    for slug, grants in (
        ("consumer-outside-grant-target", (uuid.uuid4(),)),
        ("consumer-empty-grant-target", ()),
    ):
        _use_consumer(api_env, {"connections:manage"}, grants)
        body = _connection_body("sample_scanner", slug)
        body["secrets"] = {}
        body["credential_ids"] = {"api_token": str(source.id)}
        status, response = _post_connection(call, "delegated-token-not-used", body)
        assert status == 404, response

    assert decrypts == 0
    assert asyncio.run(write_counts()) == before

    _use_consumer(api_env, {"connections:manage"}, (source_connection_id,))
    allowed_body = _connection_body("sample_scanner", "consumer-allowed-source-target")
    allowed_body["secrets"] = {}
    allowed_body["credential_ids"] = {"api_token": str(source.id)}
    status, response = _post_connection(call, "delegated-token-not-used", allowed_body)
    assert status == 201, response
    assert decrypts == 1


def test_connection_action_approval_and_audit(asgi: Any, api_env: Any) -> None:
    call = asgi(api_env["app"])
    user_token = api_env["user_token"]
    headers, payload = _json(_connection_body("sample_tracker_core", "tracker-api"))
    status, _, body = call("POST", "/v1/connections", _auth(user_token, **headers), payload)
    assert status == 201, body
    connection = json.loads(body)
    status, _, body = call("GET", "/v1/connections", _auth(user_token))
    assert status == 200 and len(json.loads(body)) == 1
    status, _, body = call("GET", "/v1/connectors", _auth(user_token))
    assert status == 200
    assert any(row["kind"] == "sample_tracker_core" for row in json.loads(body))
    status, _, body = call("GET", f"/v1/connections/{connection['id']}/operations", _auth(user_token))
    assert status == 200
    names = {row["name"] for row in json.loads(body)}
    assert "create_issue" in names and "ping" in names
    headers, payload = _json({"args": {"summary": "from api", "route_key": "api-rk"}})
    status, _, body = call(
        "POST",
        f"/v1/connections/{connection['id']}/operations/create_issue",
        _auth(user_token, **headers, **{"x-correlation-id": "corr-1", "idempotency-key": "api-key-1"}),
        payload,
    )
    assert status == 200, body
    action = json.loads(body)
    assert action["state"] == "pending_approval"
    status, _, body = call("GET", f"/v1/actions/{action['action_id']}", _auth(user_token))
    assert status == 200 and json.loads(body)["state"] == "pending_approval"
    status, _, body = call("GET", "/v1/approvals", _auth(APPROVER_TOKEN))
    approvals = json.loads(body)
    assert len(approvals) == 1
    approval_id = approvals[0]["id"]
    headers, payload = _json({"reason": "looks right"})
    status, _, body = call("POST", f"/v1/approvals/{approval_id}/approve", _auth(APPROVER_TOKEN, **headers), payload)
    assert status == 200, body
    assert json.loads(body)["state"] == "approved"
    assert asyncio.run(run_once(queues=("actions",), max_jobs=5)) == 1
    status, _, body = call("GET", f"/v1/actions/{action['action_id']}", _auth(user_token))
    assert json.loads(body)["state"] == "succeeded"
    assert api_env["state"]["issues"][0]["summary"] == "from api"
    status, _, body = call("GET", "/v1/audit/verify", _auth(ADMIN_TOKEN))
    assert status == 200 and json.loads(body)["ok"] is True


def test_sync_report_routes_policy_and_webhook_endpoints(asgi: Any, api_env: Any) -> None:
    call = asgi(api_env["app"])
    user_token = api_env["user_token"]
    headers, payload = _json(_connection_body("sample_scanner", "scanner-api"))
    status, _, body = call("POST", "/v1/connections", _auth(user_token, **headers), payload)
    scanner = json.loads(body)
    headers, payload = _json({"stream": "findings", "mode": "incremental"})
    status, _, body = call(
        "POST", f"/v1/connections/{scanner['id']}/sync", _auth(user_token, **headers), payload
    )
    assert status == 202, body
    assert asyncio.run(run_once(queues=("sync",), max_jobs=5)) == 1
    status, _, body = call("GET", "/v1/findings", _auth(user_token))
    assert status == 200 and len(json.loads(body)) == 1
    report = json.dumps({"items": [finding("api-imp")]}).encode()
    path = f"/v1/connections/{scanner['id']}/reports?importer=sample_report&filename=r.json"
    status, _, body = call("POST", path, _auth(user_token), report)
    assert status == 202, body
    first = json.loads(body)
    status, _, body = call("POST", path, _auth(user_token), report)
    assert json.loads(body)["import_id"] == first["import_id"]
    parsed = asyncio.run(
        run_import_job(
            {
                "file_import_id": first["import_id"],
                "tenant_id": str(api_env["tenant_id"]),
                "user_id": str(api_env["user_id"]),
            }
        )
    )
    assert parsed["state"] == "done"
    headers, payload = _json(_connection_body("sample_tracker_core", "tracker-two"))
    status, _, body = call("POST", "/v1/connections", _auth(user_token, **headers), payload)
    tracker = json.loads(body)
    headers, payload = _json(
        {"name": "route-api", "connection_id": tracker["id"], "action": "create_issue", "match": {"min_severity_id": 3}}
    )
    status, _, body = call("POST", "/v1/routes", _auth(user_token, **headers), payload)
    assert status == 201, body
    route = json.loads(body)
    headers, payload = _json({"enabled": False})
    status, _, body = call("PATCH", f"/v1/routes/{route['id']}", _auth(user_token, **headers), payload)
    assert status == 200 and json.loads(body)["enabled"] is False
    status, _, body = call("GET", "/v1/routes", _auth(user_token))
    assert len(json.loads(body)) == 1
    status, _, body = call("POST", f"/v1/connections/{tracker['id']}/webhooks", _auth(user_token))
    assert status == 201, body
    endpoint = json.loads(body)
    assert endpoint["secret"]
    status, _, body = call("POST", f"/v1/webhooks/{endpoint['endpoint_id']}/rotate", _auth(user_token))
    assert status == 200 and json.loads(body)["secret"] != endpoint["secret"]
    headers, payload = _json(
        {"priority": 5, "name": "deny-pings", "match_json": {"operations": ["ping"]}, "decision": "deny"}
    )
    status, _, body = call("POST", "/v1/policy/rules", _auth(ADMIN_TOKEN, **headers), payload)
    assert status == 201, body
    rule = json.loads(body)
    headers, payload = _json({"priority": 7})
    status, _, body = call("PATCH", f"/v1/policy/rules/{rule['id']}", _auth(ADMIN_TOKEN, **headers), payload)
    assert status == 200 and json.loads(body)["updated"] == ["priority"]
    status, _, body = call("GET", f"/v1/connections/{scanner['id']}/operations", _auth(user_token))
    assert all(row["name"] != "ping" for row in json.loads(body)), "denied operations are not offered"
    headers, payload = _json({"field": "api_token", "value": "rotated"})
    status, _, body = call(
        "PUT", f"/v1/connections/{scanner['id']}/credential", _auth(user_token, **headers), payload
    )
    assert status == 204, body


def test_mcp_lists_real_connector_tools_with_input_schemas(asgi: Any, api_env: Any) -> None:
    call = asgi(api_env["app"])
    user_token = api_env["user_token"]
    headers, payload = _json(_connection_body("sample_tracker_core", "tracker-mcp"))
    status, _, body = call("POST", "/v1/connections", _auth(user_token, **headers), payload)
    assert status == 201, body

    connection = json.loads(body)
    caller = Caller(
        id=str(api_env["user_id"]),
        tenant_id=api_env["tenant_id"],
        user_id=api_env["user_id"],
        roles=frozenset({"user", "operator"}),
        kind="consumer",
        client_id="runtime-test-consumer",
        grant_id=uuid.uuid4(),
        audience="icuhub-mcp",
        scopes=frozenset({CONSUMER_READ_SCOPE}),
        connection_ids=(uuid.UUID(connection["id"]),),
    )
    scope: dict[str, Any] = {
        "type": "http",
        "method": "POST",
        "path": "/mcp",
        "headers": [(b"authorization", f"Bearer {user_token}".encode("latin-1"))],
        "state": {},
    }
    scope[MCP_CALLER_SCOPE_KEY] = caller
    ctx = SimpleNamespace(request=Request(scope))
    result = asyncio.run(_list_tools(ctx, None))  # type: ignore[arg-type]

    tools = {tool.name: tool for tool in result.tools}
    assert "tracker-mcp.ping" in tools
    ping = tools["tracker-mcp.ping"]
    assert ping.annotations is not None and ping.annotations.read_only_hint is True
    assert ping.input_schema["type"] == "object"
    assert "summary" in ping.input_schema["properties"]
    assert ping.description


def _use_consumer(
    api_env: Any,
    scopes: set[str],
    connection_ids: tuple[uuid.UUID, ...],
    *,
    roles: set[str] | None = None,
) -> Caller:
    caller = Caller(
        id="delegated-rest-consumer",
        tenant_id=api_env["tenant_id"],
        user_id=api_env["user_id"],
        roles=frozenset(roles or ()),
        kind="consumer",
        client_id="runtime-rest-consumer",
        grant_id=uuid.uuid4(),
        audience="icuhub-api",
        scopes=frozenset(scopes),
        connection_ids=connection_ids,
    )
    api_env["app"].dependency_overrides[auth.current_caller] = lambda: caller
    return caller


def test_enable_non_destructive_writes_preserves_config_secrets_and_other_connections(
    asgi: Any, api_env: Any
) -> None:
    call = asgi(api_env["app"])
    connection_ids: list[uuid.UUID] = []
    for slug in ("fortify-selected", "fortify-unselected"):
        headers, payload = _json(
            {
                "kind": "fortify_ssc",
                "slug": slug,
                "display_name": slug,
                "config": {
                    "base_url": "https://ssc.example.test",
                    "timeout_s": 17,
                    "write_enabled": False,
                    "destructive_enabled": False,
                },
                "secrets": {"api_token": f"{slug}-secret"},
            }
        )
        status, _, body = call("POST", "/v1/connections", _auth(api_env["user_token"], **headers), payload)
        assert status == 201, body
        connection_ids.append(uuid.UUID(json.loads(body)["id"]))

    async def configs() -> dict[uuid.UUID, dict[str, Any]]:
        async with session_scope(api_env["tenant_id"], user_id=api_env["user_id"]) as session:
            return {
                connection_id: dict((await session.get(Connection, connection_id)).config_json)
                for connection_id in connection_ids
            }

    before = asyncio.run(configs())
    _use_consumer(api_env, {"connections:manage"}, (connection_ids[0],))
    headers, payload = _json({"write_enabled": True, "allowed_operations": ["audit_issue"]})
    status, _, body = call("PATCH", f"/v1/connections/{connection_ids[1]}", headers, payload)
    assert status == 404, body
    status, _, body = call("PATCH", f"/v1/connections/{connection_ids[0]}", headers, payload)
    assert status == 200, body
    assert json.loads(body)["allowed_operations"] == ["audit_issue"]

    after = asyncio.run(configs())
    selected_before = before[connection_ids[0]]
    selected_after = after[connection_ids[0]]
    assert selected_after["write_enabled"] is True
    assert selected_after["destructive_enabled"] is False
    assert selected_after["api_token"] == selected_before["api_token"]
    assert {key: value for key, value in selected_after.items() if key != "write_enabled"} == {
        key: value for key, value in selected_before.items() if key != "write_enabled"
    }
    assert after[connection_ids[1]] == before[connection_ids[1]]


def test_read_only_delegated_rest_caller_cannot_mutate(asgi: Any, api_env: Any) -> None:
    call = asgi(api_env["app"])
    headers, payload = _json(_connection_body("sample_tracker_core", "tracker-read-only"))
    status, _, body = call("POST", "/v1/connections", _auth(api_env["user_token"], **headers), payload)
    assert status == 201, body
    connection_id = uuid.UUID(json.loads(body)["id"])
    _use_consumer(api_env, {"connections:read"}, (connection_id,))

    status, _, body = call("GET", "/v1/connections")
    assert status == 200, body
    headers, payload = _json({"field": "api_token", "value": "must-not-rotate"})
    status, _, body = call("PUT", f"/v1/connections/{connection_id}/credential", headers, payload)
    assert status == 403, body
    headers, payload = _json(_connection_body("sample_tracker_core", "must-not-create"))
    status, _, body = call("POST", "/v1/connections", headers, payload)
    assert status == 403, body
    headers, payload = _json({"args": {"summary": "must not write", "route_key": "read-only-denied"}})
    status, _, body = call(
        "POST",
        f"/v1/connections/{connection_id}/operations/create_issue",
        {**headers, "x-correlation-id": "read-only-denied", "idempotency-key": "read-only-denied"},
        payload,
    )
    assert status == 403, body
    assert api_env["state"]["issues"] == []


def test_action_status_follows_current_grant_connection_selection(asgi: Any, api_env: Any) -> None:
    call = asgi(api_env["app"])
    user_token = api_env["user_token"]
    connection_ids: list[uuid.UUID] = []
    for slug in ("selection-old", "selection-new"):
        headers, payload = _json(_connection_body("sample_tracker_core", slug))
        status, _, body = call("POST", "/v1/connections", _auth(user_token, **headers), payload)
        assert status == 201, body
        connection_ids.append(uuid.UUID(json.loads(body)["id"]))
    headers, payload = _json({"args": {"summary": "selected action", "route_key": "selection-change"}})
    status, _, body = call(
        "POST",
        f"/v1/connections/{connection_ids[0]}/operations/create_issue",
        _auth(
            user_token,
            **headers,
            **{"x-correlation-id": "selection-change", "idempotency-key": "selection-change"},
        ),
        payload,
    )
    assert status == 200, body
    action_id = json.loads(body)["action_id"]

    _use_consumer(api_env, {"actions:execute"}, (connection_ids[0],))
    status, _, body = call("GET", f"/v1/actions/{action_id}")
    assert status == 200, body
    selected_status = json.loads(body)
    assert selected_status["plan"]["diff"] == {"summary": "selected action"}
    assert selected_status["plan"]["preconditions"] == {}
    assert "args_json" not in selected_status
    assert "request" not in selected_status["plan"]
    _use_consumer(api_env, {"actions:execute"}, (connection_ids[1],))
    status, _, body = call("GET", f"/v1/actions/{action_id}")
    assert status == 404, body
    status, _, body = call("GET", "/v1/approvals")
    assert status == 403, body


def test_delegated_roles_never_authorize_administration(asgi: Any, api_env: Any) -> None:
    call = asgi(api_env["app"])
    _use_consumer(
        api_env,
        {"connections:read", "connections:manage", "operations:execute", "actions:execute"},
        (),
        roles={"admin", "operator", "approver", "policy-admin", "auditor"},
    )
    for method, path in (
        ("POST", f"/v1/admin/users/{api_env['user_id']}/disable"),
        ("GET", "/v1/policy/rules"),
        ("GET", "/v1/approvals"),
        ("GET", "/v1/audit"),
        ("GET", f"/v1/cases/{uuid.uuid4()}/evidence-export"),
    ):
        status, _, body = call(method, path)
        assert status == 403, (path, body)

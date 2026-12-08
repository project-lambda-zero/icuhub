"""Database-backed consumer OAuth, grant, token, and revocation contract tests."""

from __future__ import annotations

import asyncio
import base64
import json
import re
import secrets
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote_plus, urlencode, urlsplit

import pytest
from authlib.jose import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI
from sqlalchemy import text

from icuhub.api.auth import current_caller
from icuhub.api.consumer import register_consumer_routes
from icuhub.api.consumer_auth import current_consumer_api, get_consumer_oauth_service
from icuhub.api.problems import install_problem_handlers
from icuhub.api.rest.users import router as users_router
from icuhub.core.auth_types import Caller
from icuhub.core.consumer_oauth import ConsumerIdentity, ConsumerOAuthService
from icuhub.core.consumer_tokens import ConsumerOAuthConfig, ConsumerTokenValidationError, pkce_challenge
from icuhub.settings import get_settings
from icuhub.storage.db import create_engine, session_scope
from icuhub.storage.models import Connection
from icuhub.storage.system import bootstrap_end_user

CLIENT_ID = "aila-test"
CLIENT_SECRET = "aila-secret-" + secrets.token_urlsafe(32)
OTHER_CLIENT_SECRET = "other-secret-" + secrets.token_urlsafe(32)
REDIRECT_URI = "https://aila.example.test/oauth/callback"
SCOPES = ("actions:execute", "connections:read")
ISSUER = "https://idp.example.test"
HUB_ISSUER = "https://hub.example.test"


@dataclass
class ConsumerFixture:
    service: ConsumerOAuthService
    app: FastAPI
    call: Any
    active: dict[str, Caller]
    user_id: uuid.UUID
    tenant_id: uuid.UUID
    connection_ids: tuple[uuid.UUID, ...]
    private_pem: bytes
    owner_database_url: str

    @property
    def caller(self) -> Caller:
        return self.active["caller"]


def _json(body: bytes) -> dict[str, Any]:
    value = json.loads(body)
    assert isinstance(value, dict)
    return value


def _basic(client_id: str = CLIENT_ID, secret: str = CLIENT_SECRET) -> str:
    value = f"{quote_plus(client_id)}:{quote_plus(secret)}".encode()
    return "Basic " + base64.b64encode(value).decode("ascii")


def _form(values: dict[str, Any]) -> bytes:
    return urlencode(values, doseq=True).encode()


def _post_form(call: Any, path: str, values: dict[str, Any], *, auth: str | None = None):
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if auth is not None:
        headers["Authorization"] = auth
    return call("POST", path, headers, _form(values))


def _private_key(path: Path) -> bytes:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.write_bytes(pem)
    return pem


async def _seed_user(subject: str, connection_count: int = 2):
    row = await bootstrap_end_user(ISSUER, subject, "Alice Example")
    ids: list[uuid.UUID] = []
    async with session_scope(row.tenant_id, user_id=row.id) as session:
        for index in range(connection_count):
            connection = Connection(
                id=uuid.uuid4(),
                tenant_id=row.tenant_id,
                owner_user_id=row.id,
                kind="gitlab",
                slug=f"gitlab-{index}",
                display_name=f"GitLab {index}",
                config_json={"base_url": "https://gitlab.example.test"},
                egress_class="vendor_tenant",
                allowed_operations=["read_project", "create_issue"],
                status="active",
                quarantine_reason=None,
                last_health_at=datetime.now(UTC),
                last_health_json={"status": "healthy", "detail": {"version": "18.0"}},
            )
            session.add(connection)
            ids.append(connection.id)
    return row, tuple(ids)


def _owner_rows(url: str, sql: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    async def run() -> list[dict[str, Any]]:
        engine = create_engine(url)
        try:
            async with engine.connect() as connection:
                result = await connection.execute(text(sql), params or {})
                return [dict(row) for row in result.mappings().all()]
        finally:
            await engine.dispose()

    return asyncio.run(run())


def _owner_execute(url: str, sql: str, params: dict[str, Any] | None = None) -> None:
    async def run() -> None:
        engine = create_engine(url)
        try:
            async with engine.begin() as connection:
                await connection.execute(text(sql), params or {})
        finally:
            await engine.dispose()

    asyncio.run(run())


def _additional_connection(ctx: ConsumerFixture, slug: str = "future") -> uuid.UUID:
    connection_id = uuid.uuid4()
    _owner_execute(
        ctx.owner_database_url,
        """
        INSERT INTO connection (
            id, tenant_id, owner_user_id, kind, slug, display_name, config_json,
            egress_class, allowed_operations, status
        ) VALUES (
            :id, :tenant_id, :user_id, 'gitlab', :slug, 'Future connection', '{}'::jsonb,
            'vendor_tenant', ARRAY['read_project'], 'active'
        )
        """,
        {"id": connection_id, "tenant_id": ctx.tenant_id, "user_id": ctx.user_id, "slug": slug},
    )
    return connection_id


@pytest.fixture
def consumer(
    tmp_path: Path,
    clean_database: None,
    owner_database_url: str,
    app_database_url: str,
    monkeypatch: pytest.MonkeyPatch,
    asgi,
) -> Iterator[ConsumerFixture]:
    user, connections = asyncio.run(_seed_user("consumer-user"))
    private_pem = _private_key(tmp_path / "consumer-private.pem")
    service = ConsumerOAuthService(
        ConsumerOAuthConfig(
            issuer=HUB_ISSUER,
            signing_key_file=tmp_path / "consumer-private.pem",
            token_ttl_seconds=60,
            grant_ttl_seconds=3600,
            authorization_ttl_seconds=300,
            code_ttl_seconds=60,
        )
    )
    asyncio.run(
        service.provision_client(
            client_id=CLIENT_ID,
            display_name="AILA test consumer",
            secret=CLIENT_SECRET,
            redirect_uris=(REDIRECT_URI,),
            allowed_scopes=SCOPES,
        )
    )
    monkeypatch.setenv("ICUHUB_DATABASE_URL", app_database_url)
    get_settings.cache_clear()
    caller = Caller(
        id=str(user.id),
        tenant_id=user.tenant_id,
        user_id=user.id,
        roles=frozenset(user.roles),
        groups=frozenset(user.groups),
        kind="oidc",
        oidc_issuer=ISSUER,
        oidc_subject="consumer-user",
    )
    active = {"caller": caller}
    app = FastAPI()
    install_problem_handlers(app)
    register_consumer_routes(app)
    app.include_router(users_router)
    app.dependency_overrides[current_caller] = lambda: active["caller"]
    app.dependency_overrides[get_consumer_oauth_service] = lambda: service

    @app.get("/v1/consumer/protected")
    async def protected(identity: ConsumerIdentity = Depends(current_consumer_api)) -> dict[str, str]:
        return {"sub": str(identity.user_id), "grant_id": str(identity.grant_id)}

    yield ConsumerFixture(
        service=service,
        app=app,
        call=asgi(app),
        active=active,
        user_id=user.id,
        tenant_id=user.tenant_id,
        connection_ids=connections,
        private_pem=private_pem,
        owner_database_url=owner_database_url,
    )
    get_settings.cache_clear()


def _authorization_query(**overrides: str) -> dict[str, str]:
    verifier = overrides.pop("code_verifier", secrets.token_urlsafe(48))
    query = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": "connections:read",
        "state": "state-" + secrets.token_urlsafe(24),
        "nonce": "nonce-" + secrets.token_urlsafe(24),
        "code_challenge": pkce_challenge(verifier),
        "code_challenge_method": "S256",
    }
    query.update(overrides)
    query["code_verifier"] = verifier
    return query


def _begin(ctx: ConsumerFixture, **overrides: str) -> tuple[dict[str, str], str]:
    query = _authorization_query(**overrides)
    verifier = query.pop("code_verifier")
    status, headers, body = ctx.call("GET", "/oauth/authorize?" + urlencode(query))
    assert status == 200, body
    assert headers["cache-control"] == "no-store"
    html = body.decode()
    request_id = re.search(r'name="request_id" value="([^"]+)"', html)
    consent_token = re.search(r'name="consent_token" value="([^"]+)"', html)
    assert request_id and consent_token
    query["request_id"] = request_id.group(1)
    query["consent_token"] = consent_token.group(1)
    query["code_verifier"] = verifier
    return query, html


def _approve(ctx: ConsumerFixture, query: dict[str, str], *connection_ids: uuid.UUID) -> str:
    submitted: dict[str, Any] = {key: value for key, value in query.items() if key != "code_verifier"}
    submitted["consent"] = "approve"
    submitted["connection_id"] = [str(value) for value in (connection_ids or (ctx.connection_ids[0],))]
    status, _, body = _post_form(ctx.call, "/oauth/authorize", submitted)
    assert status == 302, body
    location = _.get("location")
    assert location is not None
    return location


def _code(location: str) -> str:
    values = parse_qs(urlsplit(location).query)
    return values["code"][0]


def _exchange(
    ctx: ConsumerFixture,
    code: str,
    verifier: str,
    *,
    client_id: str = CLIENT_ID,
    secret: str = CLIENT_SECRET,
    redirect_uri: str = REDIRECT_URI,
    audience: str = "icuhub-api",
    scope: str | None = None,
):
    values: dict[str, Any] = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
        "audience": audience,
    }
    if scope is not None:
        values["scope"] = scope
    return _post_form(ctx.call, "/oauth/token", values, auth=_basic(client_id, secret))


def _grant(ctx: ConsumerFixture, *connection_ids: uuid.UUID) -> tuple[dict[str, Any], str, str]:
    query, _ = _begin(ctx)
    verifier = query["code_verifier"]
    location = _approve(ctx, query, *connection_ids)
    assert parse_qs(urlsplit(location).query)["state"] == [query["state"]]
    status, _, body = _exchange(ctx, _code(location), verifier)
    assert status == 200, body
    return _json(body), query["state"], verifier


def _forged(ctx: ConsumerFixture, token: str, **changes: Any) -> str:
    _, payload, _ = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims.update(changes)
    encoded = jwt.encode({"alg": "RS256"}, claims, ctx.private_pem)
    return encoded.decode() if isinstance(encoded, bytes) else encoded


def test_authorization_requires_state_nonce_pkce_and_exact_redirect(consumer: ConsumerFixture) -> None:
    for override in (
        {"state": ""},
        {"nonce": ""},
        {"code_challenge_method": "plain"},
        {"code_challenge": "invalid"},
        {"redirect_uri": REDIRECT_URI + "/"},
        {"response_type": "token"},
    ):
        query = _authorization_query(**override)
        query.pop("code_verifier")
        status, headers, body = consumer.call("GET", "/oauth/authorize?" + urlencode(query))
        assert status == 400
        assert headers["cache-control"] == "no-store"
        assert _json(body)["error"] in {"invalid_request", "unsupported_response_type"}


def test_consent_exchange_metadata_and_explicit_connections(consumer: ConsumerFixture) -> None:
    query, html = _begin(consumer)
    assert "Approve selected connections" in html
    assert '<form method="post" action="/oauth/authorize">' in html
    assert "Connections created later are not included" in html
    location = _approve(consumer, query, consumer.connection_ids[0])
    assert parse_qs(urlsplit(location).query)["state"] == [query["state"]]
    status, headers, body = _exchange(consumer, _code(location), query["code_verifier"])
    assert status == 200
    assert headers["cache-control"] == "no-store"
    payload = _json(body)
    assert payload["sub"] == str(consumer.user_id)
    assert payload["tenant_id"] == str(consumer.tenant_id)
    assert payload["connection_ids"] == [str(consumer.connection_ids[0])]
    assert payload["scope"] == "connections:read"
    assert payload["expires_in"] <= 300
    assert "refresh_token" not in payload
    assert "id_token" not in payload

    future = _additional_connection(consumer)
    status, _, body = consumer.call(
        "GET", f"/v1/consumer/grants/{payload['grant_id']}", {"Authorization": _basic()}
    )
    assert status == 200
    metadata = _json(body)
    assert metadata["grant_id"] == payload["grant_id"]
    assert metadata["sub"] == str(consumer.user_id)
    assert metadata["account_label"] == "Alice Example"
    assert metadata["connections"][0]["connection_id"] == str(consumer.connection_ids[0])
    assert metadata["connections"][0]["kind"] == "gitlab"
    assert metadata["connections"][0]["health"]["status"] == "healthy"
    assert future not in {uuid.UUID(item["connection_id"]) for item in metadata["connections"]}


def test_consent_denial_returns_access_denied_without_grant(consumer: ConsumerFixture) -> None:
    query, _ = _begin(consumer)
    submitted = {key: value for key, value in query.items() if key != "code_verifier"}
    submitted["consent"] = "deny"
    status, headers, body = _post_form(consumer.call, "/oauth/authorize", submitted)
    assert status == 302, body
    redirected = parse_qs(urlsplit(headers["location"]).query)
    assert redirected == {"error": ["access_denied"], "state": [query["state"]]}
    assert _owner_rows(consumer.owner_database_url, "SELECT id FROM consumer_grant") == []


def test_consent_continuation_is_post_only_and_get_does_not_consume(consumer: ConsumerFixture) -> None:
    query, _ = _begin(consumer)
    submitted = {key: value for key, value in query.items() if key != "code_verifier"}
    submitted["consent"] = "deny"
    status, headers, body = consumer.call("GET", "/oauth/authorize?" + urlencode(submitted))
    assert status == 400
    assert headers["cache-control"] == "no-store"
    assert _json(body)["error"] == "invalid_request"
    status, headers, body = _post_form(consumer.call, "/oauth/authorize", submitted)
    assert status == 302, body
    assert parse_qs(urlsplit(headers["location"]).query)["error"] == ["access_denied"]


@pytest.mark.parametrize("decision", ["approve", "deny"])
def test_unicode_nonce_supports_consent_approval_and_denial(
    consumer: ConsumerFixture, decision: str
) -> None:
    query, _ = _begin(consumer, nonce="nonce-é-秘密-🔐-1234567890")
    submitted: dict[str, Any] = {key: value for key, value in query.items() if key != "code_verifier"}
    submitted["consent"] = decision
    if decision == "approve":
        submitted["connection_id"] = str(consumer.connection_ids[0])
    status, headers, body = _post_form(consumer.call, "/oauth/authorize", submitted)
    assert status == 302, body
    redirected = parse_qs(urlsplit(headers["location"]).query)
    assert redirected["state"] == [query["state"]]
    if decision == "approve":
        assert "code" in redirected
    else:
        assert redirected["error"] == ["access_denied"]


def test_state_nonce_and_consent_approval_are_bound(consumer: ConsumerFixture) -> None:
    for field in ("state", "nonce", "consent_token"):
        query, _ = _begin(consumer)
        query[field] = "tampered-value-that-is-long-enough"
        submitted = {key: value for key, value in query.items() if key != "code_verifier"}
        submitted["consent"] = "approve"
        submitted["connection_id"] = str(consumer.connection_ids[0])
        status, _, body = _post_form(consumer.call, "/oauth/authorize", submitted)
        assert status == 400
        assert _json(body)["error"] == "invalid_request"

    query, _ = _begin(consumer)
    consumer.active["caller"] = Caller(
        id="other-user",
        tenant_id=uuid.uuid4(),
        user_id=uuid.uuid4(),
        kind="oidc",
        oidc_issuer=ISSUER,
        oidc_subject="other-user",
    )
    submitted = {key: value for key, value in query.items() if key != "code_verifier"}
    submitted["consent"] = "approve"
    submitted["connection_id"] = str(consumer.connection_ids[0])
    status, _, body = _post_form(consumer.call, "/oauth/authorize", submitted)
    assert status == 400
    assert _json(body)["error"] == "invalid_request"


def test_code_replay_and_code_expiry(consumer: ConsumerFixture) -> None:
    query, _ = _begin(consumer)
    location = _approve(consumer, query)
    code = _code(location)
    status, _, _ = _exchange(consumer, code, query["code_verifier"])
    assert status == 200
    status, _, body = _exchange(consumer, code, query["code_verifier"])
    assert status == 400
    assert _json(body)["error"] == "invalid_grant"

    expired_query, _ = _begin(consumer)
    expired_location = _approve(consumer, expired_query)
    expired_code = _code(expired_location)
    _owner_execute(
        consumer.owner_database_url,
        "UPDATE consumer_authorization_request SET code_expires_at = now() - interval '1 second' WHERE code_hash = "
        "(SELECT code_hash FROM consumer_authorization_request WHERE code_hash IS NOT NULL ORDER BY approved_at DESC LIMIT 1)",
    )
    status, _, body = _exchange(consumer, expired_code, expired_query["code_verifier"])
    assert status == 400
    assert _json(body)["error"] == "invalid_grant"


def test_code_requires_exact_redirect_verifier_client_and_scope(consumer: ConsumerFixture) -> None:
    for kind in ("verifier", "redirect", "scope"):
        query, _ = _begin(consumer)
        location = _approve(consumer, query)
        kwargs: dict[str, Any] = {}
        if kind == "verifier":
            kwargs["verifier"] = secrets.token_urlsafe(48)
        elif kind == "redirect":
            kwargs["redirect_uri"] = REDIRECT_URI + "/other"
        else:
            kwargs["scope"] = "actions:execute"
        verifier = kwargs.pop("verifier", query["code_verifier"])
        status, _, body = _exchange(consumer, _code(location), verifier, **kwargs)
        assert status == 400
        assert _json(body)["error"] in {"invalid_grant", "invalid_scope"}

    asyncio.run(
        consumer.service.provision_client(
            client_id="other-client",
            display_name="Other",
            secret=OTHER_CLIENT_SECRET,
            redirect_uris=(REDIRECT_URI,),
            allowed_scopes=SCOPES,
        )
    )
    query, _ = _begin(consumer)
    location = _approve(consumer, query)
    status, _, body = _exchange(
        consumer,
        _code(location),
        query["code_verifier"],
        client_id="other-client",
        secret=OTHER_CLIENT_SECRET,
    )
    assert status == 400
    assert _json(body)["error"] == "invalid_grant"


def test_grant_id_is_useless_without_client_auth(consumer: ConsumerFixture) -> None:
    payload, _, _ = _grant(consumer)
    path = f"/v1/consumer/grants/{payload['grant_id']}"
    for headers in ({}, {"Authorization": "Bearer " + payload["access_token"]}, {"Authorization": _basic(secret="bad")}):
        status, _, body = consumer.call("GET", path, headers)
        assert status == 401
        assert _json(body)["error"] == "invalid_client"
    status, _, _ = _post_form(
        consumer.call,
        "/v1/consumer/token",
        {"grant_id": payload["grant_id"], "audience": "icuhub-api"},
    )
    assert status == 401


def test_renewal_audience_scope_and_client_binding(consumer: ConsumerFixture) -> None:
    payload, _, _ = _grant(consumer)
    for values in (
        {"grant_id": payload["grant_id"], "audience": "https://wrong"},
        {"grant_id": payload["grant_id"], "audience": "icuhub-api", "scope": "actions:execute"},
    ):
        status, _, body = _post_form(consumer.call, "/v1/consumer/token", values, auth=_basic())
        assert status == 400
        assert _json(body)["error"] in {"invalid_request", "invalid_scope"}
    status, _, body = _post_form(
        consumer.call,
        "/v1/consumer/token",
        {"grant_id": payload["grant_id"], "audience": "icuhub-mcp", "scope": "connections:read"},
        auth=_basic(),
    )
    assert status == 200
    renewed = _json(body)
    assert renewed["grant_id"] == payload["grant_id"]
    assert renewed["access_token"] != payload["access_token"]
    assert renewed["audience"] == "icuhub-mcp"
    assert "refresh_token" not in renewed and "id_token" not in renewed


def test_relink_supersedes_prior_grant_and_revokes_its_tokens(consumer: ConsumerFixture) -> None:
    first, _, _ = _grant(consumer)
    second, _, _ = _grant(consumer)
    assert first["grant_id"] != second["grant_id"]
    status, _, body = consumer.call(
        "GET", f"/v1/consumer/grants/{first['grant_id']}", {"Authorization": _basic()}
    )
    assert status == 200
    assert _json(body)["status"] == "superseded"
    with pytest.raises(ConsumerTokenValidationError):
        asyncio.run(consumer.service.consume_access_token(first["access_token"], required_audience="icuhub-api"))
    identity = asyncio.run(consumer.service.consume_access_token(second["access_token"], required_audience="icuhub-api"))
    assert identity.grant_id == uuid.UUID(second["grant_id"])
    assert identity.allows_connection(consumer.connection_ids[0])
    assert not identity.allows_connection(consumer.connection_ids[1])


def test_single_use_concurrent_jti_and_http_replay(consumer: ConsumerFixture) -> None:
    payload, _, _ = _grant(consumer)
    token = payload["access_token"]

    async def concurrent() -> tuple[int, int]:
        results = await asyncio.gather(
            *(
                consumer.service.consume_access_token(token, required_audience="icuhub-api")
                for _ in range(16)
            ),
            return_exceptions=True,
        )
        successes = sum(isinstance(result, ConsumerIdentity) for result in results)
        failures = sum(isinstance(result, ConsumerTokenValidationError) for result in results)
        return successes, failures

    assert asyncio.run(concurrent()) == (1, 15)

    replayed, _, _ = _grant(consumer)
    headers = {"Authorization": "Bearer " + replayed["access_token"]}
    status, _, body = consumer.call("GET", "/v1/consumer/protected", headers)
    assert status == 200
    assert _json(body)["sub"] == str(consumer.user_id)
    status, _, _ = consumer.call("GET", "/v1/consumer/protected", headers)
    assert status == 401


def test_wrong_user_client_grant_scope_and_audience_do_not_consume_original(consumer: ConsumerFixture) -> None:
    payload, _, _ = _grant(consumer)
    original = payload["access_token"]
    claims = consumer.service.tokens.decode_access_token(original, required_audience="icuhub-api")
    other_user = uuid.uuid4()
    forged_tokens = (
        _forged(consumer, original, sub=str(other_user)),
        _forged(consumer, original, client_id="other-client"),
        _forged(consumer, original, grant_id=str(uuid.uuid4())),
        _forged(consumer, original, scope="actions:execute"),
    )
    for forged in forged_tokens:
        with pytest.raises(ConsumerTokenValidationError):
            asyncio.run(consumer.service.consume_access_token(forged, required_audience="icuhub-api"))
    with pytest.raises(ConsumerTokenValidationError):
        asyncio.run(consumer.service.consume_access_token(original, required_audience="icuhub-mcp"))
    with pytest.raises(ConsumerTokenValidationError):
        asyncio.run(
            consumer.service.consume_access_token(
                original, required_audience="icuhub-api", required_scopes=("actions:execute",)
            )
        )
    identity = asyncio.run(consumer.service.consume_access_token(original, required_audience="icuhub-api"))
    assert identity.user_id == claims.subject


def test_token_revocation(consumer: ConsumerFixture) -> None:
    payload, _, _ = _grant(consumer)
    status, _, _ = _post_form(
        consumer.call,
        "/oauth/revoke",
        {"token": payload["access_token"], "token_type_hint": "access_token"},
        auth=_basic(),
    )
    assert status == 200
    with pytest.raises(ConsumerTokenValidationError):
        asyncio.run(consumer.service.consume_access_token(payload["access_token"], required_audience="icuhub-api"))


def test_grant_revocation_revokes_tokens(consumer: ConsumerFixture) -> None:
    payload, _, _ = _grant(consumer)
    status, _, _ = consumer.call(
        "DELETE", f"/v1/consumer/grants/{payload['grant_id']}", {"Authorization": _basic()}
    )
    assert status == 204
    with pytest.raises(ConsumerTokenValidationError):
        asyncio.run(consumer.service.consume_access_token(payload["access_token"], required_audience="icuhub-api"))
    status, _, body = _post_form(
        consumer.call,
        "/v1/consumer/token",
        {"grant_id": payload["grant_id"], "audience": "icuhub-api"},
        auth=_basic(),
    )
    assert status == 400
    assert _json(body)["error"] == "invalid_grant"


def test_user_disable_revokes_grants_and_tokens(consumer: ConsumerFixture) -> None:
    payload, _, _ = _grant(consumer)
    _owner_execute(
        consumer.owner_database_url,
        "UPDATE end_user SET disabled_at = now() WHERE id = :id",
        {"id": consumer.user_id},
    )
    with pytest.raises(ConsumerTokenValidationError):
        asyncio.run(consumer.service.consume_access_token(payload["access_token"], required_audience="icuhub-api"))
    rows = _owner_rows(
        consumer.owner_database_url,
        "SELECT status FROM consumer_grant WHERE id = :id",
        {"id": payload["grant_id"]},
    )
    assert rows[0]["status"] == "revoked"


def test_client_disable_revokes_grants_tokens_and_client_auth(consumer: ConsumerFixture) -> None:
    payload, _, _ = _grant(consumer)
    assert asyncio.run(consumer.service.disable_client(CLIENT_ID))
    with pytest.raises(ConsumerTokenValidationError):
        asyncio.run(consumer.service.consume_access_token(payload["access_token"], required_audience="icuhub-api"))
    status, _, _ = consumer.call(
        "GET", f"/v1/consumer/grants/{payload['grant_id']}", {"Authorization": _basic()}
    )
    assert status == 401


def test_client_disable_route_rejects_delegated_admin_and_audits_human_admin(
    consumer: ConsumerFixture,
) -> None:
    payload, _, _ = _grant(consumer)
    path = f"/v1/admin/consumer/clients/{CLIENT_ID}/disable"
    consumer.active["caller"] = Caller(
        id="delegated-admin",
        tenant_id=consumer.tenant_id,
        user_id=consumer.user_id,
        roles=frozenset({"admin"}),
        kind="consumer",
        client_id=CLIENT_ID,
        grant_id=uuid.UUID(payload["grant_id"]),
        audience="icuhub-api",
        scopes=frozenset({"connections:read", "connections:manage", "actions:execute"}),
        connection_ids=(consumer.connection_ids[0],),
    )
    status, _, body = consumer.call("POST", path)
    assert status == 403, body
    assert _owner_rows(
        consumer.owner_database_url,
        "SELECT disabled_at FROM consumer_client WHERE id = :id",
        {"id": CLIENT_ID},
    ) == [{"disabled_at": None}]

    consumer.active["caller"] = Caller(
        id="human-admin",
        tenant_id=consumer.tenant_id,
        user_id=consumer.user_id,
        roles=frozenset({"admin"}),
        kind="oidc",
        oidc_issuer=ISSUER,
        oidc_subject="consumer-user",
    )
    status, _, body = consumer.call("POST", path)
    assert status == 204, body
    with pytest.raises(ConsumerTokenValidationError):
        asyncio.run(consumer.service.consume_access_token(payload["access_token"], required_audience="icuhub-api"))
    audit_rows = _owner_rows(
        consumer.owner_database_url,
        "SELECT caller_id, detail_json::text AS detail_json FROM audit_record "
        "WHERE operation = 'consumer.client.disable'",
    )
    assert len(audit_rows) == 1
    assert audit_rows[0]["caller_id"] == "human-admin"
    detail = json.loads(audit_rows[0]["detail_json"])
    assert detail["client_id"] == CLIENT_ID
    assert detail["disabled_at"]
    assert CLIENT_SECRET not in json.dumps(detail)


def test_grant_expiry_prevents_renewal_and_consumption(consumer: ConsumerFixture) -> None:
    payload, _, _ = _grant(consumer)
    _owner_execute(
        consumer.owner_database_url,
        "UPDATE consumer_grant SET expires_at = now() - interval '1 second' WHERE id = :id",
        {"id": payload["grant_id"]},
    )
    with pytest.raises(ConsumerTokenValidationError):
        asyncio.run(consumer.service.consume_access_token(payload["access_token"], required_audience="icuhub-api"))
    status, _, _ = _post_form(
        consumer.call,
        "/v1/consumer/token",
        {"grant_id": payload["grant_id"], "audience": "icuhub-api"},
        auth=_basic(),
    )
    assert status == 400


def test_jwks_audience_scope_expiry_and_no_auth_fallback(consumer: ConsumerFixture) -> None:
    status, headers, body = consumer.call("GET", "/.well-known/jwks.json")
    assert status == 200
    assert headers["cache-control"] == "no-store"
    key = _json(body)["keys"][0]
    assert key["kty"] == "RSA" and key["use"] == "sig"
    assert not {"d", "p", "q", "dp", "dq", "qi", "k"}.intersection(key)

    payload, _, _ = _grant(consumer)
    token = payload["access_token"]
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    claims = consumer.service.tokens.decode_access_token(token, required_audience="icuhub-api")
    forged = jwt.encode(
        {"alg": "RS256"},
        {
            "iss": HUB_ISSUER,
            "sub": str(claims.subject),
            "aud": "icuhub-api",
            "client_id": CLIENT_ID,
            "grant_id": str(claims.grant_id),
            "scope": "connections:read",
            "iat": int(time.time()),
            "nbf": int(time.time()),
            "exp": int(time.time()) + 60,
            "jti": claims.jti,
            "token_use": "access_token",
        },
        other_key,
    )
    with pytest.raises(ConsumerTokenValidationError):
        asyncio.run(
            consumer.service.consume_access_token(
                forged.decode() if isinstance(forged, bytes) else forged,
                required_audience="icuhub-api",
            )
        )
    expired = _forged(
        consumer,
        token,
        iat=int(time.time()) - 120,
        nbf=int(time.time()) - 120,
        exp=int(time.time()) - 60,
    )
    with pytest.raises(ConsumerTokenValidationError):
        asyncio.run(consumer.service.consume_access_token(expired, required_audience="icuhub-api"))
    too_long = _forged(
        consumer,
        token,
        iat=int(time.time()),
        nbf=int(time.time()),
        exp=int(time.time()) + 301,
    )
    with pytest.raises(ConsumerTokenValidationError):
        asyncio.run(consumer.service.consume_access_token(too_long, required_audience="icuhub-api"))
    status, _, _ = consumer.call(
        "GET", "/v1/consumer/protected", {"Authorization": "Bearer icuhub_abcdefghi_service_secret"}
    )
    assert status == 401


def test_no_reusable_protocol_secrets_are_persisted(consumer: ConsumerFixture) -> None:
    query, _ = _begin(consumer)
    location = _approve(consumer, query)
    code = _code(location)
    status, _, body = _exchange(consumer, code, query["code_verifier"])
    assert status == 200
    token = _json(body)["access_token"]
    forbidden = (CLIENT_SECRET, query["code_verifier"], query["state"], query["consent_token"], code, token)
    for table in (
        "consumer_client",
        "consumer_authorization_request",
        "consumer_grant",
        "consumer_grant_connection",
        "consumer_access_token",
        "audit_record",
    ):
        rows = _owner_rows(consumer.owner_database_url, f"SELECT row_to_json(t) AS value FROM {table} AS t")
        serialized = json.dumps(rows, default=str)
        for secret in forbidden:
            assert secret not in serialized
    token_rows = _owner_rows(consumer.owner_database_url, "SELECT jti_hash FROM consumer_access_token")
    assert len(token_rows) == 1
    assert re.fullmatch(r"[0-9a-f]{64}", token_rows[0]["jti_hash"])

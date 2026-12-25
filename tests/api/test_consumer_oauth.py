"""Database-backed consumer OAuth, grant, token, and revocation contract tests."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import secrets
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote_plus, urlencode, urlsplit

import pytest
from authlib.jose import JsonWebKey, jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI
from sqlalchemy import text

import icuhub.api.browser as browser_api
import icuhub.api.consumer as consumer_api
import icuhub.core.consumer_oauth as consumer_core
from icuhub.api.auth import current_caller
from icuhub.api.browser import get_local_auth_service
from icuhub.api.browser_oidc import EnterpriseOidcBrowserService
from icuhub.api.consumer import _optional_direct_caller, register_consumer_routes
from icuhub.api.consumer_auth import current_consumer_api, get_consumer_oauth_service
from icuhub.api.problems import install_problem_handlers
from icuhub.api.rest.users import router as users_router
from icuhub.core.auth_types import Caller
from icuhub.core.consumer_oauth import (
    ConsumerAuthorizationParameters,
    ConsumerIdentity,
    ConsumerOAuthError,
    ConsumerOAuthService,
)
from icuhub.core.consumer_tokens import (
    ConsumerOAuthConfig,
    ConsumerOAuthConfigurationError,
    ConsumerTokenValidationError,
    digest_secret,
    pkce_challenge,
)
from icuhub.core.local_auth import (
    LocalAuthenticationError,
    LocalBrowserSession,
    LocalCsrfError,
    LocalPrincipal,
)
from icuhub.settings import Settings, get_settings
from icuhub.storage.consumer import cleanup_authorizations, start_enterprise_authorization
from icuhub.storage.db import create_engine, session_scope
from icuhub.storage.models import Connection
from icuhub.storage.system import bootstrap_end_user, end_user_by_identity

CLIENT_ID = "aila-test"
CLIENT_SECRET = "aila-secret-" + secrets.token_urlsafe(32)
OTHER_CLIENT_SECRET = "other-secret-" + secrets.token_urlsafe(32)
REDIRECT_URI = "https://aila.example.test/oauth/callback"
SCOPES = ("actions:execute", "connections:manage", "connections:read", "offline_access", "operations:execute")
ISSUER = "https://idp.example.test"
HUB_ISSUER = "https://hub.example.test"
AILA_ORIGIN = "https://aila.example.test"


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


def test_loopback_http_consumer_issuer_and_redirect_are_explicitly_allowed(tmp_path: Path) -> None:
    config = ConsumerOAuthConfig(
        issuer="http://localhost:8080/",
        signing_key_file=tmp_path / "consumer-private.pem",
    )
    assert config.issuer == "http://localhost:8080"
    consumer_core._validate_redirect_uri("http://localhost:3000/me/integrations/icuhub/callback")
    with pytest.raises(ConsumerOAuthConfigurationError, match="HTTPS URL or loopback HTTP URL"):
        ConsumerOAuthConfig(
            issuer="http://icuhub.example.test",
            signing_key_file=tmp_path / "consumer-private.pem",
        )
    with pytest.raises(ConsumerOAuthError, match="invalid redirect URI"):
        consumer_core._validate_redirect_uri("http://aila.example.test/callback")


def _post_form(call: Any, path: str, values: dict[str, Any], *, auth: str | None = None):
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if path == "/oauth/authorize":
        headers["Origin"] = HUB_ISSUER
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
    monkeypatch.setenv("ICUHUB_PUBLIC_BASE_URL", HUB_ISSUER)
    get_settings.cache_clear()
    get_local_auth_service.cache_clear()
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
    app.dependency_overrides[_optional_direct_caller] = lambda: active["caller"]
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
    get_local_auth_service.cache_clear()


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


def _consent_values(query: dict[str, str]) -> dict[str, Any]:
    return {
        key: value
        for key, value in query.items()
        if key in {"request_id", "consent_token"}
    }


def _approve(ctx: ConsumerFixture, query: dict[str, str], *connection_ids: uuid.UUID) -> str:
    submitted = _consent_values(query)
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
    assert "Approve authorization" in html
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


def test_consent_approval_persists_scoped_bindings_before_exchange(consumer: ConsumerFixture) -> None:
    query, html = _begin(consumer)
    selected = consumer.connection_ids
    assert all(str(connection_id) in html for connection_id in selected)

    location = _approve(consumer, query, *selected)
    grants = _owner_rows(
        consumer.owner_database_url,
        "SELECT id, tenant_id, user_id, client_id, status FROM consumer_grant",
    )
    assert len(grants) == 1
    grant = grants[0]
    assert grant["tenant_id"] == consumer.tenant_id
    assert grant["user_id"] == consumer.user_id
    assert grant["client_id"] == CLIENT_ID
    assert grant["status"] == "pending"
    requests = _owner_rows(
        consumer.owner_database_url,
        "SELECT grant_id FROM consumer_authorization_request WHERE id = :id",
        {"id": query["request_id"]},
    )
    assert requests == [{"grant_id": grant["id"]}]
    bindings = _owner_rows(
        consumer.owner_database_url,
        "SELECT grant_id, connection_id, tenant_id, user_id FROM consumer_grant_connection "
        "WHERE grant_id = :grant_id ORDER BY connection_id",
        {"grant_id": grant["id"]},
    )
    assert {row["connection_id"] for row in bindings} == set(selected)
    assert all(
        row["grant_id"] == grant["id"]
        and row["tenant_id"] == consumer.tenant_id
        and row["user_id"] == consumer.user_id
        for row in bindings
    )

    replay = _consent_values(query)
    replay["consent"] = "approve"
    replay["connection_id"] = [str(value) for value in selected]
    status, _, body = _post_form(consumer.call, "/oauth/authorize", replay)
    assert status == 400
    assert _json(body)["error"] == "invalid_request"
    assert _owner_rows(consumer.owner_database_url, "SELECT id FROM consumer_grant") == [{"id": grant["id"]}]
    assert len(_owner_rows(consumer.owner_database_url, "SELECT * FROM consumer_grant_connection")) == len(selected)

    status, _, body = _exchange(consumer, _code(location), query["code_verifier"])
    assert status == 200, body
    payload = _json(body)
    assert payload["grant_id"] == str(grant["id"])
    assert set(payload["connection_ids"]) == {str(value) for value in selected}
    assert _owner_rows(consumer.owner_database_url, "SELECT id, status FROM consumer_grant") == [
        {"id": grant["id"], "status": "active"}
    ]
    assert len(_owner_rows(consumer.owner_database_url, "SELECT * FROM consumer_grant_connection")) == len(selected)


@pytest.mark.parametrize("invalid_kind", ["unknown", "unowned", "cross_tenant", "paused"])
def test_consent_rejects_invalid_connections_without_partial_approval(
    consumer: ConsumerFixture, invalid_kind: str
) -> None:
    invalid_id = uuid.uuid4()
    if invalid_kind == "unowned":
        _owner_execute(
            consumer.owner_database_url,
            """
            INSERT INTO connection (
                id, tenant_id, owner_user_id, kind, slug, display_name, config_json,
                egress_class, allowed_operations, status, quarantine_reason
            ) VALUES (
                :id, :tenant_id, NULL, 'gitlab', 'unowned', 'Unowned', '{}'::jsonb,
                'vendor_tenant', ARRAY['read_project'], 'disabled', 'unowned test connection'
            )
            """,
            {"id": invalid_id, "tenant_id": consumer.tenant_id},
        )
    elif invalid_kind == "paused":
        _owner_execute(
            consumer.owner_database_url,
            """
            INSERT INTO connection (
                id, tenant_id, owner_user_id, kind, slug, display_name, config_json,
                egress_class, allowed_operations, status, quarantine_reason
            ) VALUES (
                :id, :tenant_id, :user_id, 'gitlab', 'paused', 'Paused', '{}'::jsonb,
                'vendor_tenant', ARRAY['read_project'], 'paused', NULL
            )
            """,
            {"id": invalid_id, "tenant_id": consumer.tenant_id, "user_id": consumer.user_id},
        )
    elif invalid_kind == "cross_tenant":
        _, other_connections = asyncio.run(_seed_user("other-consumer-user"))
        invalid_id = other_connections[0]

    query, html = _begin(consumer)
    assert str(invalid_id) not in html
    submitted = _consent_values(query)
    submitted["consent"] = "approve"
    submitted["connection_id"] = [str(consumer.connection_ids[0]), str(invalid_id)]
    status, _, body = _post_form(consumer.call, "/oauth/authorize", submitted)
    assert status == 400
    assert _json(body)["error"] == "invalid_request"
    requests = _owner_rows(
        consumer.owner_database_url,
        "SELECT approved_at, code_hash, grant_id FROM consumer_authorization_request WHERE id = :id",
        {"id": query["request_id"]},
    )
    assert requests == [{"approved_at": None, "code_hash": None, "grant_id": None}]
    assert _owner_rows(consumer.owner_database_url, "SELECT id FROM consumer_grant") == []
    assert _owner_rows(consumer.owner_database_url, "SELECT grant_id FROM consumer_grant_connection") == []


def test_pausing_after_approval_prevents_exchange_activation(consumer: ConsumerFixture) -> None:
    query, _ = _begin(consumer)
    location = _approve(consumer, query, consumer.connection_ids[0])
    request = _owner_rows(
        consumer.owner_database_url,
        "SELECT grant_id FROM consumer_authorization_request WHERE id = :id",
        {"id": query["request_id"]},
    )[0]
    grant_id = request["grant_id"]
    assert _owner_rows(
        consumer.owner_database_url,
        "SELECT status FROM consumer_grant WHERE id = :id",
        {"id": grant_id},
    ) == [{"status": "pending"}]

    _owner_execute(
        consumer.owner_database_url,
        "UPDATE connection SET status = 'paused' WHERE id = :id",
        {"id": consumer.connection_ids[0]},
    )
    status, _, body = _exchange(consumer, _code(location), query["code_verifier"])
    assert status == 400
    assert _json(body)["error"] == "invalid_grant"
    assert _owner_rows(
        consumer.owner_database_url,
        "SELECT status FROM consumer_grant WHERE id = :id",
        {"id": grant_id},
    ) == [{"status": "pending"}]
    assert _owner_rows(
        consumer.owner_database_url,
        "SELECT grant_id, connection_id FROM consumer_grant_connection WHERE grant_id = :id",
        {"id": grant_id},
    ) == [{"grant_id": grant_id, "connection_id": consumer.connection_ids[0]}]
    assert _owner_rows(
        consumer.owner_database_url,
        "SELECT consumed_at FROM consumer_authorization_request WHERE id = :id",
        {"id": query["request_id"]},
    ) == [{"consumed_at": None}]
    assert _owner_rows(consumer.owner_database_url, "SELECT jti_hash FROM consumer_access_token") == []


def test_consent_denial_returns_access_denied_without_grant(consumer: ConsumerFixture) -> None:
    query, _ = _begin(consumer)
    submitted = _consent_values(query)
    submitted["consent"] = "deny"
    status, headers, body = _post_form(consumer.call, "/oauth/authorize", submitted)
    assert status == 302, body
    redirected = parse_qs(urlsplit(headers["location"]).query)
    assert redirected == {"error": ["access_denied"], "state": [query["state"]]}
    assert _owner_rows(consumer.owner_database_url, "SELECT id FROM consumer_grant") == []


def test_consent_continuation_is_post_only_and_get_does_not_consume(consumer: ConsumerFixture) -> None:
    query, _ = _begin(consumer)
    submitted = _consent_values(query)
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
    submitted: dict[str, Any] = _consent_values(query)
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


def test_consent_request_and_capability_are_bound(consumer: ConsumerFixture) -> None:
    for field in ("request_id", "consent_token"):
        query, _ = _begin(consumer)
        query[field] = "tampered-value-that-is-long-enough"
        submitted = _consent_values(query)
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
    submitted = _consent_values(query)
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
    forbidden = (CLIENT_SECRET, query["code_verifier"], query["consent_token"], code, token)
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


def test_bootstrap_permits_zero_connections_without_execution_scope(consumer: ConsumerFixture) -> None:
    query, html = _begin(
        consumer,
        scope="offline_access connections:read connections:manage",
        authorization_mode="bootstrap",
    )
    assert "Bootstrap permits an empty selection" in html
    submitted = _consent_values(query)
    submitted["consent"] = "approve"
    status, headers, body = _post_form(consumer.call, "/oauth/authorize", submitted)
    assert status == 302, body
    location = headers["location"]
    assert parse_qs(urlsplit(location).query)["state"] == [query["state"]]
    status, _, body = _exchange(consumer, _code(location), query["code_verifier"])
    assert status == 200, body
    payload = _json(body)
    assert payload["connection_ids"] == []
    assert set(payload["scope"].split()) == {"offline_access", "connections:read", "connections:manage"}
    rows = _owner_rows(
        consumer.owner_database_url,
        "SELECT authorization_mode, selected_connection_ids FROM consumer_authorization_request WHERE id = :id",
        {"id": query["request_id"]},
    )
    assert rows[0]["authorization_mode"] == "bootstrap"
    assert rows[0]["selected_connection_ids"] == []
    for scope in ("operations:execute", "actions:execute"):
        status, _, body = _post_form(
            consumer.call,
            "/v1/consumer/token",
            {"grant_id": payload["grant_id"], "audience": "icuhub-api", "scope": scope},
            auth=_basic(),
        )
        assert status == 400
        assert _json(body)["error"] == "invalid_scope"


def test_full_mode_and_database_accept_empty_connection_selection(consumer: ConsumerFixture) -> None:
    _owner_execute(
        consumer.owner_database_url,
        "DELETE FROM connection WHERE tenant_id = :tenant_id AND owner_user_id = :user_id",
        {"tenant_id": consumer.tenant_id, "user_id": consumer.user_id},
    )
    full_scopes = "offline_access connections:read connections:manage operations:execute actions:execute"
    query, html = _begin(consumer, scope=full_scopes)
    assert "Approving grants no existing connection access and enables first-connection creation" in html
    assert 'value="approve">Approve authorization</button>' in html
    submitted = _consent_values(query)
    submitted["consent"] = "approve"
    status, headers, body = _post_form(consumer.call, "/oauth/authorize", submitted)
    assert status == 302, body
    location = headers["location"]
    assert parse_qs(urlsplit(location).query)["state"] == [query["state"]]
    status, _, body = _exchange(consumer, _code(location), query["code_verifier"])
    assert status == 200, body
    payload = _json(body)
    assert payload["connection_ids"] == []
    assert set(payload["scope"].split()) == set(full_scopes.split())
    assert _owner_rows(consumer.owner_database_url, "SELECT * FROM consumer_grant_connection") == []
    status, _, body = _post_form(
        consumer.call,
        "/v1/consumer/token",
        {"grant_id": payload["grant_id"], "audience": "icuhub-api", "scope": "connections:manage"},
        auth=_basic(),
    )
    assert status == 200, body
    assert _json(body)["connection_ids"] == []

    query, _ = _begin(consumer)
    rows = _owner_rows(
        consumer.owner_database_url,
        "SELECT icuhub_consumer_authorization_approve("
        ":request_id, :user_id, :consent_hash, :state_hash, :code_hash, '{}'::uuid[], "
        "now(), now() + interval '1 minute', :grant_id, now() + interval '1 hour')",
        {
            "request_id": query["request_id"],
            "user_id": consumer.user_id,
            "consent_hash": digest_secret(query["consent_token"]),
            "state_hash": digest_secret(query["state"]),
            "code_hash": digest_secret(secrets.token_urlsafe(32)),
            "grant_id": uuid.uuid4(),
        },
    )
    assert rows == [{"icuhub_consumer_authorization_approve": REDIRECT_URI}]


def test_bootstrap_requires_named_mode_and_exact_scope_set(consumer: ConsumerFixture) -> None:
    for overrides in (
        {"authorization_mode": "bootstrap"},
        {"authorization_mode": "other"},
        {
            "authorization_mode": "bootstrap",
            "scope": "offline_access connections:read connections:manage actions:execute",
        },
        {"authorization_mode": "bootstrap", "scope": "connections:read connections:manage"},
    ):
        query = _authorization_query(**overrides)
        query.pop("code_verifier")
        status, _, body = consumer.call("GET", "/oauth/authorize?" + urlencode(query))
        assert status == 400
        assert _json(body)["error"] in {"invalid_request", "invalid_scope"}


def test_request_is_persisted_before_authentication(consumer: ConsumerFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    original_caller = consumer.caller
    consumer.active["caller"] = None  # type: ignore[assignment]
    monkeypatch.setattr(
        consumer_api,
        "get_settings",
        lambda: get_settings().model_copy(update={"local_auth_enabled": True}),
    )
    query = _authorization_query()
    query.pop("code_verifier")
    status, headers, body = consumer.call("GET", "/oauth/authorize?" + urlencode(query))
    assert status == 302, body
    location = headers["location"]
    assert location.startswith("/auth/login?request_id=")
    for name in ("state", "nonce", "code_challenge", "redirect_uri", "scope"):
        assert name not in parse_qs(urlsplit(location).query)
    request_id = parse_qs(urlsplit(location).query)["request_id"][0]
    rows = _owner_rows(
        consumer.owner_database_url,
        "SELECT tenant_id, user_id, client_id, redirect_uri, scopes, state, oidc_nonce, code_challenge, "
        "authorization_mode, consent_token_hash FROM consumer_authorization_request WHERE id = :id",
        {"id": request_id},
    )
    assert rows[0]["tenant_id"] is None and rows[0]["user_id"] is None
    assert rows[0]["consent_token_hash"] is None
    assert rows[0]["state"] == query["state"]
    assert rows[0]["oidc_nonce"] == query["nonce"]
    assert rows[0]["code_challenge"] == query["code_challenge"]
    assert rows[0]["authorization_mode"] == "full"

    consumer.active["caller"] = original_caller
    status, _, body = consumer.call("GET", f"/oauth/authorize?request_id={request_id}")
    assert status == 200, body
    assert b'name="request_id"' in body
    assert query["state"].encode() not in body
    assert query["nonce"].encode() not in body
    assert query["code_challenge"].encode() not in body


def test_consumer_and_service_callers_cannot_consent(consumer: ConsumerFixture) -> None:
    original = consumer.caller
    for caller in (
        Caller(id="service", tenant_id=consumer.tenant_id, kind="service_account"),
        Caller(
            id="delegated",
            tenant_id=consumer.tenant_id,
            user_id=consumer.user_id,
            kind="consumer",
            client_id=CLIENT_ID,
            grant_id=uuid.uuid4(),
        ),
    ):
        consumer.active["caller"] = caller
        query = _authorization_query()
        query.pop("code_verifier")
        status, _, body = consumer.call("GET", "/oauth/authorize?" + urlencode(query))
        assert status == 403
        assert _json(body)["error"] == "access_denied"
    consumer.active["caller"] = original


def test_local_browser_session_can_consent_without_bearer_authority(consumer: ConsumerFixture) -> None:
    csrf = secrets.token_urlsafe(32)
    now = datetime.now(UTC)
    principal = LocalPrincipal(
        account_id=uuid.uuid4(),
        user_id=consumer.user_id,
        tenant_id=consumer.tenant_id,
        email="local@example.test",
        display_name="Local Person",
        roles=frozenset(),
        groups=frozenset(),
    )
    session = LocalBrowserSession(
        session_id=uuid.uuid4(),
        principal=principal,
        csrf_hash=hashlib.sha256(f"icuhub-local-browser-csrf\0{csrf}".encode()).hexdigest(),
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(hours=1),
        idle_expires_at=now + timedelta(hours=1),
    )

    class LocalAdapter:
        async def authenticate_browser_session(
            self, token: str, *, csrf_token: str | None = None, require_csrf: bool = False
        ) -> LocalBrowserSession:
            if token != "local-session" or (require_csrf and not session.csrf_matches(csrf_token or "")):
                raise LocalAuthenticationError("invalid session")
            return session

        def require_exact_origin(self, origin: str | None) -> None:
            if origin != HUB_ISSUER:
                raise LocalCsrfError("invalid origin")

    consumer.active["caller"] = None  # type: ignore[assignment]
    consumer.app.dependency_overrides[get_local_auth_service] = lambda: LocalAdapter()
    cookie = f"__Host-icuhub_session=local-session; __Host-icuhub_csrf={csrf}"
    query = _authorization_query()
    verifier = query.pop("code_verifier")
    status, _, body = consumer.call("GET", "/oauth/authorize?" + urlencode(query), {"Cookie": cookie})
    assert status == 200, body
    assert b"Local Person" in body
    request_id = re.search(rb'name="request_id" value="([^"]+)"', body)
    consent_token = re.search(rb'name="consent_token" value="([^"]+)"', body)
    assert request_id and consent_token
    submitted = {
        "request_id": request_id.group(1).decode(),
        "consent_token": consent_token.group(1).decode(),
        "csrf_token": csrf,
        "consent": "approve",
        "connection_id": str(consumer.connection_ids[0]),
    }
    status, headers, body = consumer.call(
        "POST",
        "/oauth/authorize",
        {
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": HUB_ISSUER,
            "Cookie": cookie,
        },
        _form(submitted),
    )
    assert status == 302, body
    location = headers["location"]
    status, _, body = _exchange(consumer, _code(location), verifier)
    assert status == 200, body
    assert _json(body)["sub"] == str(consumer.user_id)


def test_json_local_account_authorization_consent_origin_and_final_callback(
    consumer: ConsumerFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    configured = get_settings().model_copy(
        update={
            "local_auth_enabled": True,
            "signup_enabled": True,
            "recovery_enabled": True,
            "aila_origin": AILA_ORIGIN,
        }
    )
    monkeypatch.setattr(consumer_api, "get_settings", lambda: configured)
    monkeypatch.setattr(browser_api, "get_settings", lambda: configured)
    consumer.active["caller"] = None  # type: ignore[assignment]

    csrf = secrets.token_urlsafe(32)
    now = datetime.now(UTC)
    principal = LocalPrincipal(
        account_id=uuid.uuid4(),
        user_id=consumer.user_id,
        tenant_id=consumer.tenant_id,
        email="json-local@example.test",
        display_name="JSON Local Person",
        roles=frozenset(),
        groups=frozenset(),
    )
    session = LocalBrowserSession(
        session_id=uuid.uuid4(),
        principal=principal,
        csrf_hash=hashlib.sha256(f"icuhub-local-browser-csrf\0{csrf}".encode()).hexdigest(),
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(hours=1),
        idle_expires_at=now + timedelta(hours=1),
    )

    class LocalAdapter:
        async def authenticate_browser_session(
            self, token: str, *, csrf_token: str | None = None, require_csrf: bool = False
        ) -> LocalBrowserSession:
            if token != "aila-local-session" or (require_csrf and not session.csrf_matches(csrf_token or "")):
                raise LocalAuthenticationError("invalid session")
            return session

        def require_exact_origin(self, origin: str | None) -> None:
            if origin != HUB_ISSUER:
                raise LocalCsrfError("invalid origin")

        def require_aila_origin(self, origin: str | None) -> None:
            if origin != AILA_ORIGIN:
                raise LocalCsrfError("invalid origin")

    consumer.app.dependency_overrides[get_local_auth_service] = lambda: LocalAdapter()
    cookie = f"__Host-icuhub_session=aila-local-session; __Host-icuhub_csrf={csrf}"
    query = _authorization_query()
    verifier = query.pop("code_verifier")
    status, headers, body = consumer.call(
        "GET", "/oauth/authorize?" + urlencode(query), {"Accept": "application/json"}
    )
    assert status == 200, body
    assert "location" not in headers
    required = _json(body)
    assert required["status"] == "authentication_required"
    assert required["capabilities"] == {
        "local_auth": True,
        "signup": True,
        "recovery": True,
        "email_delivery": False,
        "enterprise_sso_url": None,
    }
    request_id = required["request_id"]
    assert datetime.fromisoformat(required["expires_at"]) > now

    status, _, body = consumer.call(
        "GET", f"/oauth/authorize?request_id={request_id}", {"Accept": "application/json"}
    )
    assert status == 200
    assert _json(body)["status"] == "authentication_required"

    status, _, body = consumer.call(
        "GET",
        f"/oauth/authorize?request_id={request_id}",
        {"Accept": "application/json", "Cookie": cookie},
    )
    assert status == 200, body
    consent = _json(body)
    assert consent["status"] == "consent_required"
    assert consent["request_id"] == request_id
    assert consent["client_name"] == "AILA test consumer"
    assert consent["user_name"] == "JSON Local Person"
    assert consent["scopes"] == ["connections:read"]
    assert consent["authorization_mode"] == "full"
    assert consent["csrf_token"] == csrf
    assert datetime.fromisoformat(consent["expires_at"]) > now
    assert consent["connections"]
    assert set(consent["connections"][0]) == {"connection_id", "kind", "slug", "display_name", "status"}
    assert consent["connections"][0]["status"] == "active"

    submitted = {
        "request_id": request_id,
        "consent_token": consent["consent_token"],
        "csrf_token": csrf,
        "consent": "approve",
        "connection_id": [str(consumer.connection_ids[0])],
    }
    status, _, body = consumer.call(
        "POST",
        "/oauth/authorize",
        {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Origin": HUB_ISSUER,
            "Cookie": cookie,
        },
        json.dumps(submitted).encode(),
    )
    assert status == 403
    assert _json(body)["error"] == "invalid_origin"
    assert consent["consent_token"] not in body.decode()

    invalid_submitted = {**submitted, "connection_id": str(consumer.connection_ids[0])}
    status, _, body = consumer.call(
        "POST",
        "/oauth/authorize",
        {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Origin": AILA_ORIGIN,
            "Cookie": cookie,
        },
        json.dumps(invalid_submitted).encode(),
    )
    assert status == 400
    assert _json(body)["error"] == "invalid_request"

    status, headers, body = consumer.call(
        "POST",
        "/oauth/authorize",
        {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Origin": AILA_ORIGIN,
            "Cookie": cookie,
        },
        json.dumps(submitted).encode(),
    )
    assert status == 200, body
    assert "location" not in headers
    approved = _json(body)
    assert approved["status"] == "approved"
    callback = urlsplit(approved["redirect_uri"])
    assert f"{callback.scheme}://{callback.netloc}{callback.path}" == REDIRECT_URI
    assert parse_qs(callback.query)["state"] == [query["state"]]
    status, _, body = _exchange(consumer, _code(approved["redirect_uri"]), verifier)
    assert status == 200, body
    assert _json(body)["sub"] == str(consumer.user_id)

    denied_query = _authorization_query()
    denied_query.pop("code_verifier")
    status, _, body = consumer.call(
        "GET",
        "/oauth/authorize?" + urlencode(denied_query),
        {"Accept": "application/json", "Cookie": cookie},
    )
    assert status == 200, body
    denied_consent = _json(body)
    denied_values = {
        "request_id": denied_consent["request_id"],
        "consent_token": denied_consent["consent_token"],
        "csrf_token": csrf,
        "consent": "deny",
        "connection_id": [],
    }
    status, _, body = consumer.call(
        "POST",
        "/oauth/authorize",
        {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Origin": AILA_ORIGIN,
            "Cookie": cookie,
        },
        json.dumps(denied_values).encode(),
    )
    assert status == 200, body
    denied = _json(body)
    assert denied["status"] == "denied"
    denied_callback = parse_qs(urlsplit(denied["redirect_uri"]).query)
    assert denied_callback["error"] == ["access_denied"]
    assert denied_callback["state"] == [denied_query["state"]]
    assert "code" not in denied_callback


def test_unauthenticated_authorization_starts_are_bounded_by_shared_db_throttle(
    consumer: ConsumerFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = consumer.caller
    consumer.active["caller"] = None  # type: ignore[assignment]
    configured = get_settings().model_copy(
        update={
            "local_auth_enabled": True,
            "consumer_oauth_start_throttle_limit": 3,
            "consumer_oauth_start_throttle_window_seconds": 300,
            "consumer_oauth_start_throttle_block_seconds": 300,
        }
    )
    monkeypatch.setattr(consumer_api, "get_settings", lambda: configured)
    monkeypatch.setattr(consumer_core, "get_settings", lambda: configured)
    for _ in range(3):
        query = _authorization_query()
        query.pop("code_verifier")
        status, _, body = consumer.call("GET", "/oauth/authorize?" + urlencode(query))
        assert status == 302, body
    query = _authorization_query()
    query.pop("code_verifier")
    status, headers, body = consumer.call("GET", "/oauth/authorize?" + urlencode(query))
    assert status == 429, body
    assert _json(body)["error"] == "temporarily_unavailable"
    assert int(headers["retry-after"]) >= 1
    rows = _owner_rows(consumer.owner_database_url, "SELECT id FROM consumer_authorization_request")
    assert len(rows) == 3
    throttle_rows = _owner_rows(consumer.owner_database_url, "SELECT key_hash, attempt_count FROM local_auth_throttle")
    assert len(throttle_rows) == 2
    assert all(row["attempt_count"] == 3 for row in throttle_rows)
    consumer.active["caller"] = original


def test_cleanup_reclaims_terminal_rows_without_expiring_live_codes(consumer: ConsumerFixture) -> None:
    live_query, _ = _begin(consumer)
    live_location = _approve(consumer, live_query)
    live_code = _code(live_location)

    expired_query, _ = _begin(consumer)
    expired_location = _approve(consumer, expired_query)
    assert _code(expired_location)
    expired_grant_id = _owner_rows(
        consumer.owner_database_url,
        "SELECT grant_id FROM consumer_authorization_request WHERE id = :id",
        {"id": expired_query["request_id"]},
    )[0]["grant_id"]

    pending_query, _ = _begin(consumer)

    denied_query, _ = _begin(consumer)
    denied = _consent_values(denied_query)
    denied["consent"] = "deny"
    assert _post_form(consumer.call, "/oauth/authorize", denied)[0] == 302

    consumed_query, _ = _begin(consumer)
    consumed_location = _approve(consumer, consumed_query)
    consumed_code = _code(consumed_location)
    status, _, body = _exchange(consumer, consumed_code, consumed_query["code_verifier"])
    assert status == 200
    consumed_grant = _json(body)["grant_id"]

    enterprise_query = _authorization_query()
    parameters = ConsumerAuthorizationParameters.of(
        client_id=enterprise_query["client_id"],
        redirect_uri=enterprise_query["redirect_uri"],
        scope=enterprise_query["scope"],
        state=enterprise_query["state"],
        nonce=enterprise_query["nonce"],
        code_challenge=enterprise_query["code_challenge"],
    )
    enterprise_parent = asyncio.run(consumer.service.start_authorization(parameters)).request_id
    enterprise_id = asyncio.run(
        start_enterprise_authorization(
            enterprise_parent,
            digest_secret("enterprise-state-that-is-long-enough"),
            "enterprise-nonce-that-is-long-enough",
            "v" * 43,
            datetime.now(UTC) + timedelta(minutes=5),
        )
    )
    assert enterprise_id is not None

    _owner_execute(
        consumer.owner_database_url,
        "UPDATE consumer_authorization_request SET expires_at = now() - interval '1 second' WHERE id = :id",
        {"id": pending_query["request_id"]},
    )
    _owner_execute(
        consumer.owner_database_url,
        "UPDATE consumer_authorization_request SET expires_at = now() - interval '1 second' WHERE id = :id",
        {"id": live_query["request_id"]},
    )
    _owner_execute(
        consumer.owner_database_url,
        "UPDATE consumer_authorization_request SET code_expires_at = now() - interval '1 second' WHERE id = :id",
        {"id": expired_query["request_id"]},
    )
    _owner_execute(
        consumer.owner_database_url,
        "UPDATE consumer_enterprise_request SET created_at = now() - interval '2 seconds', "
        "expires_at = now() - interval '1 second' WHERE id = :id",
        {"id": enterprise_id},
    )

    assert asyncio.run(cleanup_authorizations()) == 4
    remaining = _owner_rows(consumer.owner_database_url, "SELECT id FROM consumer_authorization_request ORDER BY id")
    remaining_ids = {str(row["id"]) for row in remaining}
    assert remaining_ids == {live_query["request_id"], str(enterprise_parent)}
    assert _owner_rows(consumer.owner_database_url, "SELECT id FROM consumer_enterprise_request") == []
    assert _owner_rows(
        consumer.owner_database_url, "SELECT id FROM consumer_grant WHERE id = :id", {"id": expired_grant_id}
    ) == []
    assert _owner_rows(
        consumer.owner_database_url, "SELECT id FROM consumer_grant WHERE id = :id", {"id": consumed_grant}
    )
    status, _, body = _exchange(consumer, live_code, live_query["code_verifier"])
    assert status == 200, body


def test_returning_enterprise_identity_can_bootstrap_then_fully_reauthorize(
    consumer: ConsumerFixture, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    consumer.active["caller"] = None  # type: ignore[assignment]
    secret_file = tmp_path / "enterprise-secret"
    secret_file.write_text("enterprise-browser-secret")
    browser_settings = Settings().model_copy(
        update={
            "oidc_issuer": ISSUER,
            "oidc_audience": "icuhub-api",
            "oidc_jwks_url": "https://idp.example.test/jwks",
            "oidc_browser_authorization_url": "https://idp.example.test/authorize",
            "oidc_browser_token_url": "https://idp.example.test/token",
            "oidc_browser_client_id": "enterprise-browser",
            "oidc_browser_client_secret_file": secret_file,
            "oidc_browser_redirect_uri": "https://hub.example.test/auth/oidc/callback",
            "public_base_url": HUB_ISSUER,
            "aila_origin": AILA_ORIGIN,
        }
    )
    monkeypatch.setattr(browser_api, "get_settings", lambda: browser_settings)
    monkeypatch.setattr(consumer_api, "get_settings", lambda: browser_settings)
    enterprise = EnterpriseOidcBrowserService(browser_settings, consumer=consumer.service)
    idp_key = JsonWebKey.generate_key("RSA", 2048, is_private=True)
    current: dict[str, str] = {}

    async def keys() -> dict[str, Any]:
        return {"keys": [idp_key.as_dict(is_private=False)]}

    async def exchange_id_token(**_: Any) -> str:
        return current["id_token"]

    monkeypatch.setattr(enterprise, "_jwks", keys)
    monkeypatch.setattr(enterprise, "_exchange", exchange_id_token)
    subject = "returning-enterprise-user"
    assert asyncio.run(end_user_by_identity(ISSUER, subject)) is None

    def authorize(
        scope: str, mode: str | None, selected: uuid.UUID | None = None, *, negotiated: bool = False
    ) -> dict[str, Any]:
        verifier = secrets.token_urlsafe(48)
        arguments = {
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "scope": scope,
            "state": "state-" + secrets.token_urlsafe(24),
            "nonce": "nonce-" + secrets.token_urlsafe(24),
            "code_challenge": pkce_challenge(verifier),
        }
        if mode is not None:
            arguments["authorization_mode"] = mode
        started = asyncio.run(
            consumer.service.start_authorization(ConsumerAuthorizationParameters.of(**arguments))
        )
        oidc_location = asyncio.run(enterprise.start(started.request_id))
        oidc_query = parse_qs(urlsplit(oidc_location).query)
        now = int(time.time())
        encoded = jwt.encode(
            {"alg": "RS256"},
            {
                "iss": ISSUER,
                "aud": "enterprise-browser",
                "sub": subject,
                "name": "Returning Enterprise User",
                "nonce": oidc_query["nonce"][0],
                "iat": now,
                "exp": now + 300,
            },
            idp_key,
        )
        current["id_token"] = encoded.decode() if isinstance(encoded, bytes) else encoded
        request_id, browser_token, _ = asyncio.run(
            enterprise.complete(state=oidc_query["state"][0], code="enterprise-code")
        )
        assert request_id == started.request_id
        cookie = f"__Host-icuhub_enterprise={browser_token}"
        status, _, body = consumer.call(
            "GET",
            f"/oauth/authorize?request_id={request_id}",
            {"Cookie": cookie, **({"Accept": "application/json"} if negotiated else {})},
        )
        assert status == 200, body
        submitted: dict[str, Any]
        if negotiated:
            consent = _json(body)
            assert consent["status"] == "consent_required"
            assert consent["csrf_token"] is None
            submitted = {
                "request_id": consent["request_id"],
                "consent_token": consent["consent_token"],
                "consent": "approve",
            }
        else:
            request_match = re.search(rb'name="request_id" value="([^"]+)"', body)
            consent_match = re.search(rb'name="consent_token" value="([^"]+)"', body)
            assert request_match and consent_match
            submitted = {
                "request_id": request_match.group(1).decode(),
                "consent_token": consent_match.group(1).decode(),
                "consent": "approve",
            }
        if selected is not None:
            submitted["connection_id"] = [str(selected)] if negotiated else str(selected)
        status, headers, body = consumer.call(
            "POST",
            "/oauth/authorize",
            {
                "Content-Type": "application/json" if negotiated else "application/x-www-form-urlencoded",
                "Origin": AILA_ORIGIN if negotiated else HUB_ISSUER,
                "Cookie": cookie,
                **({"Accept": "application/json"} if negotiated else {}),
            },
            json.dumps(submitted).encode() if negotiated else _form(submitted),
        )
        assert status == (200 if negotiated else 302), body
        location = _json(body)["redirect_uri"] if negotiated else headers["location"]
        assert parse_qs(urlsplit(location).query)["state"] == [arguments["state"]]
        status, _, body = _exchange(consumer, _code(location), verifier)
        assert status == 200, body
        return _json(body)

    bootstrap = authorize("offline_access connections:read connections:manage", "bootstrap")
    assert bootstrap["connection_ids"] == []
    row = asyncio.run(end_user_by_identity(ISSUER, subject))
    assert row is not None

    connection_id = uuid.uuid4()
    _owner_execute(
        consumer.owner_database_url,
        """
        INSERT INTO connection (
            id, tenant_id, owner_user_id, kind, slug, display_name, config_json,
            egress_class, allowed_operations, status
        ) VALUES (
            :id, :tenant_id, :user_id, 'gitlab', 'enterprise-full', 'Enterprise full', '{}'::jsonb,
            'vendor_tenant', ARRAY['read_project'], 'active'
        )
        """,
        {"id": connection_id, "tenant_id": row.tenant_id, "user_id": row.id},
    )
    full = authorize("connections:read actions:execute", None, connection_id, negotiated=True)
    assert full["sub"] == str(row.id)
    assert full["tenant_id"] == str(row.tenant_id)
    assert full["connection_ids"] == [str(connection_id)]
    assert set(full["scope"].split()) == {"connections:read", "actions:execute"}
    assert full["grant_id"] != bootstrap["grant_id"]


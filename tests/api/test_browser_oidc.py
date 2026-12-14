"""Mocked enterprise-browser protocol tests; no external IdP or network acceptance is claimed."""

from __future__ import annotations

import asyncio
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from authlib.jose import JsonWebKey, jwt

import icuhub.api.browser_oidc as browser_oidc
from icuhub.api.browser_oidc import EnterpriseOidcBrowserService, EnterpriseOidcError
from icuhub.core.consumer_oauth import ConsumerAuthorizationStart
from icuhub.core.consumer_tokens import pkce_challenge
from icuhub.settings import Settings
from icuhub.storage.consumer import ConsumerEnterpriseAuthorization
from icuhub.storage.system import EndUserRow

ISSUER = "https://idp.example.test"
CLIENT_ID = "icuhub-browser"
REDIRECT_URI = "https://hub.example.test/auth/oidc/callback"
REQUEST_ID = uuid.uuid4()


class FakeConsumer:
    def __init__(self) -> None:
        self.bound: list[tuple[uuid.UUID, Any]] = []

    async def get_authorization(self, request_id: uuid.UUID) -> ConsumerAuthorizationStart:
        return ConsumerAuthorizationStart(request_id, "AILA", datetime.now(UTC) + timedelta(minutes=5))

    async def bind_enterprise_authorization(self, request_id: uuid.UUID, caller: Any) -> str:
        self.bound.append((request_id, caller))
        return "browser-token-that-is-long-enough-for-test"


def _settings(secret_file: Path) -> Settings:
    return Settings().model_copy(
        update={
            "oidc_issuer": ISSUER,
            "oidc_audience": "icuhub-api",
            "oidc_jwks_url": "https://idp.example.test/jwks",
            "oidc_browser_authorization_url": "https://idp.example.test/authorize",
            "oidc_browser_token_url": "https://idp.example.test/token",
            "oidc_browser_client_id": CLIENT_ID,
            "oidc_browser_client_secret_file": secret_file,
            "oidc_browser_redirect_uri": REDIRECT_URI,
            "oidc_browser_scopes": ("openid", "profile"),
        }
    )


def test_enterprise_start_uses_independent_client_and_s256(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_file = tmp_path / "oidc-secret"
    secret_file.write_text("enterprise-secret")
    consumer = FakeConsumer()
    service = EnterpriseOidcBrowserService(_settings(secret_file), consumer=consumer)  # type: ignore[arg-type]
    captured: dict[str, Any] = {}

    async def start(*values: Any) -> uuid.UUID:
        captured["values"] = values
        return uuid.uuid4()

    monkeypatch.setattr(browser_oidc, "start_enterprise_authorization", start)
    location = asyncio.run(service.start(REQUEST_ID))
    query = parse_qs(urlsplit(location).query)
    assert query["client_id"] == [CLIENT_ID]
    assert query["redirect_uri"] == [REDIRECT_URI]
    assert query["scope"] == ["openid profile"]
    assert query["code_challenge_method"] == ["S256"]
    values = captured["values"]
    assert values[0] == REQUEST_ID
    assert query["code_challenge"] == [pkce_challenge(values[3])]
    assert query["state"] != [""] and query["nonce"] != [""]


def test_enterprise_callback_validates_id_token_and_binds_exact_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_file = tmp_path / "oidc-secret"
    secret_file.write_text("enterprise-secret")
    consumer = FakeConsumer()
    service = EnterpriseOidcBrowserService(_settings(secret_file), consumer=consumer)  # type: ignore[arg-type]
    private = JsonWebKey.generate_key("RSA", 2048, is_private=True)
    now = int(time.time())
    nonce = "nonce-" + secrets_token()
    id_token = jwt.encode(
        {"alg": "RS256"},
        {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": "enterprise-subject",
            "name": "Enterprise Person",
            "nonce": nonce,
            "iat": now,
            "exp": now + 300,
        },
        private,
    )
    id_token = id_token.decode() if isinstance(id_token, bytes) else id_token

    async def exchange(**_: Any) -> str:
        return id_token

    async def keys() -> dict[str, Any]:
        return {"keys": [private.as_dict(is_private=False)]}

    full_request_id = uuid.uuid4()
    request_ids = (REQUEST_ID, full_request_id)
    consumed: list[str] = []

    async def consume(state_hash: str, _: datetime) -> ConsumerEnterpriseAuthorization:
        consumed.append(state_hash)
        return ConsumerEnterpriseAuthorization(request_ids[len(consumed) - 1], nonce, "v" * 43)

    user_id = uuid.uuid4()
    tenant_id = uuid.uuid4()
    existing = EndUserRow(user_id, tenant_id, "Enterprise Person", (), (), None)
    lookups = 0
    bootstraps = 0

    async def lookup(issuer: str, subject: str) -> EndUserRow | None:
        nonlocal lookups
        lookups += 1
        assert (issuer, subject) == (ISSUER, "enterprise-subject")
        return None if lookups == 1 else existing

    async def bootstrap(issuer: str, subject: str, display_name: str) -> EndUserRow:
        nonlocal bootstraps
        bootstraps += 1
        assert (issuer, subject, display_name) == (ISSUER, "enterprise-subject", "Enterprise Person")
        return existing

    monkeypatch.setattr(service, "_exchange", exchange)
    monkeypatch.setattr(service, "_jwks", keys)
    monkeypatch.setattr(browser_oidc, "consume_enterprise_authorization", consume)
    monkeypatch.setattr(browser_oidc, "end_user_by_identity", lookup)
    monkeypatch.setattr(browser_oidc, "bootstrap_end_user", bootstrap)
    initial = asyncio.run(service.complete(state="state-that-is-long-enough", code="code"))
    assert initial[0] == REQUEST_ID
    # The second completion is the full reauthorization of the already-bootstrapped identity.
    returning = asyncio.run(service.complete(state="another-state-that-is-long-enough", code="code"))
    assert returning[0] == full_request_id
    assert returning[1].startswith("browser-token-")
    assert len(consumed) == 2
    assert lookups == 2 and bootstraps == 1
    assert [bound[0] for bound in consumer.bound] == [REQUEST_ID, full_request_id]
    for _, caller in consumer.bound:
        assert caller.oidc_issuer == ISSUER
        assert caller.oidc_subject == "enterprise-subject"
        assert caller.tenant_id == tenant_id


def secrets_token() -> str:
    return uuid.uuid4().hex + uuid.uuid4().hex


def test_enterprise_callback_rejects_wrong_client_audience(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_file = tmp_path / "oidc-secret"
    secret_file.write_text("enterprise-secret")
    service = EnterpriseOidcBrowserService(_settings(secret_file), consumer=FakeConsumer())  # type: ignore[arg-type]
    private = JsonWebKey.generate_key("RSA", 2048, is_private=True)
    now = int(time.time())
    nonce = secrets_token()
    token = jwt.encode(
        {"alg": "RS256"},
        {"iss": ISSUER, "aud": "icuhub-api", "sub": "subject", "nonce": nonce, "iat": now, "exp": now + 300},
        private,
    )

    async def exchange(**_: Any) -> str:
        return token.decode() if isinstance(token, bytes) else token

    async def keys() -> dict[str, Any]:
        return {"keys": [private.as_dict(is_private=False)]}

    async def consume(_: str, __: datetime) -> ConsumerEnterpriseAuthorization:
        return ConsumerEnterpriseAuthorization(REQUEST_ID, nonce, "v" * 43)

    monkeypatch.setattr(service, "_exchange", exchange)
    monkeypatch.setattr(service, "_jwks", keys)
    monkeypatch.setattr(browser_oidc, "consume_enterprise_authorization", consume)
    with pytest.raises(EnterpriseOidcError):
        asyncio.run(service.complete(state="state-that-is-long-enough", code="code"))

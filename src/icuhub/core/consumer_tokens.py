"""Signing, verification, and claims validation for consumer delegated tokens."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from authlib.jose import JsonWebKey, JsonWebToken
from authlib.jose.errors import JoseError

from icuhub.kit._urls import is_loopback_host
from icuhub.settings import Settings

__all__ = [
    "CONSUMER_AUDIENCES",
    "ConsumerOAuthConfig",
    "ConsumerOAuthConfigurationError",
    "ConsumerTokenClaims",
    "ConsumerTokenManager",
    "ConsumerTokenValidationError",
    "IssuedConsumerToken",
    "digest_secret",
    "parse_scopes",
    "pkce_challenge",
    "random_protocol_secret",
]

CONSUMER_AUDIENCES = frozenset({"icuhub-api", "icuhub-mcp"})
_ACCESS_CLAIMS = frozenset(
    {"iss", "sub", "aud", "client_id", "grant_id", "scope", "iat", "nbf", "exp", "jti", "token_use"}
)
_SCOPE_TOKEN = re.compile(r"^[\x21\x23-\x5B\x5D-\x7E]{1,128}$")
_VERIFIER = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
_MAX_JWT_CHARS = 16_384


class ConsumerOAuthConfigurationError(Exception):
    """Consumer OAuth cannot run safely with the supplied process configuration."""


class ConsumerTokenValidationError(Exception):
    """A delegated token is untrusted, expired, revoked, already used, or out of scope."""


@dataclass(frozen=True, slots=True)
class ConsumerOAuthConfig:
    issuer: str
    signing_key_file: Path
    token_ttl_seconds: int = 300
    grant_ttl_seconds: int = 2_592_000
    authorization_ttl_seconds: int = 600
    code_ttl_seconds: int = 300

    def __post_init__(self) -> None:
        issuer = self.issuer.rstrip("/")
        try:
            parsed = urlsplit(issuer)
        except ValueError as exc:
            raise ConsumerOAuthConfigurationError("consumer OAuth issuer is invalid") from exc
        if (
            parsed.scheme not in {"https", "http"}
            or (parsed.scheme == "http" and not is_loopback_host(parsed.hostname or ""))
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ConsumerOAuthConfigurationError(
                "consumer OAuth issuer must be an absolute HTTPS URL or loopback HTTP URL"
            )
        object.__setattr__(self, "issuer", issuer)
        if not 1 <= self.token_ttl_seconds <= 300:
            raise ConsumerOAuthConfigurationError("consumer access-token TTL must be between 1 and 300 seconds")
        if self.grant_ttl_seconds < self.token_ttl_seconds:
            raise ConsumerOAuthConfigurationError("consumer grant TTL must not be shorter than its token TTL")
        if self.authorization_ttl_seconds < 1 or self.code_ttl_seconds < 1:
            raise ConsumerOAuthConfigurationError("consumer authorization and code TTLs must be positive")

    @classmethod
    def from_settings(cls, settings: Settings) -> ConsumerOAuthConfig:
        issuer = getattr(settings, "consumer_oauth_issuer", None)
        key_file = getattr(settings, "consumer_oauth_signing_key_file", None)
        if issuer is None or key_file is None:
            raise ConsumerOAuthConfigurationError(
                "consumer_oauth_issuer and consumer_oauth_signing_key_file must be configured"
            )
        return cls(
            issuer=str(issuer),
            signing_key_file=Path(key_file),
            token_ttl_seconds=int(getattr(settings, "consumer_oauth_token_ttl_seconds", 300)),
            grant_ttl_seconds=int(getattr(settings, "consumer_oauth_grant_ttl_seconds", 2_592_000)),
            authorization_ttl_seconds=int(getattr(settings, "consumer_oauth_authorization_ttl_seconds", 600)),
            code_ttl_seconds=int(getattr(settings, "consumer_oauth_code_ttl_seconds", 300)),
        )


@dataclass(frozen=True, slots=True)
class ConsumerTokenClaims:
    subject: uuid.UUID
    client_id: str
    grant_id: uuid.UUID
    audience: str
    scopes: tuple[str, ...]
    issued_at: int
    not_before: int
    expires_at: int
    jti: str
    jti_hash: str


@dataclass(frozen=True, slots=True)
class IssuedConsumerToken:
    value: str
    jti_hash: str
    issued_at: datetime
    not_before: datetime
    expires_at: datetime


def digest_secret(value: str) -> str:
    """Hash a high-entropy protocol value before persistence."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def parse_scopes(value: str | list[str] | tuple[str, ...]) -> tuple[str, ...]:
    raw_items = value.split(" ") if isinstance(value, str) else list(value)
    if not raw_items or len(raw_items) > 32 or any(not item or not _SCOPE_TOKEN.fullmatch(item) for item in raw_items):
        raise ValueError("invalid scope")
    if len(set(raw_items)) != len(raw_items):
        raise ValueError("duplicate scope")
    return tuple(sorted(raw_items))


def pkce_challenge(verifier: str) -> str:
    if not _VERIFIER.fullmatch(verifier):
        raise ValueError("invalid PKCE verifier")
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


class ConsumerTokenManager:
    """One pinned asymmetric signing key; only its public half enters the JWKS response."""

    def __init__(self, config: ConsumerOAuthConfig) -> None:
        self.config = config
        try:
            raw_key = config.signing_key_file.read_bytes()
            self._key = JsonWebKey.import_key(raw_key)
        except (OSError, ValueError, JoseError) as exc:
            raise ConsumerOAuthConfigurationError("unable to load the consumer OAuth signing key") from exc
        public = self._key.as_dict(is_private=False)
        kty = public.get("kty")
        if kty == "RSA":
            self._algorithm = "RS256"
            public_members = ("kty", "n", "e")
        elif kty == "EC" and public.get("crv") == "P-256":
            self._algorithm = "ES256"
            public_members = ("kty", "crv", "x", "y")
        else:
            raise ConsumerOAuthConfigurationError("consumer OAuth signing key must be RSA or P-256 EC")
        kid = public.get("kid")
        if not kid:
            canonical = json.dumps(public, sort_keys=True, separators=(",", ":")).encode("utf-8")
            kid = "consumer-" + hashlib.sha256(canonical).hexdigest()[:24]
        self._kid = str(kid)
        self._public_jwk = {name: public[name] for name in public_members}
        self._public_jwk.update({"kid": self._kid, "use": "sig", "alg": self._algorithm})
        self._key_set = JsonWebKey.import_key_set({"keys": [self._public_jwk]})
        self._jwt = JsonWebToken([self._algorithm])

    @staticmethod
    def _now(value: datetime | None) -> tuple[datetime, int]:
        current = value or datetime.now(UTC)
        if current.utcoffset() is None:
            raise ValueError("consumer token time must be timezone-aware")
        seconds = int(current.timestamp())
        return datetime.fromtimestamp(seconds, UTC), seconds

    def _encode(self, claims: dict[str, Any]) -> str:
        token = self._jwt.encode(
            {"alg": self._algorithm, "kid": self._kid, "typ": "JWT"}, claims, self._key
        )
        return token.decode("ascii") if isinstance(token, bytes) else token

    def issue_access_token(
        self,
        *,
        subject: uuid.UUID,
        client_id: str,
        grant_id: uuid.UUID,
        audience: str,
        scopes: tuple[str, ...],
        now: datetime | None = None,
    ) -> IssuedConsumerToken:
        if audience not in CONSUMER_AUDIENCES:
            raise ValueError("invalid consumer token audience")
        normalized_scopes = parse_scopes(scopes)
        issued_at, iat = self._now(now)
        expires_at = datetime.fromtimestamp(iat + self.config.token_ttl_seconds, UTC)
        jti = str(uuid.uuid4())
        claims = {
            "iss": self.config.issuer,
            "sub": str(subject),
            "aud": audience,
            "client_id": client_id,
            "grant_id": str(grant_id),
            "scope": " ".join(normalized_scopes),
            "iat": iat,
            "nbf": iat,
            "exp": iat + self.config.token_ttl_seconds,
            "jti": jti,
            "token_use": "access_token",
        }
        return IssuedConsumerToken(
            value=self._encode(claims),
            jti_hash=digest_secret(jti),
            issued_at=issued_at,
            not_before=issued_at,
            expires_at=expires_at,
        )

    def jwks(self) -> dict[str, list[dict[str, Any]]]:
        return {"keys": [dict(self._public_jwk)]}

    def _decode_signature(self, value: str) -> Any:
        if not value or len(value) > _MAX_JWT_CHARS:
            raise ConsumerTokenValidationError("invalid consumer token")
        try:
            return self._jwt.decode(value, self._key_set)
        except (JoseError, ValueError, TypeError) as exc:
            raise ConsumerTokenValidationError("invalid consumer token") from exc

    def _claims(self, claims: Any, *, validate_times: bool) -> ConsumerTokenClaims:
        try:
            if set(claims) != _ACCESS_CLAIMS:
                raise ValueError("claim set")
            if claims["iss"] != self.config.issuer or claims["token_use"] != "access_token":
                raise ValueError("issuer or token use")
            if not isinstance(claims["aud"], str) or claims["aud"] not in CONSUMER_AUDIENCES:
                raise ValueError("audience")
            if not isinstance(claims["client_id"], str) or not claims["client_id"]:
                raise ValueError("client")
            if not isinstance(claims["scope"], str):
                raise ValueError("scope")
            subject = uuid.UUID(str(claims["sub"]))
            grant_id = uuid.UUID(str(claims["grant_id"]))
            jti = str(uuid.UUID(str(claims["jti"])))
            scopes = parse_scopes(claims["scope"])
            iat, nbf, exp = claims["iat"], claims["nbf"], claims["exp"]
            if any(type(item) is not int for item in (iat, nbf, exp)):
                raise ValueError("timestamps")
            if iat != nbf or not 0 < exp - iat <= 300:
                raise ValueError("token lifetime")
            if validate_times:
                claims.validate(leeway=0)
            return ConsumerTokenClaims(
                subject=subject,
                client_id=claims["client_id"],
                grant_id=grant_id,
                audience=claims["aud"],
                scopes=scopes,
                issued_at=iat,
                not_before=nbf,
                expires_at=exp,
                jti=jti,
                jti_hash=digest_secret(jti),
            )
        except (KeyError, TypeError, ValueError, JoseError) as exc:
            raise ConsumerTokenValidationError("invalid consumer token") from exc

    def decode_access_token(self, value: str, *, required_audience: str) -> ConsumerTokenClaims:
        if required_audience not in CONSUMER_AUDIENCES:
            raise ValueError("invalid required consumer audience")
        claims = self._claims(self._decode_signature(value), validate_times=True)
        if claims.audience != required_audience:
            raise ConsumerTokenValidationError("invalid consumer token audience")
        return claims

    def decode_for_revocation(self, value: str, *, client_id: str) -> ConsumerTokenClaims:
        """Authenticate a token without accepting it for API use; expiry is irrelevant to revocation."""
        claims = self._claims(self._decode_signature(value), validate_times=False)
        if claims.client_id != client_id:
            raise ConsumerTokenValidationError("consumer token belongs to another client")
        return claims


def random_protocol_secret() -> str:
    return secrets.token_urlsafe(32)

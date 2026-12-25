"""Hosted local signup, verification, login, recovery, and browser-session helpers."""

from __future__ import annotations

import hmac
import html
import json
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from string import Template
from typing import Any, Literal
from urllib.parse import parse_qsl, urlencode, urlsplit

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Scope

from icuhub.api.consumer_auth import get_consumer_oauth_service
from icuhub.api.problems import AuthenticationError
from icuhub.core.auth_types import Caller
from icuhub.core.consumer_oauth import ConsumerOAuthError, ConsumerOAuthService
from icuhub.core.local_auth import (
    BROWSER_SESSION_COOKIE_NAME,
    DeploymentSmtpMailer,
    LocalAuthDisabledError,
    LocalAuthenticationError,
    LocalAuthError,
    LocalAuthService,
    LocalAuthThrottledError,
    LocalBrowserSession,
    LocalCsrfError,
    browser_cookie_name,
    browser_session_cookie,
    clear_browser_session_cookie,
)
from icuhub.kit._urls import is_loopback_host
from icuhub.settings import get_settings

__all__ = [
    "BROWSER_CSRF_COOKIE_NAME",
    "ENTERPRISE_BROWSER_COOKIE_NAME",
    "BrowserCookieConfigurationError",
    "BrowserCookiePolicy",
    "browser_cookie_policy",
    "browser_headers",
    "close_local_auth_service",
    "get_local_auth_service",
    "json_requested",
    "local_auth_capabilities",
    "local_caller",
    "optional_local_session",
    "parse_json_object",
    "register_browser_routes",
    "require_enterprise_origin",
    "require_local_session",
    "router",
]

router = APIRouter(tags=["local-browser-auth"], include_in_schema=False)
BROWSER_CSRF_COOKIE_NAME = "__Host-icuhub_csrf"
ENTERPRISE_BROWSER_COOKIE_NAME = "__Host-icuhub_enterprise"
_FORM_CSRF_COOKIE_NAME = "__Host-icuhub_form"
_FORM_LIMIT = 16_384
_CAPABILITY_SCRIPT = """(() => {
  const values = new URLSearchParams(location.hash.slice(1));
  const token = values.get('token') || '';
  const request = values.get('request_id') || '';
  const tokenField = document.querySelector('input[name="token"]');
  const requestField = document.querySelector('input[name="request_id"]');
  if (tokenField) tokenField.value = token;
  if (requestField) requestField.value = request;
  history.replaceState(null, '', location.pathname);
})();"""
_CAPABILITIES = re.compile(r"^[A-Za-z0-9_-]{43}$")
_REDACTED_QUERY_PATHS = re.compile(r"/auth/(?:verify|recover(?:/confirm)?|oidc/callback)\Z")
_ERRORS = {
    "invalid": "The request could not be completed. Check the submitted information and try again.",
    "credentials": "Invalid email or password.",
    "throttled": "Too many attempts. Wait before trying again.",
    "unavailable": "The requested action is temporarily unavailable.",
    "disabled": "The requested action is disabled.",
    "verification": "Email verification could not be completed. Request a new verification email.",
    "recovery": "Password recovery could not be completed. Request a new recovery link.",
    "session": "Your browser session is invalid or expired. Sign in again.",
}
_NOTICES = {
    "account_created": "Account ready. Sign in to continue.",
    "verification": "If the request is permitted, an email with next steps has been sent.",
    "recovery": "If the request is permitted, an email with next steps has been sent.",
    "verified": "Email verified. Sign in to continue.",
    "recovered": "Password updated. Sign in to continue.",
}


class BrowserFormError(Exception):
    pass


def browser_headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    headers = {
        "Cache-Control": "no-store",
        "Pragma": "no-cache",
        "Content-Security-Policy": (
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; "
            "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        ),
        "Referrer-Policy": "no-referrer",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
    }
    headers.update(extra or {})
    return headers


def json_requested(request: Request) -> bool:
    """Select the AILA JSON representation only when JSON is explicitly accepted."""
    return any(
        item.split(";", 1)[0].strip().lower() == "application/json"
        for item in request.headers.get("accept", "").split(",")
    )


def parse_json_object(raw: str) -> dict[str, Any]:
    """Decode one JSON object while rejecting duplicate keys at every object depth."""

    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate JSON object key")
            value[key] = item
        return value

    try:
        parsed = json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, RecursionError) as exc:
        raise ValueError("malformed JSON object") from exc
    if not isinstance(parsed, dict):
        raise ValueError("JSON request body must be an object")
    return parsed


def local_auth_capabilities(request_id: uuid.UUID) -> dict[str, Any]:
    """Describe the existing account and enterprise first factors without exposing credentials."""
    settings = get_settings()
    enterprise_sso_url: str | None = None
    if settings.oidc_browser_client_id is not None and settings.oidc_browser_redirect_uri is not None:
        callback = urlsplit(settings.oidc_browser_redirect_uri)
        enterprise_base = f"{callback.scheme}://{callback.netloc}"
        enterprise_sso_url = (
            f"{enterprise_base}/auth/oidc/start?{urlencode({'request_id': str(request_id)})}"
        )
    return {
        "local_auth": settings.local_auth_enabled,
        "signup": settings.signup_enabled,
        "recovery": settings.recovery_enabled,
        "email_delivery": settings.smtp_delivery_configured,
        "enterprise_sso_url": enterprise_sso_url,
    }


class BrowserCookieConfigurationError(RuntimeError):
    """The configured browser transport cannot emit a cookie browsers will accept."""


@dataclass(frozen=True, slots=True)
class BrowserCookiePolicy:
    same_site: Literal["Lax", "None"]
    secure: bool

    def name(self, name: str) -> str:
        return browser_cookie_name(name, secure=self.secure)


def browser_cookie_policy(request: Request) -> BrowserCookiePolicy:
    """Select browser-accepted attributes for hosted HTML or negotiated AILA JSON."""
    settings = get_settings()
    base = settings.browser_base_url
    hub = urlsplit(base)
    secure = hub.scheme != "http"
    if not json_requested(request) or settings.aila_origin is None:
        return BrowserCookiePolicy("Lax", secure)
    aila = urlsplit(settings.aila_origin)
    same_site = aila.scheme == hub.scheme and aila.hostname == hub.hostname
    if hub.scheme == "http":
        if same_site and is_loopback_host(hub.hostname or ""):
            return BrowserCookiePolicy("Lax", False)
        raise BrowserCookieConfigurationError(
            "cross-site HTTP AILA browser flows require HTTPS or a same-origin/same-site reverse proxy"
        )
    if same_site:
        return BrowserCookiePolicy("Lax", True)
    return BrowserCookiePolicy("None", True)


def _json(status: int, payload: dict[str, Any]) -> JSONResponse:
    return JSONResponse(status_code=status, content=payload, headers=browser_headers())


def _json_error(status: int, error: str, message: str) -> JSONResponse:
    return _json(status, {"error": error, "message": message})


@lru_cache(maxsize=1)
def _page_template() -> Template:
    return Template(Path(__file__).with_name("templates").joinpath("local_auth.html").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def get_local_auth_service() -> LocalAuthService:
    settings = get_settings()
    mailer = (
        DeploymentSmtpMailer(settings)
        if settings.smtp_delivery_configured and (settings.signup_enabled or settings.recovery_enabled)
        else None
    )
    return LocalAuthService(settings, mailer=mailer)


async def close_local_auth_service() -> None:
    await get_local_auth_service().aclose()


def local_caller(session: LocalBrowserSession) -> Caller:
    principal = session.principal
    return Caller(
        id=str(principal.user_id),
        tenant_id=principal.tenant_id,
        user_id=principal.user_id,
        roles=principal.roles,
        groups=principal.groups,
        kind="oidc",
        oidc_issuer=principal.issuer,
        oidc_subject=principal.identity_subject,
    )


async def optional_local_session(
    request: Request, service: LocalAuthService, *, require_csrf: bool = False
) -> LocalBrowserSession | None:
    policy = browser_cookie_policy(request)
    token = request.cookies.get(policy.name(BROWSER_SESSION_COOKIE_NAME))
    if token is None:
        return None
    csrf = request.cookies.get(policy.name(BROWSER_CSRF_COOKIE_NAME))
    try:
        return await service.authenticate_browser_session(token, csrf_token=csrf, require_csrf=require_csrf)
    except (LocalAuthError, AuthenticationError):
        return None


async def require_local_session(request: Request, service: LocalAuthService) -> LocalBrowserSession:
    session = await optional_local_session(request, service, require_csrf=True)
    if session is None:
        raise BrowserFormError("invalid or expired browser session")
    return session


def require_enterprise_origin(request: Request) -> None:
    settings = get_settings()
    base = settings.public_base_url or settings.consumer_oauth_issuer
    if not base:
        raise LocalCsrfError("enterprise browser Origin validation is not configured")
    parsed = urlsplit(base)
    expected = f"{parsed.scheme}://{parsed.netloc}"
    origin = request.headers.get("origin")
    if origin is None or not hmac.compare_digest(origin, expected):
        raise LocalCsrfError("browser request Origin validation failed")


def _cookie(
    name: str,
    value: str,
    *,
    policy: BrowserCookiePolicy,
    expires_at: datetime | None = None,
) -> str:
    if policy.same_site == "None" and not policy.secure:
        raise BrowserCookieConfigurationError("SameSite=None cookies require Secure; use HTTPS or same-site HTTP")
    parts = [f"{policy.name(name)}={value}", "Path=/"]
    if policy.secure:
        parts.append("Secure")
    parts.extend(("HttpOnly", f"SameSite={policy.same_site}"))
    if expires_at is not None:
        parts.append(f"Expires={expires_at.astimezone(UTC).strftime('%a, %d %b %Y %H:%M:%S GMT')}")
    return "; ".join(parts)


def _clear_cookie(name: str, *, policy: BrowserCookiePolicy) -> str:
    if policy.same_site == "None" and not policy.secure:
        raise BrowserCookieConfigurationError("SameSite=None cookies require Secure; use HTTPS or same-site HTTP")
    secure_attribute = "; Secure" if policy.secure else ""
    return (
        f"{policy.name(name)}=; Path=/{secure_attribute}; HttpOnly; SameSite={policy.same_site}; "
        "Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0"
    )


def set_browser_session(
    response: Response,
    token: str,
    csrf_token: str,
    expires_at: datetime,
    *,
    policy: BrowserCookiePolicy,
) -> None:
    response.headers.append(
        "Set-Cookie",
        browser_session_cookie(token, expires_at, same_site=policy.same_site, secure=policy.secure),
    )
    response.headers.append(
        "Set-Cookie", _cookie(BROWSER_CSRF_COOKIE_NAME, csrf_token, expires_at=expires_at, policy=policy)
    )


def clear_browser_session(response: Response, *, policy: BrowserCookiePolicy) -> None:
    response.headers.append(
        "Set-Cookie", clear_browser_session_cookie(same_site=policy.same_site, secure=policy.secure)
    )
    response.headers.append("Set-Cookie", _clear_cookie(BROWSER_CSRF_COOKIE_NAME, policy=policy))


def _source_key(request: Request) -> str:
    return request.client.host if request.client is not None else "unknown"


def _request_id(value: str) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except ValueError as exc:
        raise BrowserFormError("invalid authorization request") from exc


async def _valid_request(service: ConsumerOAuthService, request_id: uuid.UUID) -> None:
    try:
        await service.get_authorization(request_id)
    except ConsumerOAuthError as exc:
        raise BrowserFormError("invalid or expired authorization request") from exc


async def _form(request: Request, *, allowed: set[str]) -> dict[str, str]:
    as_json = json_requested(request)
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    expected_content_type = "application/json" if as_json else "application/x-www-form-urlencoded"
    if content_type != expected_content_type:
        raise BrowserFormError("request body encoding is invalid")
    length = request.headers.get("content-length")
    try:
        if length is not None and int(length) > _FORM_LIMIT:
            raise BrowserFormError("request body is too large")
    except ValueError as exc:
        raise BrowserFormError("invalid content length") from exc
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > _FORM_LIMIT:
            raise BrowserFormError("request body is too large")
        chunks.append(chunk)
    try:
        raw = b"".join(chunks).decode("utf-8")
        if as_json:
            parsed = parse_json_object(raw)
            if len(parsed) > 32:
                raise BrowserFormError("too many JSON parameters")
            json_values: dict[str, str] = {}
            for key, value in parsed.items():
                if key not in allowed:
                    raise BrowserFormError("unsupported JSON parameter")
                if not isinstance(value, str):
                    raise BrowserFormError("JSON parameters must be strings")
                json_values[key] = value
            return json_values
        pairs = parse_qsl(raw, keep_blank_values=True, encoding="utf-8", errors="strict", max_num_fields=32)
    except (UnicodeError, ValueError) as exc:
        raise BrowserFormError("malformed request body") from exc
    values: dict[str, str] = {}
    for key, value in pairs:
        if key not in allowed or key in values:
            raise BrowserFormError("unsupported or duplicate form parameter")
        values[key] = value
    return values


def _required(values: dict[str, str], name: str) -> str:
    value = values.get(name, "")
    if not value:
        raise BrowserFormError("required form parameter is missing")
    return value


def _query(request: Request, *, allowed: set[str]) -> dict[str, str]:
    try:
        pairs = parse_qsl(
            request.url.query, keep_blank_values=True, encoding="utf-8", errors="strict", max_num_fields=8
        )
    except (UnicodeError, ValueError) as exc:
        raise BrowserFormError("malformed query") from exc
    values: dict[str, str] = {}
    for key, value in pairs:
        if key not in allowed or key in values:
            raise BrowserFormError("unsupported or duplicate query parameter")
        values[key] = value
    return values


def _check_origin_and_csrf(
    request: Request, service: LocalAuthService, values: dict[str, str], *, aila: bool = False
) -> None:
    if aila:
        service.require_aila_origin(request.headers.get("origin"))
    else:
        service.require_exact_origin(request.headers.get("origin"))
    supplied = _required(values, "form_csrf")
    expected = request.cookies.get(browser_cookie_policy(request).name(_FORM_CSRF_COOKIE_NAME), "")
    if not _CAPABILITIES.fullmatch(supplied) or not hmac.compare_digest(supplied, expected):
        raise BrowserFormError("browser form CSRF validation failed")


def _redirect(path: str, request_id: uuid.UUID, *, error: str | None = None, notice: str | None = None) -> RedirectResponse:
    values = {"request_id": str(request_id)}
    if error in _ERRORS:
        values["error"] = error
    if notice in _NOTICES:
        values["notice"] = notice
    return RedirectResponse(f"{path}?{urlencode(values)}", status_code=303, headers=browser_headers())


def _hidden(name: str, value: str) -> str:
    return f'<input type="hidden" name="{html.escape(name, quote=True)}" value="{html.escape(value, quote=True)}">'


def _field(name: str, label: str, kind: str, autocomplete: str) -> str:
    return (
        f'<label for="{name}">{html.escape(label)}</label>'
        f'<input id="{name}" name="{name}" type="{kind}" autocomplete="{autocomplete}" required>'
    )


def _page(
    *,
    title: str,
    heading: str,
    action: str,
    fields: list[str],
    hidden: dict[str, str],
    submit: str,
    request: Request,
    error: str | None = None,
    notice: str | None = None,
    links: list[tuple[str, str]] | None = None,
    capability_script: bool = False,
) -> HTMLResponse:
    response = HTMLResponse(
        _page_template().substitute(
            title=html.escape(title),
            heading=html.escape(heading),
            action=html.escape(action, quote=True),
            fields="\n".join(fields),
            hidden_fields="\n".join(_hidden(key, value) for key, value in hidden.items()),
            submit=html.escape(submit),
            error=html.escape(_ERRORS.get(error or "", "")),
            notice=html.escape(_NOTICES.get(notice or "", "")),
            links="\n".join(
                f'<a href="{html.escape(url, quote=True)}">{html.escape(label)}</a>' for label, url in (links or [])
            ),
            capability_script=(
                '<script src="/auth/email-capability.js" defer></script><noscript>'
                "<p>JavaScript is required to move the one-time email capability into the POST form.</p></noscript>"
                if capability_script
                else ""
            ),
        ),
        headers=browser_headers(),
    )
    return response


def _form_page(request: Request, **kwargs: Any) -> HTMLResponse:
    csrf = secrets.token_urlsafe(32)
    hidden = dict(kwargs.pop("hidden"))
    hidden["form_csrf"] = csrf
    response = _page(request=request, hidden=hidden, **kwargs)
    response.headers.append(
        "Set-Cookie", _cookie(_FORM_CSRF_COOKIE_NAME, csrf, policy=browser_cookie_policy(request))
    )
    return response


@router.get("/auth/email-capability.js")
async def email_capability_script() -> Response:
    return PlainTextResponse(
        _CAPABILITY_SCRIPT,
        media_type="text/javascript",
        headers=browser_headers({"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'"}),
    )


@router.get("/auth/login", response_class=HTMLResponse)
async def login_page(
    request: Request,
    consumers: ConsumerOAuthService = Depends(get_consumer_oauth_service),
) -> Response:
    as_json = json_requested(request)
    try:
        values = _query(request, allowed={"request_id", "error", "notice"})
        request_id = _request_id(_required(values, "request_id"))
        await _valid_request(consumers, request_id)
        settings = get_settings()
        if as_json:
            csrf = secrets.token_urlsafe(32)
            response = _json(
                200,
                {
                    "status": "form",
                    "request_id": str(request_id),
                    "form_csrf": csrf,
                    "capabilities": local_auth_capabilities(request_id),
                },
            )
            response.headers.append(
                "Set-Cookie",
                _cookie(_FORM_CSRF_COOKIE_NAME, csrf, policy=browser_cookie_policy(request)),
            )
            return response
        links: list[tuple[str, str]] = []
        if settings.signup_enabled:
            links.append(("Create an ICUHUB account", f"/auth/signup?{urlencode({'request_id': str(request_id)})}"))
            if settings.smtp_delivery_configured:
                links.append(("Resend verification email", f"/auth/resend?{urlencode({'request_id': str(request_id)})}"))
        if settings.recovery_enabled:
            links.append(("Recover password", f"/auth/recover?{urlencode({'request_id': str(request_id)})}"))
        if settings.oidc_browser_client_id is not None:
            links.append(("Continue with enterprise single sign-on", f"/auth/oidc/start?{urlencode({'request_id': str(request_id)})}"))
        fields = [
            _field("email", "Email", "email", "username"),
            _field("password", "Password", "password", "current-password"),
        ]
        if not settings.local_auth_enabled:
            fields = []
        return _form_page(
            request,
            title="Sign in to ICUHUB",
            heading="Sign in to authorize the connection",
            action="/auth/login",
            fields=fields,
            hidden={"request_id": str(request_id)},
            submit="Sign in",
            error=values.get("error"),
            notice=values.get("notice"),
            links=links,
        )
    except (BrowserFormError, LocalAuthError):
        if as_json:
            return _json_error(400, "invalid", _ERRORS["invalid"])
        return HTMLResponse("Invalid or expired authorization request", status_code=400, headers=browser_headers())


@router.post("/auth/login")
async def login_submit(
    request: Request,
    local: LocalAuthService = Depends(get_local_auth_service),
    consumers: ConsumerOAuthService = Depends(get_consumer_oauth_service),
) -> Response:
    as_json = json_requested(request)
    request_id: uuid.UUID | None = None
    try:
        values = await _form(request, allowed={"request_id", "email", "password", "form_csrf"})
        request_id = _request_id(_required(values, "request_id"))
        await _valid_request(consumers, request_id)
        _check_origin_and_csrf(request, local, values, aila=as_json)
        principal = await local.login(
            email=_required(values, "email"), password=_required(values, "password"), source_key=_source_key(request)
        )
        old_token = request.cookies.get(browser_cookie_policy(request).name(BROWSER_SESSION_COOKIE_NAME))
        issued = await local.create_browser_session(principal)
        if old_token is not None:
            await local.revoke_browser_session(old_token)
        response = (
            _json(200, {"status": "authenticated", "request_id": str(request_id)})
            if as_json
            else _redirect("/oauth/authorize", request_id)
        )
        set_browser_session(
            response,
            issued.token,
            issued.csrf_token,
            issued.session.expires_at,
            policy=browser_cookie_policy(request),
        )
        return response
    except LocalCsrfError:
        if as_json:
            return _json_error(403, "invalid_origin", _ERRORS["invalid"])
        if request_id is not None:
            return _redirect("/auth/login", request_id, error="credentials")
    except LocalAuthThrottledError:
        if as_json:
            return _json_error(429, "throttled", _ERRORS["throttled"])
        if request_id is not None:
            return _redirect("/auth/login", request_id, error="throttled")
    except LocalAuthDisabledError:
        if as_json:
            return _json_error(403, "disabled", _ERRORS["disabled"])
        if request_id is not None:
            return _redirect("/auth/login", request_id, error="disabled")
    except LocalAuthenticationError:
        if as_json:
            return _json_error(401, "credentials", _ERRORS["credentials"])
        if request_id is not None:
            return _redirect("/auth/login", request_id, error="credentials")
    except (BrowserFormError, LocalAuthError):
        pass
    if as_json:
        return _json_error(400, "invalid", _ERRORS["invalid"])
    if request_id is not None:
        return _redirect("/auth/login", request_id, error="invalid")
    return HTMLResponse("Invalid sign-in request", status_code=400, headers=browser_headers())


@router.get("/auth/signup", response_class=HTMLResponse)
async def signup_page(
    request: Request, consumers: ConsumerOAuthService = Depends(get_consumer_oauth_service)
) -> Response:
    try:
        if not get_settings().signup_enabled:
            raise BrowserFormError("signup disabled")
        values = _query(request, allowed={"request_id", "error", "notice"})
        request_id = _request_id(_required(values, "request_id"))
        await _valid_request(consumers, request_id)
        return _form_page(
            request,
            title="Create ICUHUB account",
            heading="Create your ICUHUB account",
            action="/auth/signup",
            fields=[
                _field("email", "Email", "email", "email"),
                _field("display_name", "Display name", "text", "name"),
                _field("password", "Password", "password", "new-password"),
            ],
            hidden={"request_id": str(request_id)},
            submit="Create account",
            error=values.get("error"),
            notice=values.get("notice"),
            links=[("Back to sign in", f"/auth/login?{urlencode({'request_id': str(request_id)})}")],
        )
    except BrowserFormError:
        return HTMLResponse("Signup is unavailable for this request", status_code=400, headers=browser_headers())


async def _email_request(
    request: Request,
    local: LocalAuthService,
    consumers: ConsumerOAuthService,
    *,
    operation: str,
) -> Response:
    as_json = json_requested(request)
    request_id: uuid.UUID | None = None
    path = "/auth/resend" if operation == "resend" else ("/auth/signup" if operation == "signup" else "/auth/recover")
    try:
        allowed = {"request_id", "email", "form_csrf"}
        if operation == "signup":
            allowed |= {"display_name", "password"}
        values = await _form(request, allowed=allowed)
        request_id = _request_id(_required(values, "request_id"))
        await _valid_request(consumers, request_id)
        _check_origin_and_csrf(request, local, values, aila=as_json)
        if operation == "signup":
            await local.signup(
                email=_required(values, "email"),
                display_name=_required(values, "display_name"),
                password=_required(values, "password"),
                source_key=_source_key(request),
                request_id=request_id,
            )
            status = "verification_required" if local.email_delivery_enabled else "account_created"
        elif operation == "resend":
            await local.resend_verification(
                email=_required(values, "email"), source_key=_source_key(request), request_id=request_id
            )
            status = "verification_required"
        else:
            await local.request_recovery(
                email=_required(values, "email"), source_key=_source_key(request), request_id=request_id
            )
            status = "recovery_sent"
        if as_json:
            return _json(200, {"status": status, "request_id": str(request_id)})
        notice = "recovery" if operation == "recovery" else ("account_created" if status == "account_created" else "verification")
        return _redirect("/auth/login", request_id, notice=notice)
    except LocalCsrfError:
        if as_json:
            return _json_error(403, "invalid_origin", _ERRORS["invalid"])
        error = "invalid"
    except LocalAuthThrottledError:
        if as_json:
            return _json_error(429, "throttled", _ERRORS["throttled"])
        error = "throttled"
    except LocalAuthDisabledError:
        if as_json:
            return _json_error(403, "disabled", _ERRORS["disabled"])
        error = "disabled"
    except (BrowserFormError, LocalAuthError, ValueError):
        if as_json:
            return _json_error(400, "invalid", _ERRORS["invalid"])
        error = "invalid"
    if request_id is not None:
        return _redirect(path, request_id, error=error)
    return HTMLResponse("Invalid email request", status_code=400, headers=browser_headers())


@router.post("/auth/signup")
async def signup_submit(
    request: Request,
    local: LocalAuthService = Depends(get_local_auth_service),
    consumers: ConsumerOAuthService = Depends(get_consumer_oauth_service),
) -> Response:
    return await _email_request(request, local, consumers, operation="signup")


@router.get("/auth/resend", response_class=HTMLResponse)
async def resend_page(
    request: Request, consumers: ConsumerOAuthService = Depends(get_consumer_oauth_service)
) -> Response:
    try:
        if not get_settings().signup_enabled or not get_settings().smtp_delivery_configured:
            raise BrowserFormError("verification delivery disabled")
        values = _query(request, allowed={"request_id", "error", "notice"})
        request_id = _request_id(_required(values, "request_id"))
        await _valid_request(consumers, request_id)
        return _form_page(
            request,
            title="Resend ICUHUB verification",
            heading="Resend verification email",
            action="/auth/resend",
            fields=[_field("email", "Email", "email", "email")],
            hidden={"request_id": str(request_id)},
            submit="Send verification email",
            error=values.get("error"),
            notice=values.get("notice"),
            links=[("Back to sign in", f"/auth/login?{urlencode({'request_id': str(request_id)})}")],
        )
    except BrowserFormError:
        return HTMLResponse("Verification is unavailable for this request", status_code=400, headers=browser_headers())


@router.post("/auth/resend")
async def resend_submit(
    request: Request,
    local: LocalAuthService = Depends(get_local_auth_service),
    consumers: ConsumerOAuthService = Depends(get_consumer_oauth_service),
) -> Response:
    return await _email_request(request, local, consumers, operation="resend")


@router.get("/auth/recover", response_class=HTMLResponse)
async def recovery_page(
    request: Request, consumers: ConsumerOAuthService = Depends(get_consumer_oauth_service)
) -> Response:
    try:
        if not get_settings().recovery_enabled:
            raise BrowserFormError("recovery disabled")
        values = _query(request, allowed={"request_id", "error", "notice"})
        request_id = _request_id(_required(values, "request_id"))
        await _valid_request(consumers, request_id)
        return _form_page(
            request,
            title="Recover ICUHUB account",
            heading="Request a password recovery link",
            action="/auth/recover",
            fields=[_field("email", "Email", "email", "email")],
            hidden={"request_id": str(request_id)},
            submit="Send recovery email",
            error=values.get("error"),
            notice=values.get("notice"),
            links=[("Back to sign in", f"/auth/login?{urlencode({'request_id': str(request_id)})}")],
        )
    except BrowserFormError:
        return HTMLResponse("Recovery is unavailable for this request", status_code=400, headers=browser_headers())


@router.post("/auth/recover")
async def recovery_submit(
    request: Request,
    local: LocalAuthService = Depends(get_local_auth_service),
    consumers: ConsumerOAuthService = Depends(get_consumer_oauth_service),
) -> Response:
    return await _email_request(request, local, consumers, operation="recovery")


def _capability_page(request: Request, *, recovery: bool) -> HTMLResponse:
    return _page(
        request=request,
        title="Recover ICUHUB account" if recovery else "Verify ICUHUB account",
        heading="Choose a new password" if recovery else "Verify your email",
        action="/auth/recover/confirm" if recovery else "/auth/verify",
        fields=[_field("password", "New password", "password", "new-password")] if recovery else [],
        hidden={"request_id": "", "token": ""},
        submit="Set new password" if recovery else "Verify email",
        capability_script=True,
    )


@router.get("/auth/verify", response_class=HTMLResponse)
async def verification_page(request: Request) -> Response:
    if not get_settings().signup_enabled:
        return HTMLResponse("Verification is disabled", status_code=404, headers=browser_headers())
    return _capability_page(request, recovery=False)


@router.post("/auth/verify")
async def verification_submit(
    request: Request,
    local: LocalAuthService = Depends(get_local_auth_service),
    consumers: ConsumerOAuthService = Depends(get_consumer_oauth_service),
) -> Response:
    as_json = json_requested(request)
    request_id: uuid.UUID | None = None
    try:
        values = await _form(request, allowed={"request_id", "token"})
        if as_json:
            local.require_aila_origin(request.headers.get("origin"))
        else:
            local.require_exact_origin(request.headers.get("origin"))
        request_id = _request_id(_required(values, "request_id"))
        await _valid_request(consumers, request_id)
        principal = await local.verify_email(token=_required(values, "token"))
        if not local.settings.local_auth_enabled:
            return (
                _json(200, {"status": "verified", "request_id": str(request_id)})
                if as_json
                else _redirect("/auth/login", request_id, notice="verified")
            )
        issued = await local.create_browser_session(principal)
        response = (
            _json(200, {"status": "authenticated", "request_id": str(request_id)})
            if as_json
            else _redirect("/oauth/authorize", request_id)
        )
        set_browser_session(
            response,
            issued.token,
            issued.csrf_token,
            issued.session.expires_at,
            policy=browser_cookie_policy(request),
        )
        return response
    except LocalCsrfError:
        if as_json:
            return _json_error(403, "invalid_origin", _ERRORS["invalid"])
    except (BrowserFormError, LocalAuthError, ValueError):
        if as_json:
            return _json_error(400, "verification", _ERRORS["verification"])
    if request_id is not None:
        return _redirect("/auth/login", request_id, error="verification")
    return HTMLResponse("Email verification failed; request a new link", status_code=400, headers=browser_headers())


@router.get("/auth/recover/confirm", response_class=HTMLResponse)
async def recovery_confirmation_page(request: Request) -> Response:
    if not get_settings().recovery_enabled:
        return HTMLResponse("Recovery is disabled", status_code=404, headers=browser_headers())
    return _capability_page(request, recovery=True)


@router.post("/auth/recover/confirm")
async def recovery_confirmation_submit(
    request: Request,
    local: LocalAuthService = Depends(get_local_auth_service),
    consumers: ConsumerOAuthService = Depends(get_consumer_oauth_service),
) -> Response:
    as_json = json_requested(request)
    request_id: uuid.UUID | None = None
    try:
        values = await _form(request, allowed={"request_id", "token", "password"})
        if as_json:
            local.require_aila_origin(request.headers.get("origin"))
        else:
            local.require_exact_origin(request.headers.get("origin"))
        request_id = _request_id(_required(values, "request_id"))
        await _valid_request(consumers, request_id)
        principal = await local.complete_recovery(
            token=_required(values, "token"), password=_required(values, "password"), source_key=_source_key(request)
        )
        if not local.settings.local_auth_enabled:
            return (
                _json(200, {"status": "recovered", "request_id": str(request_id)})
                if as_json
                else _redirect("/auth/login", request_id, notice="recovered")
            )
        issued = await local.create_browser_session(principal)
        response = (
            _json(200, {"status": "authenticated", "request_id": str(request_id)})
            if as_json
            else _redirect("/oauth/authorize", request_id)
        )
        set_browser_session(
            response,
            issued.token,
            issued.csrf_token,
            issued.session.expires_at,
            policy=browser_cookie_policy(request),
        )
        return response
    except LocalCsrfError:
        if as_json:
            return _json_error(403, "invalid_origin", _ERRORS["invalid"])
    except (BrowserFormError, LocalAuthError, ValueError):
        if as_json:
            return _json_error(400, "recovery", _ERRORS["recovery"])
    if request_id is not None:
        return _redirect("/auth/recover", request_id, error="recovery")
    return HTMLResponse("Password recovery failed; request a new link", status_code=400, headers=browser_headers())


@router.post("/auth/logout")
async def logout(request: Request, local: LocalAuthService = Depends(get_local_auth_service)) -> Response:
    as_json = json_requested(request)
    try:
        values = await _form(request, allowed={"request_id", "csrf_token"})
        request_id = _request_id(_required(values, "request_id"))
        if as_json:
            local.require_aila_origin(request.headers.get("origin"))
        else:
            local.require_exact_origin(request.headers.get("origin"))
        session = await require_local_session(request, local)
        supplied = _required(values, "csrf_token")
        policy = browser_cookie_policy(request)
        expected = request.cookies.get(policy.name(BROWSER_CSRF_COOKIE_NAME), "")
        if not hmac.compare_digest(supplied, expected) or not session.csrf_matches(supplied):
            raise BrowserFormError("CSRF validation failed")
        token = request.cookies.get(policy.name(BROWSER_SESSION_COOKIE_NAME))
        if token is not None:
            await local.revoke_browser_session(token)
        response = (
            _json(200, {"status": "signed_out", "request_id": str(request_id)})
            if as_json
            else _redirect("/auth/login", request_id)
        )
        clear_browser_session(response, policy=policy)
        return response
    except LocalCsrfError:
        if as_json:
            return _json_error(403, "invalid_origin", _ERRORS["invalid"])
    except (BrowserFormError, LocalAuthError):
        if as_json:
            return _json_error(400, "invalid", _ERRORS["invalid"])
    return HTMLResponse("Invalid logout request", status_code=400, headers=browser_headers())


class BrowserQueryRedactingMiddleware:
    """Erase callback query material before server access/error logging while retaining routing access."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Any, send: Any) -> None:
        if scope["type"] != "http" or _REDACTED_QUERY_PATHS.fullmatch(scope.get("path", "")) is None:
            await self.app(scope, receive, send)
            return

        def redact() -> None:
            scope["query_string"] = b""
            raw_path = scope.get("raw_path")
            if isinstance(raw_path, bytes):
                scope["raw_path"] = raw_path.partition(b"?")[0]

        async def redacting_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                redact()
            await send(message)

        try:
            await self.app(scope, receive, redacting_send)
        finally:
            redact()


def register_browser_routes(app: FastAPI) -> None:
    app.add_middleware(BrowserQueryRedactingMiddleware)
    app.include_router(router)

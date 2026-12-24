"""Prevent vendor OAuth callback secrets from reaching HTTP access logs."""

from __future__ import annotations

import re
from collections.abc import MutableMapping
from typing import Any

from fastapi import FastAPI
from starlette.types import ASGIApp, Message, Receive, Scope, Send

__all__ = ["VendorOAuthQueryRedactingMiddleware", "install_vendor_oauth_log_suppression"]

_CALLBACK_PATH = re.compile(r"/v1/oauth/vendor/[A-Za-z0-9_]+/callback\Z")


def _redact_query(scope: MutableMapping[str, Any]) -> None:
    scope["query_string"] = b""
    raw_path = scope.get("raw_path")
    if isinstance(raw_path, bytes):
        scope["raw_path"] = raw_path.partition(b"?")[0]


class VendorOAuthQueryRedactingMiddleware:
    """Keep callback parameters for routing, then erase them before response-start logging."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or _CALLBACK_PATH.fullmatch(scope.get("path", "")) is None:
            await self.app(scope, receive, send)
            return

        async def redacting_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                _redact_query(scope)
            await send(message)

        try:
            await self.app(scope, receive, redacting_send)
        finally:
            # Exception logging must not retain the query either.
            _redact_query(scope)


def install_vendor_oauth_log_suppression(app: FastAPI) -> None:
    """Register callback-query redaction ahead of the server access logger."""
    app.add_middleware(VendorOAuthQueryRedactingMiddleware)

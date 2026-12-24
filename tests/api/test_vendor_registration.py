"""App assembly and model registry checks for landed vendor OAuth modules."""

from __future__ import annotations

from icuhub.api.app import create_app
from icuhub.api.vendor_oauth_logging import VendorOAuthQueryRedactingMiddleware
from icuhub.storage.base import Base
from icuhub.storage.models import VendorOAuthAttempt, VendorOAuthGrant


def test_vendor_oauth_models_are_registered_with_consumer_models() -> None:
    assert Base.metadata.tables["vendor_oauth_attempt"] is VendorOAuthAttempt.__table__
    assert Base.metadata.tables["vendor_oauth_grant"] is VendorOAuthGrant.__table__
    assert "consumer_grant" in Base.metadata.tables
    assert "consumer_access_token" in Base.metadata.tables


def test_vendor_oauth_log_suppression_is_installed() -> None:
    app = create_app()

    middleware = [entry.cls for entry in app.user_middleware]
    assert VendorOAuthQueryRedactingMiddleware in middleware

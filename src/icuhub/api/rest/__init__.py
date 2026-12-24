"""REST ``/v1`` router assembled from resource modules."""

from __future__ import annotations

from fastapi import APIRouter

from icuhub.api.rest.connections import router as connections_router
from icuhub.api.rest.credentials import router as credentials_router
from icuhub.api.rest.resources import router as resources_router
from icuhub.api.rest.runtime import router as runtime_router
from icuhub.api.rest.users import router as users_router
from icuhub.api.rest.vendor_oauth import router as vendor_oauth_router

__all__ = ["router"]

router = APIRouter()
router.include_router(connections_router)
router.include_router(credentials_router)
router.include_router(resources_router)
router.include_router(runtime_router)
router.include_router(users_router)
router.include_router(vendor_oauth_router)

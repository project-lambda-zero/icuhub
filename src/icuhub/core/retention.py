"""Raw payload expiry checks and bounded cross-tenant garbage collection."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from icuhub.storage.db import admin_session
from icuhub.storage.models import RawBatch

__all__ = ["collect_expired_raw_batches", "is_raw_batch_expired"]

_MAX_RAW_GC_BATCH_SIZE = 10000


def is_raw_batch_expired(raw: RawBatch, *, now: datetime | None = None) -> bool:
    """Return whether a raw ciphertext is outside its retention window."""
    return raw.expires_at <= (now or datetime.now(UTC))


async def collect_expired_raw_batches(*, limit: int = 500, engine: AsyncEngine | None = None) -> int:
    """Tombstone metadata and delete at most ``limit`` payloads expired at the database clock."""
    if not 1 <= limit <= _MAX_RAW_GC_BATCH_SIZE:
        raise ValueError(f"raw GC batch size must be between 1 and {_MAX_RAW_GC_BATCH_SIZE}")
    async with admin_session(engine=engine) as session:
        result = await session.execute(
            text("SELECT icuhub_gc_raw_batches(:limit)"),
            {"limit": limit},
        )
        return int(result.scalar_one())

"""Shared envelope-encrypted raw payload persistence."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from icuhub.storage.models import Connection, RawBatch

__all__ = ["store_raw_batch"]


async def store_raw_batch(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    connection: Connection,
    *,
    origin: str,
    stream: str,
    payload: bytes,
    record_count: int,
    parser_version: str,
    sync_run_id: uuid.UUID | None,
    expires_at: datetime | None = None,
) -> RawBatch:
    """Encrypt and persist bytes before any caller-visible metadata references them."""
    from icuhub.core.services import get_services  # noqa: PLC0415

    services = get_services()
    raw_id = uuid.uuid4()
    blob = await services.broker.encrypt_blob(tenant_id, raw_id, payload)
    raw = RawBatch(
        id=raw_id,
        tenant_id=tenant_id,
        connection_id=connection.id,
        sync_run_id=sync_run_id,
        origin=origin,
        stream=stream,
        digest="sha256:" + hashlib.sha256(payload).hexdigest(),
        record_count=record_count,
        parser_version=parser_version,
        kek_id=blob.kek_id,
        dek_wrapped=blob.dek_wrapped,
        nonce=blob.nonce,
        payload_enc=blob.ciphertext,
        expires_at=expires_at or datetime.now(UTC) + timedelta(days=services.settings.raw_retention_days),
    )
    session.add(raw)
    await session.flush()
    return raw

"""Exact caller-bound encrypted operation snapshot persistence."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from icuhub.core.auth_types import Caller
from icuhub.core.connections import get_connection, require_personal_owner
from icuhub.core.credentials import CredentialBroker, EncryptedBlob
from icuhub.core.raw_batches import store_raw_batch
from icuhub.kit.errors import BudgetExhausted, ConfigError, NotFound, PermissionDenied, VendorContractError
from icuhub.kit.snapshots import OperationSnapshot, OperationSnapshotMetadata
from icuhub.storage.consumer_models import ConsumerGrant, ConsumerGrantConnection
from icuhub.storage.models import Connection, RawBatch
from icuhub.storage.models import OperationSnapshot as OperationSnapshotRow

__all__ = ["OperationSnapshots"]

_QUERY_HASH = re.compile(r"^[0-9a-f]{64}$")
_MAX_STORED_BYTES = 104_857_600
_MAX_KIND_LENGTH = 100


class OperationSnapshots:
    """A session/caller/connection-bound snapshot store with no ambient authority."""

    def __init__(
        self,
        session: AsyncSession,
        caller: Caller,
        connection: Connection,
        broker: CredentialBroker,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._session = session
        self._caller = caller
        self._connection = connection
        self._broker = broker
        self._clock = clock or (lambda: datetime.now(UTC))

    async def _authorize(self) -> datetime:
        caller = self._caller
        owner = require_personal_owner(caller)
        connection = await get_connection(self._session, caller, self._connection.id)
        if connection.id != self._connection.id or connection.owner_user_id != owner:
            raise NotFound("operation snapshot not found")
        if connection.status != "active":
            raise PermissionDenied("connection is not active")
        now = self._clock()
        if now.tzinfo is None or now.utcoffset() is None:
            raise ConfigError("operation snapshot clock must be timezone-aware")
        if caller.kind != "consumer":
            return now
        if caller.grant_id is None or caller.client_id is None:
            raise PermissionDenied("consumer operation snapshots require an exact grant")
        grant = await self._session.get(ConsumerGrant, caller.grant_id)
        if (
            grant is None
            or grant.tenant_id != caller.tenant_id
            or grant.user_id != owner
            or grant.client_id != caller.client_id
            or grant.status != "active"
            or grant.revoked_at is not None
            or grant.superseded_at is not None
            or grant.expires_at <= now
            or "connections:read" not in grant.scopes
        ):
            raise PermissionDenied("consumer grant is not active")
        selection = await self._session.get(ConsumerGrantConnection, (caller.grant_id, connection.id))
        if selection is None or selection.tenant_id != caller.tenant_id or selection.user_id != owner:
            raise PermissionDenied("consumer grant does not select this connection")
        return now

    async def create(
        self,
        *,
        kind: str,
        query_hash: str,
        complete: bool,
        record_count: int,
        payload: dict[str, Any],
        ttl_minutes: int,
        max_bytes: int,
    ) -> OperationSnapshotMetadata:
        """Encrypt a canonical JSON payload and persist only nonsecret metadata beside it."""
        now = await self._authorize()
        if not kind or len(kind) > _MAX_KIND_LENGTH or _QUERY_HASH.fullmatch(query_hash) is None:
            raise ConfigError("invalid operation snapshot identity")
        if record_count < 0 or not 1 <= ttl_minutes <= 1_440 or not 1_024 <= max_bytes <= _MAX_STORED_BYTES:
            raise ConfigError("invalid operation snapshot bounds")
        try:
            encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError):
            raise ConfigError("operation snapshot payload is not canonical JSON") from None
        if len(encoded) > max_bytes:
            raise BudgetExhausted("operation snapshot exceeds the configured byte cap")
        expires_at = now + timedelta(minutes=ttl_minutes)
        raw = await store_raw_batch(
            self._session,
            self._connection.tenant_id,
            self._connection,
            origin="operation",
            stream=kind,
            payload=encoded,
            record_count=record_count,
            parser_version="1",
            sync_run_id=None,
            expires_at=expires_at,
        )
        snapshot_id = uuid.uuid4()
        row = OperationSnapshotRow(
            id=snapshot_id,
            tenant_id=self._connection.tenant_id,
            owner_user_id=self._connection.owner_user_id,
            grant_id=self._caller.grant_id if self._caller.kind == "consumer" else None,
            connection_id=self._connection.id,
            raw_batch_id=raw.id,
            kind=kind,
            query_hash=query_hash,
            complete=complete,
            record_count=record_count,
            created_at=now,
            expires_at=expires_at,
        )
        self._session.add(row)
        await self._session.flush()
        return OperationSnapshotMetadata(
            snapshot_id=snapshot_id,
            query_hash=query_hash,
            complete=complete,
            record_count=record_count,
            created_at=now,
            expires_at=expires_at,
        )

    async def read(self, snapshot_id: uuid.UUID) -> OperationSnapshot:
        """Reauthorize exact owner/grant/connection binding before bounded decryption."""
        now = await self._authorize()
        row = await self._session.get(OperationSnapshotRow, snapshot_id)
        expected_grant = self._caller.grant_id if self._caller.kind == "consumer" else None
        if (
            row is None
            or row.tenant_id != self._caller.tenant_id
            or row.owner_user_id != self._caller.user_id
            or row.grant_id != expected_grant
            or row.connection_id != self._connection.id
            or row.expires_at <= now
            or row.record_count < 0
        ):
            raise NotFound("operation snapshot not found")
        raw = await self._session.get(RawBatch, row.raw_batch_id)
        if (
            raw is None
            or raw.tenant_id != row.tenant_id
            or raw.connection_id != row.connection_id
            or raw.expires_at <= now
            or raw.record_count != row.record_count
            or len(raw.payload_enc) > _MAX_STORED_BYTES + 1_024
        ):
            raise NotFound("operation snapshot not found")
        encoded = await self._broker.decrypt_blob(
            row.tenant_id,
            raw.id,
            EncryptedBlob(
                kek_id=raw.kek_id,
                dek_wrapped=raw.dek_wrapped,
                nonce=raw.nonce,
                ciphertext=raw.payload_enc,
            ),
        )
        if len(encoded) > _MAX_STORED_BYTES:
            raise VendorContractError("operation snapshot exceeds the read byte cap")
        try:
            payload = json.loads(encoded.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise VendorContractError("operation snapshot payload is not valid JSON") from None
        if not isinstance(payload, dict):
            raise VendorContractError("operation snapshot payload is not an object")
        metadata = OperationSnapshotMetadata(
            snapshot_id=row.id,
            query_hash=row.query_hash,
            complete=row.complete,
            record_count=row.record_count,
            created_at=row.created_at,
            expires_at=row.expires_at,
        )
        return OperationSnapshot(metadata=metadata, payload=payload)

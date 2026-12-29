"""Domain-neutral encrypted operation snapshot services exposed to connectors.

Implementations are attached by the runtime after caller, tenant, owner, grant, and
connection authorization. Connectors receive no database session or credential access.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

__all__ = ["OperationSnapshot", "OperationSnapshotMetadata", "OperationSnapshotStore"]


@dataclass(frozen=True)
class OperationSnapshotMetadata:
    """Nonsecret snapshot identity and retention metadata."""

    snapshot_id: uuid.UUID
    query_hash: str
    complete: bool
    record_count: int
    created_at: datetime
    expires_at: datetime


@dataclass(frozen=True)
class OperationSnapshot:
    """One decrypted snapshot, returned only after exact caller reauthorization."""

    metadata: OperationSnapshotMetadata
    payload: dict[str, Any]


class OperationSnapshotStore(Protocol):
    """Caller-bound encrypted persistence for derived operation results."""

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
        """Encrypt and persist one canonical payload with a bounded expiry."""
        ...

    async def read(self, snapshot_id: uuid.UUID) -> OperationSnapshot:
        """Read an unexpired snapshot only for the same exact execution binding."""
        ...

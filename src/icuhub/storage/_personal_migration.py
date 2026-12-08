"""Synchronous bridge for the populated 0007 personal-credential migration."""

from __future__ import annotations

import asyncio
import concurrent.futures
import os
import uuid
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from icuhub.core.credentials import (
    OpenBaoTransitKek,
    _credential_associated_data,
    _decrypt_aes,
    _legacy_credential_associated_data,
    kek_from_settings,
)
from icuhub.settings import get_settings

_DEK_BYTES = 32
_NONCE_BYTES = 12


@dataclass(frozen=True, slots=True)
class LegacyCredentialMaterial:
    id: uuid.UUID
    tenant_id: uuid.UUID
    owner_user_id: uuid.UUID
    connection_id: uuid.UUID
    field_name: str
    kek_id: str
    dek_wrapped: bytes
    nonce: bytes
    ciphertext: bytes


@dataclass(frozen=True, slots=True)
class RewrappedCredentialMaterial:
    dek_wrapped: bytes
    nonce: bytes
    ciphertext: bytes


async def _rewrap_all(
    records: list[LegacyCredentialMaterial], settings: Any
) -> dict[uuid.UUID, RewrappedCredentialMaterial]:
    kek = kek_from_settings(settings)
    output: dict[uuid.UUID, RewrappedCredentialMaterial] = {}
    try:
        for record in records:
            old_aad = _legacy_credential_associated_data(record.tenant_id, record.id, record.kek_id)
            old_dek = await kek.unwrap(
                record.dek_wrapped,
                tenant_id=record.tenant_id,
                kek_id=record.kek_id,
                aad=old_aad,
            )
            plaintext = _decrypt_aes(old_dek, record.nonce, record.ciphertext, old_aad)
            new_aad = _credential_associated_data(
                record.tenant_id,
                record.owner_user_id,
                record.connection_id,
                record.field_name,
                record.id,
                record.kek_id,
            )
            new_dek = os.urandom(_DEK_BYTES)
            wrapped = await kek.wrap(new_dek, tenant_id=record.tenant_id, aad=new_aad)
            nonce = os.urandom(_NONCE_BYTES)
            output[record.id] = RewrappedCredentialMaterial(
                dek_wrapped=wrapped,
                nonce=nonce,
                ciphertext=AESGCM(new_dek).encrypt(nonce, plaintext, new_aad),
            )
    finally:
        if isinstance(kek, OpenBaoTransitKek):
            await kek.close()
    return output


def rewrap_legacy_credentials(
    records: list[LegacyCredentialMaterial], *, settings: Any | None = None
) -> dict[uuid.UUID, RewrappedCredentialMaterial]:
    """Rewrap v1 credentials on a worker thread while Alembic owns its sync connection."""
    if not records:
        return {}
    selected = settings or get_settings()
    with concurrent.futures.ThreadPoolExecutor(
        max_workers=1, thread_name_prefix="icuhub-credential-rewrap"
    ) as executor:
        future = executor.submit(asyncio.run, _rewrap_all(records, selected))
        return future.result()

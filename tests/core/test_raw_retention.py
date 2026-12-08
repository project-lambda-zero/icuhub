"""Raw payload retention boundaries, batched GC, dependency handling, and signed evidence lineage."""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from icuhub.core.evidence_export import export_evidence_bundle, verify_evidence_bundle
from icuhub.core.retention import collect_expired_raw_batches
from icuhub.core.sync import replay, run_import_job, run_sync_job, submit_import
from icuhub.kit.errors import VendorContractError
from icuhub.storage.db import create_engine, session_scope
from icuhub.storage.models import (
    CorrelationCase,
    EvidenceItem,
    FileImport,
    Finding,
    QuarantineItem,
    RawBatch,
    RawBatchTombstone,
    SourceRecord,
    Tenant,
    WebhookDelivery,
    WebhookEndpoint,
)
from tests.core.helpers import caller_for, finding, make_services, new_connection, user_id_for, vendor_transport


async def _connection(tmp_path: Path, state: dict[str, Any]) -> tuple[Any, uuid.UUID, Any]:
    services = make_services(vendor_transport(state), tmp_path / "kek")
    tenant_id = uuid.uuid4()
    async with session_scope(tenant_id, user_id=user_id_for(tenant_id)) as session:
        session.add(Tenant(id=tenant_id, slug=f"retention-{tenant_id.hex[:8]}", display_name="Retention"))
        await session.flush()
        connection = await new_connection(session, services, tenant_id)
    return services, tenant_id, connection


def _raw(tenant_id: uuid.UUID, connection_id: uuid.UUID, expires_at: datetime, digest_char: str) -> RawBatch:
    return RawBatch(
        tenant_id=tenant_id,
        connection_id=connection_id,
        origin="operation",
        stream="findings",
        digest=f"sha256:{digest_char * 64}",
        record_count=0,
        parser_version="1",
        kek_id="test-kek",
        dek_wrapped=b"wrapped",
        nonce=b"nonce",
        payload_enc=b"ciphertext",
        expires_at=expires_at,
    )


def test_expired_replay_and_import_never_reach_decryption(
    tmp_path: Path, clean_database: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def scenario() -> None:
        services, tenant_id, connection = await _connection(tmp_path, {"issues": [], "findings": []})
        data = json.dumps({"items": [finding("expired-import")]}).encode()
        async with session_scope(tenant_id, user_id=user_id_for(tenant_id)) as session:
            record = await submit_import(
                session, caller_for(tenant_id), connection.id, "sample_report", "expired.json", data
            )
            raw = await session.get(RawBatch, record.raw_batch_id)
            assert raw is not None
            raw.expires_at = datetime.now(UTC) - timedelta(seconds=1)
            raw_id = raw.id
            import_id = record.id

        async def fail_decrypt(*args: Any, **kwargs: Any) -> bytes:
            raise AssertionError("expired raw ciphertext must not be decrypted")

        monkeypatch.setattr(services.broker, "decrypt_blob", fail_decrypt)
        async with session_scope(tenant_id, user_id=user_id_for(tenant_id)) as session:
            with pytest.raises(VendorContractError, match="raw batch expired"):
                await replay(session, caller_for(tenant_id), raw_id)
            result = await run_import_job(
                {
                    "file_import_id": str(import_id),
                    "tenant_id": str(tenant_id),
                    "user_id": str(user_id_for(tenant_id)),
                }
            )
            assert result["state"] == "failed"
            stored = await session.get(FileImport, import_id)
            assert stored is not None
            assert stored.error == "RawBatchExpired"
            assert stored.finished_at is not None

    asyncio.run(scenario())


def test_batched_gc_detaches_dependents_and_preserves_signed_raw_evidence(
    tmp_path: Path, clean_database: None, app_database_url: str
) -> None:
    signing_key = Ed25519PrivateKey.generate()

    async def scenario() -> None:
        now = datetime.now(UTC)
        _services, tenant_id, connection = await _connection(
            tmp_path, {"issues": [], "findings": [finding("retained"), finding("bad", bad=True)]}
        )
        async with session_scope(tenant_id, user_id=user_id_for(tenant_id)) as session:
            result = await run_sync_job(
                {
                    "tenant_id": str(tenant_id),
                    "connection_id": str(connection.id),
                    "stream": "findings",
                    "mode": "incremental",
                    "target_id": None,
                    "commit_sha": None,
                    "user_id": str(user_id_for(tenant_id)),
                }
            )
            assert result["quarantined"] == 1
            raw = (await session.execute(select(RawBatch))).scalar_one()
            raw.expires_at = now - timedelta(hours=2)
            raw_id = raw.id
            raw_digest = raw.digest
            case = (await session.execute(select(CorrelationCase))).scalar_one()
            case_id = case.id
            session.add(
                SourceRecord(
                    tenant_id=tenant_id,
                    connection_id=connection.id,
                    stream="tickets",
                    record_type="ticket",
                    uid="T-1",
                    data_json={"key": "T-1"},
                    raw_batch_id=raw.id,
                )
            )
            file_import = FileImport(
                tenant_id=tenant_id,
                owner_user_id=user_id_for(tenant_id),
                connection_id=connection.id,
                importer="sample_report",
                filename="queued.json",
                digest=f"sha256:{'d' * 64}",
                size_bytes=123,
                state="queued",
                raw_batch_id=raw.id,
            )
            endpoint = WebhookEndpoint(
                id=f"endpoint-{uuid.uuid4().hex}",
                tenant_id=tenant_id,
                connection_id=connection.id,
                secret_ref="cred:00000000-0000-0000-0000-000000000000",
            )
            session.add_all([file_import, endpoint])
            await session.flush()
            webhook = WebhookDelivery(
                tenant_id=tenant_id,
                owner_user_id=user_id_for(tenant_id),
                connection_id=connection.id,
                endpoint_id=endpoint.id,
                vendor_delivery_id="expired-delivery",
                event_type="issue_updated",
                raw_batch_id=raw.id,
                status="received",
            )
            later_expired = _raw(tenant_id, connection.id, now - timedelta(hours=1), "e")
            live = _raw(tenant_id, connection.id, now + timedelta(days=1), "f")
            session.add_all([webhook, later_expired, live])
            await session.flush()
            later_expired_id, live_id = later_expired.id, live.id
            file_import_id, webhook_id = file_import.id, webhook.id

        app_engine = create_engine(app_database_url)
        try:
            assert await collect_expired_raw_batches(limit=1, engine=app_engine) == 1
            assert await collect_expired_raw_batches(limit=1, engine=app_engine) == 1
            assert await collect_expired_raw_batches(limit=1, engine=app_engine) == 0
        finally:
            await app_engine.dispose()

        async with session_scope(tenant_id, user_id=user_id_for(tenant_id)) as session:
            assert (await session.get(RawBatch, raw_id)) is None
            assert (await session.get(RawBatch, later_expired_id)) is None
            assert (await session.get(RawBatch, live_id)) is not None
            tombstone = await session.get(RawBatchTombstone, raw_id)
            assert tombstone is not None
            assert tombstone.digest == raw_digest
            assert tombstone.purged_at >= tombstone.expires_at
            quarantine = (await session.execute(select(QuarantineItem))).scalar_one()
            assert quarantine.raw_batch_id is None
            assert (await session.execute(select(Finding))).scalar_one().raw_batch_id is None
            assert (await session.execute(select(SourceRecord))).scalar_one().raw_batch_id is None
            stored_import = await session.get(FileImport, file_import_id)
            assert stored_import is not None
            assert stored_import.raw_batch_id is None
            assert stored_import.state == "failed"
            assert stored_import.error == "RawBatchExpired"
            stored_webhook = await session.get(WebhookDelivery, webhook_id)
            assert stored_webhook is not None
            assert stored_webhook.raw_batch_id is None
            assert stored_webhook.status == "failed"
            assert stored_webhook.error == "RawBatchExpired"
            evidence = (
                await session.execute(select(EvidenceItem).where(EvidenceItem.ref_id == raw_id))
            ).scalar_one()
            assert evidence.digest == raw_digest

            bundle = await export_evidence_bundle(
                session,
                caller_for(tenant_id),
                case_id,
                signing_key=signing_key,
                verification_key=signing_key.public_key(),
            )

        exported_raw = {row["id"]: row for row in bundle["payload"]["raw_batches"]}
        assert exported_raw[str(raw_id)]["digest"] == raw_digest
        report = verify_evidence_bundle(bundle, verification_key=signing_key.public_key())
        assert report["ok"] is True, report["failures"]

    asyncio.run(scenario())

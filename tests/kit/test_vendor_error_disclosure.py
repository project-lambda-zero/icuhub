"""Mend credential canaries never cross public or worker error boundaries."""

from __future__ import annotations

import asyncio
import json
import logging
from types import SimpleNamespace
from typing import Any

import pytest

from icuhub.api.problems import map_exception, problem_body
from icuhub.kit.errors import VendorContractError
from icuhub.workers import main as worker_main
from tests.connectors.mend_sca.conftest import make_mend

USER_KEY = "mend-user-key-canary-9f27"
ORG_TOKEN = "mend-org-token-canary-41bc"
V2_LOGIN = ("POST", "/api/v2.0/login")
PROJECTS_V2_PATH = "/api/v2.0/projects"
V2_CONFIG = {
    "api_version": "2.0",
    "org_uuid": None,
    "org_token": {"ref": "vault:mend-org-token"},
}


def test_mend_login_canaries_stay_out_of_api_log_and_job_text(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    secrets = {
        "vault:mend-user-key": USER_KEY.encode(),
        "vault:mend-org-token": ORG_TOKEN.encode(),
    }
    connector = make_mend(
        {
            V2_LOGIN: {
                "status": 418,
                "json": {"reflected": {"userKey": USER_KEY, "orgToken": ORG_TOKEN}},
            }
        },
        config_overrides=V2_CONFIG,
        secrets=secrets,
    )

    async def fail_login() -> None:
        try:
            await connector.call("GET", PROJECTS_V2_PATH)
        finally:
            await connector.http.aclose()

    with pytest.raises(VendorContractError) as caught:
        asyncio.run(fail_login())
    error = caught.value
    expected = "POST https://mend.example.test/api/v2.0/login returned unexpected status 418"
    assert str(error) == expected

    public = json.dumps(problem_body(map_exception(error)))
    persisted: list[str] = []

    async def handler(_payload: Any, _lease: Any) -> None:
        raise error

    async def heartbeat(_lease: Any) -> None:
        return None

    async def retry(_lease: Any, message: str) -> None:
        persisted.append(message)

    lease = SimpleNamespace(kind="mend-login-test", payload={}, job_id="job-canary")
    monkeypatch.setitem(worker_main.HANDLERS, lease.kind, handler)
    monkeypatch.setattr(worker_main, "heartbeat", heartbeat)
    monkeypatch.setattr(worker_main, "retry", retry)
    caplog.set_level(logging.ERROR, logger="icuhub.worker")
    asyncio.run(worker_main._run_job(lease))

    assert persisted == [f"VendorContractError: {expected}"]
    for sink in (str(error), public, caplog.text, persisted[0]):
        assert USER_KEY not in sink
        assert ORG_TOKEN not in sink
        assert "reflected" not in sink
    assert json.loads(public)["status"] == 502
    assert expected in public
    assert expected in caplog.text

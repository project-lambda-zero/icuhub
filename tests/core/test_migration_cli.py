"""Non-database coverage for the staged migration command interface."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

import icuhub.__main__ as cli


def test_migrate_defaults_to_head_and_accepts_an_explicit_revision(monkeypatch: pytest.MonkeyPatch) -> None:
    upgrades: list[tuple[str, str]] = []

    def _upgrade(config: Any, revision: str) -> None:
        upgrades.append((config.get_main_option("script_location"), revision))

    monkeypatch.setattr(cli.command, "upgrade", _upgrade)

    assert cli.main(["migrate"]) == 0
    assert cli.main(["migrate", "--to", "0006_personal_identity_expand"]) == 0
    assert [revision for _path, revision in upgrades] == ["head", "0006_personal_identity_expand"]
    assert all(Path(path).parts[-2:] == ("storage", "migrations") for path, _revision in upgrades)


def test_owner_map_is_a_separate_bootstrap_step(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    selected: list[str] = []

    async def _bootstrap(path: str) -> int:
        selected.append(path)
        return 3

    monkeypatch.setattr("icuhub.storage.migration_support.bootstrap_owner_mappings", _bootstrap)
    mapping = tmp_path / "owners.json"

    assert cli.main(["migrate", "--owner-map", str(mapping)]) == 0
    assert selected == [str(mapping)]
    assert "validated 3 personal connection owner mappings" in capsys.readouterr().out


def test_owner_map_cannot_be_combined_with_an_upgrade_target() -> None:
    with pytest.raises(SystemExit) as error:
        cli.main(["migrate", "--to", "head", "--owner-map", "owners.json"])
    assert error.value.code == 2

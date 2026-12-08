"""``python -m icuhub`` command dispatcher.

``migrate`` applies Alembic history to ``ICUHUB_DATABASE_URL``, optionally to
an explicit revision. At revision 0006, ``migrate --owner-map`` atomically
bootstraps and validates non-secret OIDC owner mappings before 0007. ``api``,
``worker``, and ``manifest`` hand the remaining arguments to their owning entry
point; those modules are imported only when the command is selected.
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import sys
from collections.abc import Callable
from pathlib import Path

from alembic import command
from alembic.config import Config

__all__ = ["main"]

_MIGRATIONS_DIR = Path(__file__).resolve().parent / "storage" / "migrations"

_SERVICES: dict[str, str] = {
    "api": "icuhub.api.app:main",
    "worker": "icuhub.workers.main:main",
    "manifest": "icuhub.kit.manifest:main",
}

_USAGE = (
    "usage: python -m icuhub {migrate | api | worker | manifest} [args...]\n"
    "  migrate   apply Alembic migrations: [--to REVISION] or [--owner-map FILE]\n"
    "  api       run the HTTP API (arguments are passed through)\n"
    "  worker    run the background worker (arguments are passed through)\n"
    "  manifest  generate or check the connector manifest (arguments are passed through)\n"
)


def _load_entry_point(target: str) -> Callable[[list[str] | None], int | None]:
    module_name, _, attribute = target.partition(":")
    entry: Callable[[list[str] | None], int | None] = getattr(importlib.import_module(module_name), attribute)
    return entry


def _migrate(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="icuhub migrate")
    stage = parser.add_mutually_exclusive_group()
    stage.add_argument("--to", dest="revision", metavar="REVISION", help="upgrade to this Alembic revision")
    stage.add_argument(
        "--owner-map",
        metavar="FILE",
        help="at revision 0006, bootstrap active OIDC users and apply the JSON owner map",
    )
    args = parser.parse_args(argv)
    if args.owner_map is not None:
        from icuhub.storage.migration_support import OwnerMapError, bootstrap_owner_mappings  # noqa: PLC0415

        try:
            mapped = asyncio.run(bootstrap_owner_mappings(args.owner_map))
        except OwnerMapError as exc:
            print(f"icuhub migrate: {exc}", file=sys.stderr)
            return 2
        print(f"validated {mapped} personal connection owner mappings")
        return 0
    config = Config()
    config.set_main_option("script_location", str(_MIGRATIONS_DIR))
    command.upgrade(config, args.revision or "head")
    return 0


def main(argv: list[str] | None = None) -> int | None:
    """Dispatch one ``python -m icuhub`` command and return its exit status."""
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "migrate":
        return _migrate(args[1:])
    if args and args[0] in _SERVICES:
        return _load_entry_point(_SERVICES[args[0]])(args[1:])
    print(_USAGE, file=sys.stderr, end="")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

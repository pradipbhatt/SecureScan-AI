"""
Lockfile parsing tests (no network).

Run from the project root:
    .venv/bin/python tests/test_lockfiles.py
"""

import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from scanner import (  # noqa: E402
    parse_package_lock,
    parse_poetry_lock,
    scan_lockfile,
)

POETRY = """\
[[package]]
name = "flask"
version = "0.12.0"
description = "A simple framework"

[package.dependencies]
click = ">=2.0"

[[package]]
name = "requests"
version = "2.19.0"
"""

packages = [(name, version) for name, version, _ in parse_poetry_lock(POETRY)]
assert packages == [("flask", "0.12.0"), ("requests", "2.19.0")], packages
assert all(line >= 1 for _, _, line in parse_poetry_lock(POETRY))

PACKAGE_LOCK = """\
{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "demo"},
    "node_modules/express": {"version": "4.16.0"},
    "node_modules/lodash": {"version": "4.17.11"}
  }
}
"""

packages = [(name, version) for name, version, _ in parse_package_lock(PACKAGE_LOCK)]
assert ("express", "4.16.0") in packages
assert ("lodash", "4.17.11") in packages
assert all(line >= 1 for _, _, line in parse_package_lock(PACKAGE_LOCK))

# A broken lockfile must not crash the parser.
assert list(parse_package_lock("not json")) == []

# Unknown files are ignored by the scanner.
assert scan_lockfile("{}", "something.txt") == []

print("LOCKFILE TESTS OK")

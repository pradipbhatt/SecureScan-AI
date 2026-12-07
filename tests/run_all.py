"""
Run every offline test in this folder.

Network tests (test_dependencies.py, test_repo_scan.py) are not included.

Usage:
    .venv/bin/python tests/run_all.py
"""

import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OFFLINE_TESTS = [
    "test_scanner_rules.py",
    "test_main_rules.py",
    "test_javascript_rules.py",
    "test_ai_errors.py",
    "test_app_smoke.py",
]

failed = []
for name in OFFLINE_TESTS:
    print(f"== {name}")
    result = subprocess.run([sys.executable, str(HERE / name)])
    if result.returncode != 0:
        failed.append(name)

if failed:
    print("FAILED:", ", ".join(failed))
    sys.exit(1)
print("ALL OFFLINE TESTS PASSED")

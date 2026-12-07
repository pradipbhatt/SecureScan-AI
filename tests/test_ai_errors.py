"""
The app must survive a missing SubQ key instead of crashing.

Run from the project root:
    .venv/bin/python tests/test_ai_errors.py
"""

import os
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from ai_explainer import explain_and_fix  # noqa: E402
from scanner import scan_code  # noqa: E402

code = """cursor.execute(f"SELECT * FROM users WHERE name = '{user}'")\n"""
finding = scan_code(code, "python")[0]

old_key = os.environ.get("SUBQ_API_KEY")
os.environ["SUBQ_API_KEY"] = ""
try:
    result = explain_and_fix(finding, code)
finally:
    if old_key is None:
        os.environ.pop("SUBQ_API_KEY", None)
    else:
        os.environ["SUBQ_API_KEY"] = old_key

assert result["error"], result
assert result["fixed_code"] == ""
assert result["confidence"] == "Low"
assert result["verdict"] == "unknown"

print("AI ERROR HANDLING TEST OK")

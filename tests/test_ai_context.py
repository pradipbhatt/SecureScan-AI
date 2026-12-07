"""
Context builder tests: related files are added for repo scans.

Run from the project root:
    .venv/bin/python tests/test_ai_context.py
"""

import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from ai_explainer import build_context  # noqa: E402

finding = {"file": "app.py", "code": "execute_query(user_input)\n"}

# Single file: the code comes back unchanged.
assert build_context(finding, {"app.py": "code here"}) == "code here"

# Repo: a related file that mentions the same helper is included,
# an unrelated file is not.
contents = {
    "app.py": "execute_query(user_input)",
    "db.py": "def execute_query(value): ...",
    "unrelated.py": "print('hello')",
}
context = build_context(finding, contents)
assert "# File: app.py" in context
assert "# Related file: db.py" in context
assert "unrelated.py" not in context

# The context is capped, so a big repo cannot explode the prompt.
big = {"app.py": "execute_query\n" + "x" * 15000, "db.py": "execute_query"}
assert len(build_context(finding, big)) <= 12000

print("AI CONTEXT TESTS OK")

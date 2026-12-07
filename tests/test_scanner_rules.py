"""
Rule tests for scanner.py. No network needed.

Run from the project root:
    .venv/bin/python tests/test_scanner_rules.py
"""

import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from scanner import scan_code  # noqa: E402


def findings_of(code, finding_type, ai_mode=False):
    """All findings of one type for a snippet."""
    return [
        finding
        for finding in scan_code(code, "python", ai_mode=ai_mode)
        if finding["type"] == finding_type
    ]


# High entropy secret: only flagged in AI-code mode.
random_looking = 'API_TOKEN = "x8Fk2mQ9pL4vN7rT1wZ6bC3dH5jS0aE2"\n'
assert not findings_of(random_looking, "high-entropy-secret")
assert findings_of(random_looking, "high-entropy-secret", ai_mode=True)

# Normal text is not a secret, even in AI mode.
normal_text = 'message = "hello hello hello hello hello"\n'
assert not findings_of(normal_text, "high-entropy-secret", ai_mode=True)

print("SECRETS SCAN TESTS OK")

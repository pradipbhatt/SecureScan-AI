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


# High entropy secret: now caught on every scan.
random_looking = 'API_TOKEN = "x8Fk2mQ9pL4vN7rT1wZ6bC3dH5jS0aE2"\n'
assert findings_of(random_looking, "high-entropy-secret")
assert findings_of(random_looking, "high-entropy-secret", ai_mode=True)

# AI-code mode lowers the threshold, so borderline strings are flagged there.
borderline = 'API_TOKEN = "aabbccdd11223344AABBCCDD"\n'
assert not findings_of(borderline, "high-entropy-secret")
assert findings_of(borderline, "high-entropy-secret", ai_mode=True)

# Normal text is not a secret, even in AI mode.
normal_text = 'message = "hello hello hello hello hello"\n'
assert not findings_of(normal_text, "high-entropy-secret", ai_mode=True)

# AI-code mode toggle: these stricter rules only fire when it is enabled.
ai_snippet = (
    "result = eval(user_input)\n"
    "app.run(debug=True)\n"
    "requests.get(url, verify=False)\n"
)
for finding_type in ("unsafe-eval", "debug-mode", "disabled-tls-check"):
    assert not findings_of(ai_snippet, finding_type), finding_type
    assert findings_of(ai_snippet, finding_type, ai_mode=True), finding_type

# Permissive CORS is another stricter rule for AI-generated code.
cors_snippet = 'CORS(app, allow_origins=["*"])\n'
assert not findings_of(cors_snippet, "permissive-cors")
assert findings_of(cors_snippet, "permissive-cors", ai_mode=True)

print("SECRETS SCAN TESTS OK")

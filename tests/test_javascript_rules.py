"""
JavaScript rule tests for scanner.py. No network needed.

Run from the project root:
    .venv/bin/python tests/test_javascript_rules.py
"""

import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from scanner import scan_code  # noqa: E402


def check(code, expected_type, expected_severity):
    """Assert that one snippet is flagged with the right type and severity."""
    findings = scan_code(code, "javascript")
    matches = [finding for finding in findings if finding["type"] == expected_type]
    assert matches, f"{expected_type} not found, got {[f['type'] for f in findings]}"
    assert matches[0]["severity"] == expected_severity, matches[0]


# XSS through innerHTML.
check("element.innerHTML = userInput;\n", "xss", "High")

# SQL injection through a template string.
check("db.query(`SELECT * FROM users WHERE id = ${id}`);\n", "sql-injection", "High")

# Weak crypto.
check('crypto.createHash("md5").update(password);\n', "weak-crypto", "Medium")

# Command injection.
check("child_process.exec(`ping ${host}`);\n", "command-injection", "High")

# Path traversal from a request parameter.
check('fs.readFileSync(req.query.file, "utf8");\n', "path-traversal", "High")

# Insecure deserialization.
check("const obj = unserialize(raw);\n", "insecure-deserialization", "High")

# Hardcoded secret.
check('const password = "admin123";\n', "hardcoded-secret", "High")

# Missing auth on an Express route.
check(
    'app.get("/admin", (req, res) => { res.send("secret"); });\n',
    "missing-auth",
    "Medium",
)

print("JAVASCRIPT RULE TESTS OK")

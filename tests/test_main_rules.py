"""
One test per main scanner rule, built up rule by rule.

Run from the project root:
    .venv/bin/python tests/test_main_rules.py
"""

import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from scanner import scan_code  # noqa: E402


def check(code, expected_type, expected_severity):
    """Assert that one snippet is flagged with the right type and severity."""
    findings = scan_code(code, "python")
    matches = [finding for finding in findings if finding["type"] == expected_type]
    assert matches, f"{expected_type} not found, got {[f['type'] for f in findings]}"
    assert matches[0]["severity"] == expected_severity, matches[0]


# 1. SQL injection: an f-string is pasted into the query.
check(
    """cursor.execute(f"SELECT * FROM users WHERE name = '{user}'")\n""",
    "sql-injection",
    "High",
)

# 2. XSS: a template is built from untrusted text.
check(
    """return render_template_string(page)\n""",
    "xss",
    "High",
)

# 3. Hardcoded secret: a password written in the source.
check(
    """password = "admin123"\n""",
    "hardcoded-secret",
    "High",
)

# 4. Weak crypto: MD5 is broken for security use.
check(
    """digest = hashlib.md5(password.encode()).hexdigest()\n""",
    "weak-crypto",
    "Medium",
)

# 5. Command injection: user input reaches the shell.
check(
    """os.system(f"ping -c 1 {host}")\n""",
    "command-injection",
    "High",
)

# 6. Path traversal: a file path comes from the user.
check(
    """open(request.args.get("path"))\n""",
    "path-traversal",
    "High",
)

# 7. Insecure deserialization: pickle can run arbitrary code.
check(
    """data = pickle.loads(raw_data)\n""",
    "insecure-deserialization",
    "High",
)

# 8. Missing auth: a route without any login check.
check(
    """@app.route("/admin")\ndef admin():\n    return "secret"\n""",
    "missing-auth",
    "Medium",
)

# A route protected by login_required is not flagged...
safe_route = '@app.route("/admin")\n@login_required\ndef admin():\n    return "secret"\n'
assert not [f for f in scan_code(safe_route, "python") if f["type"] == "missing-auth"]

# ...and public health checks are skipped too.
health_route = '@app.route("/ping")\ndef ping():\n    return "ok"\n'
assert not [f for f in scan_code(health_route, "python") if f["type"] == "missing-auth"]

print("MAIN RULE TESTS OK")

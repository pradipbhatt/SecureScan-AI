"""
Dependency scan test. Needs network access to the OSV API.

Run from the project root:
    .venv/bin/python tests/test_dependencies.py
"""

import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from scanner import scan_dependencies  # noqa: E402

# Old pinned versions with known CVEs.
requirements = "flask==0.12.0\nrequests==2.19.0\nunpinned-package\n"
findings = scan_dependencies(requirements)
print("dependency findings:", len(findings))
assert findings
assert all(finding["type"] == "vulnerable-dependency" for finding in findings)
assert {finding["line"] for finding in findings} == {1, 2}
assert any("flask" in finding["title"].lower() for finding in findings)
assert any("requests" in finding["title"].lower() for finding in findings)

# Nothing pinned means nothing to check.
assert scan_dependencies("streamlit\n# just a comment\n") == []

# Ranges, extras and junk lines are skipped, not crashed on.
assert scan_dependencies("# comment\n\nflask>=2.0\nrequests[socks]\nnot a requirement\n") == []
findings = scan_dependencies("not a requirement\nflask==0.12.0\n")
assert findings and all(finding["line"] == 2 for finding in findings)

print("DEPENDENCY SCAN TESTS OK")

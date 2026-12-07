"""
End-to-end test of the GitHub repo URL scan through the Streamlit UI.

Needs network access (it clones a public repo), so it is not part of the
offline unit tests. Run from the project root:
    .venv/bin/python tests/test_repo_scan.py
"""

import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from streamlit.testing.v1 import AppTest  # noqa: E402

REPO_URL = "https://github.com/we45/Vulnerable-Flask-App"

at = AppTest.from_file(str(PROJECT / "app.py"), default_timeout=180)
at.run()
assert not at.exception, at.exception

at.radio[0].set_value("GitHub repo URL").run()
at.text_input[0].set_value(REPO_URL)
at.button[0].click().run()
assert not at.exception, at.exception

findings = at.session_state["findings"]
contents = at.session_state["file_contents"]
print("files scanned:", len(contents))
print("findings:", None if findings is None else len(findings))
assert findings, "repo scan returned no findings"
assert len(contents) >= 1, "expected at least one scanned file"
print("REPO SCAN TEST OK")

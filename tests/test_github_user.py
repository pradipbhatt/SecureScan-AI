"""
GitHub username lookup test: typing a username lists the public repos.

Needs network access. Run from the project root:
    .venv/bin/python tests/test_github_user.py
"""

import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from streamlit.testing.v1 import AppTest  # noqa: E402

at = AppTest.from_file(str(PROJECT / "app.py"), default_timeout=60)
at.run()
assert not at.exception, at.exception

at.radio[0].set_value("GitHub").run()
at.text_input[0].set_value("octocat").run()
assert not at.exception, at.exception

labels = [box.label for box in at.selectbox]
print("selectboxes:", labels)
assert any("Public repos of octocat" in label for label in labels)
print("GITHUB USER LOOKUP TEST OK")

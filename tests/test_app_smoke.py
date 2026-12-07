"""
Headless smoke test for the SecureScan AI app.

Run from the project root:
    .venv/bin/python tests/test_app_smoke.py
"""

import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from streamlit.testing.v1 import AppTest  # noqa: E402

CODE = (PROJECT / "test_vulnerable.py").read_text()

# 1. The app starts without an exception.
at = AppTest.from_file(str(PROJECT / "app.py"), default_timeout=60)
at.run()
assert not at.exception, at.exception

# 2. Switch to pasted code, paste the vulnerable file and click Scan.
at.radio[0].set_value("Paste code").run()
assert not at.exception, at.exception
at.text_area[0].set_value(CODE)
at.button[0].click().run()
assert not at.exception, at.exception

findings = at.session_state["findings"]
print("findings found:", len(findings))
assert len(findings) >= 4, "expected at least 4 findings"

# 3. The results tab should show the four metrics and the download button.
print("metrics:", [(m.label, m.value) for m in at.metric])
assert len(at.metric) == 4
assert len(at.get("download_button")) == 1

# 4. AI-code mode adds the stricter rules.
at.checkbox[0].check().run()
at.button[0].click().run()
assert not at.exception, at.exception
ai_findings = at.session_state["findings"]
print("findings in AI mode:", len(ai_findings))
assert len(ai_findings) >= len(findings)

print("APP SMOKE TEST OK")

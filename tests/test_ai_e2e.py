"""
End-to-end test: click the AI button in the app and check the SubQ answer.

Needs network and SUBQ_API_KEY. Run from the project root:
    .venv/bin/python tests/test_ai_e2e.py
"""

import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from streamlit.testing.v1 import AppTest  # noqa: E402

# Two findings, so this exercises the parallel AI path too.
SNIPPET = (
    'import os\n'
    'host = input("host: ")\n'
    'os.system(f"ping -c 1 {host}")\n'
    'password = "admin123"\n'
)

at = AppTest.from_file(str(PROJECT / "app.py"), default_timeout=120)
at.run()

# Paste the snippet and scan it.
at.radio[0].set_value("Paste code").run()
at.text_area[0].set_value(SNIPPET)
at.button[0].click().run()
assert not at.exception, at.exception

# Click the AI button.
ai_buttons = [button for button in at.button if "AI" in button.label]
assert ai_buttons, [button.label for button in at.button]
ai_buttons[0].click().run(timeout=180)
assert not at.exception, at.exception

results = at.session_state["ai_results"]
print("AI results:", len(results))
assert len(results) == 2
for index in range(2):
    answer = results[index]
    print(index, "verdict:", answer["verdict"], "| confidence:", answer["confidence"])
    assert answer["error"] is None, answer["error"]
    assert answer["explanation"]
    assert answer["fixed_code"]

print("AI E2E TEST OK")

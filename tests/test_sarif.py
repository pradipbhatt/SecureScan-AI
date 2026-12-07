"""
SARIF export tests.

Run from the project root:
    .venv/bin/python tests/test_sarif.py
"""

import json
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from scanner import build_sarif, scan_code  # noqa: E402

findings = scan_code((PROJECT / "test_vulnerable.py").read_text(), "python")
for finding in findings:  # the app always attaches the file name
    finding["file"] = "test_vulnerable.py"
sarif = json.loads(build_sarif(findings))
assert sarif["version"] == "2.1.0"

run = sarif["runs"][0]
assert run["tool"]["driver"]["name"] == "SecureScan AI"
assert len(run["results"]) == len(findings)

# Severity maps to the SARIF level.
levels = {result["ruleId"]: result["level"] for result in run["results"]}
assert levels["sql-injection"] == "error"
assert levels["weak-crypto"] == "warning"

# Every result points at a file and a line.
for result in run["results"]:
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"]
    assert location["region"]["startLine"] >= 1

# Rules are deduplicated.
rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
assert len(rule_ids) == len(set(rule_ids))
assert "sql-injection" in rule_ids

# An AI explanation becomes the message.
ai_results = {0: {"explanation": "AI text here", "confidence": "High"}}
sarif_ai = json.loads(build_sarif(findings[:1], ai_results))
assert "AI text here" in sarif_ai["runs"][0]["results"][0]["message"]["text"]

print("SARIF TESTS OK")

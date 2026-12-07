# 🛡️ SecureScan AI

An AI code security scanner built with **Python + Streamlit**. Upload or paste
Python / JavaScript code, and get:

- the vulnerabilities that were found,
- an explanation in simple words,
- a fixed version of the code,
- and an overall security score out of 100.

The scan itself is rule based (fast, no API needed). Then an LLM explains and
fixes every finding through the SubQ API.

## What it finds

| Check | Severity | Example |
|---|---|---|
| SQL Injection | High | `cursor.execute(f"SELECT * FROM users WHERE name = '{user}'")` |
| Cross-Site Scripting (XSS) | High | `element.innerHTML = userInput` |
| Hardcoded Password / API Key | High | `DB_PASSWORD = "admin123"` |
| Weak Cryptography | Medium | `hashlib.md5(password)` |
| Command Injection | High | `os.system("ping " + host)` |
| Path Traversal | High | `send_file(os.path.join(base, request.args["file"]))` |
| Insecure Deserialization | High | `pickle.loads(user_data)` |
| Missing Authentication | Medium | a route without a login check |

## Project structure

```
SecureScan-AI/
├── app.py                  # Streamlit UI (upload, results, fixes)
├── scanner.py              # rule based scanner (regex rules)
├── ai_explainer.py         # SubQ LLM: explanation + fixed code
├── test_vulnerable.py      # intentionally insecure test file
├── requirements.txt
├── README.md
└── .streamlit/config.toml  # dark theme
```

## Setup

Requires **Python 3.11+**.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Set the API key

Get a SubQ API key and put it in the environment variable `SUBQ_API_KEY`.

```bash
export SUBQ_API_KEY="your-key-here"
```

Or create a `.env` file in the project folder:

```
SUBQ_API_KEY=your-key-here
```

The app talks to `https://api.subq.ai/v1` using the model
`subq-savant-latest`. Without a key the scan still works, but the AI
explanations and fixes are skipped.

## Run

```bash
streamlit run app.py
```

## How it works

1. **Upload page** – upload a `.py` / `.js` file or paste code, pick the
   language, and press **Scan code**.
2. **Results page** – score out of 100, High / Medium / Low counters, and a
   card per finding with severity colour, line number, the code, why it is
   dangerous and a simple explanation. **Download Report** saves everything
   as a `.txt` file.
3. **Fixes page** – original code and fixed code side by side. Use the copy
   icon on the code block to copy the fix.

## Scoring

The score starts at 100 and loses points per finding:

| Severity | Points removed |
|---|---|
| High | 15 |
| Medium | 7 |
| Low | 3 |

The score never goes below 0. A clean file scores 100.

## 2-minute demo

1. Run `streamlit run app.py` and open http://localhost:8501.
2. Upload `test_vulnerable.py` and press **Scan code**.
3. Show the score, the High / Medium / Low counts, and click a finding card –
   point out the coloured badge, line number and plain-English explanation.
4. Press **Download Report** to show the text report.
5. Press **View fixes**, show the original vs fixed SQL query side by side and
   copy the fixed version.
6. Press **New scan** and paste a clean file – the score is 100.

## Testing the scanner

`test_vulnerable.py` is intentionally insecure – **never run it**, it is only
test data for the scanner. It contains 7+ planted problems (SQL injection with
an f-string, hardcoded password `admin123`, `os.system` with user input, weak
MD5 hashing, `pickle.loads`, path traversal, missing auth). The scanner finds
**10 findings** in it, well above the required minimum of 4.

Quick check without the UI:

```bash
python - <<'PY'
from scanner import scan_code, calculate_score

code = open("test_vulnerable.py").read()
findings = scan_code(code, "python")
print(len(findings), "findings, score", calculate_score(findings))
for f in findings:
    print(f["severity"], f["line"], f["title"])
PY
```

## Limitations

- The rules are regex heuristics, so they can produce false positives and miss
  cleverly written bugs. Always review the findings.
- AI fixes are suggestions – read them before using them.
- Nothing is stored: findings live in memory only, and there is no database.

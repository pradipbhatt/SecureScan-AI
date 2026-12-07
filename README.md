# SecureScan AI

An AI code security scanner, built for AI-generated code.

Upload Python or JavaScript code, or paste a GitHub repo URL, and SecureScan AI finds security vulnerabilities, explains them in simple words, gives a fixed version of the code, and gives an overall security score out of 100.

## Why this is different

Most scanners are built for human-written code. AI coding tools now generate 30 to 70 percent of code, and AI-generated code has vulnerabilities at higher rates than human-written code.

SecureScan AI is built for that gap:
- Scans AI-generated code, from Claude, OpenCode, Cursor, and others, with a special AI-code mode
- Scans a whole repo at once, using SubQ Savant with 4,000,000 tokens context, and traces a vulnerability across files
- Code, secrets, and dependencies in one scan, not just code
- AI false positive triage, with a confidence score, not just severity
- Mentor mode, explain like a teacher, with before and after code, and why an attacker would use it
- GitHub repo URL scan, paste a URL, it clones and scans the whole repo
- Free and self-hosted, no $29 to $59 per developer per month like Snyk, Semgrep, or CodeQL

## Comparison: what exists, and where they stop

| Feature | Snyk Code | Semgrep | CodeQL | GameChanger / VexilGuard (student) | SecureScan AI (ours) |
| --- | --- | --- | --- | --- | --- |
| Price | $59/dev/mo | $40/dev/mo | $29/dev/mo | Free | Free |
| AI-generated code focus | Limited | No | No | No | Yes, special AI-code mode |
| Whole repo, cross-file trace | Yes, in IDE | No, pattern only | Yes, slow, 10-60 min | No, one file | Yes, fast, 4M context |
| Code + secrets + dependencies in one scan | Yes | Limited | No | Code only, or secrets only | Yes, all three |
| AI false positive triage + confidence | Yes | AI triage, paid | No | No, severity only | Yes, free, with confidence |
| Mentor explanation, simple words | Fix only | No | No | Yes, basic | Yes, teacher mode, with attacker story |
| GitHub URL scan | Yes | No | Yes | No | Yes |
| Free self-hosted | No | Limited | Public repos only | Yes | Yes |

Sources: Snyk 92/100, Semgrep 87/100, CodeQL 84/100 on AI-generated code, in 2025-2026 benchmarks. Student projects use Bandit + GPT + Streamlit, one file, Python only.

## Plan: how we make this better and unique, step by step

### Phase 1, Core scanner, commits 1-15, today
- Build scanner.py with 8 regex rules, one commit per rule, with a test for each rule.
- Use SubQ AI triage as a second check, not as the only check, so we catch what regex misses (Bandit is not used, to keep the stack to Streamlit, OpenAI and python-dotenv).
- Result: a fast, free scanner that works offline, even without the AI.

### Phase 2, AI triage and fix, commits 16-25, today
- Call SubQ Savant, model subq-savant-latest, base URL https://api.subq.ai/v1, with the vulnerable snippet plus surrounding code.
- AI must do three things, in one call: 1) say if this is a real vulnerability or a false positive, with confidence, 2) explain it in simple words, 3) give fixed code.
- If AI confidence is Low, mark the finding as "Needs review", do not hide it, do not trust it blindly.
- Result: fewer false alarms than Bandit alone, and a fix that actually works.

### Phase 3, Whole repo and AI-code mode, commits 26-35, today and tomorrow
- Add GitHub URL input, clone to a temp folder, scan all .py and .js files, not just one file.
- Use the 4M context to send the whole call chain at once, for example user input, through a helper function, into a SQL query, so we can trace taint across files, like CodeQL, but in seconds, not 10 to 60 minutes.
- Add AI-code mode: a toggle, "This code was written by AI", which turns on stricter rules for common AI mistakes, like hardcoded secrets, insecure defaults, and missing validation.
- Add secrets scan, with high-entropy string check, and dependency scan for requirements.txt, poetry.lock and package-lock.json, checked against the OSV database.
- Result: one report that covers code, secrets, and dependencies, for a whole repo.

### Phase 4, Mentor mode and report, commits 36-40, today
- Mentor mode: for each finding, add a short story, "What would an attacker do here?", a before and after code block, and a 2-line quiz, "How would you fix this next time?"
- Report: download as a text file, with overall score, counts by severity, and all findings, so a student, a professor, or a client can read it without opening the app. The Results page also has a Download SARIF button: SARIF 2.1.0 is the JSON format used by GitHub code scanning, CI tools and IDEs.
- Demo: test_vulnerable.py must find at least 4 out of 5, with correct severity and confidence.

### What makes us unique, in one paragraph
No other free student scanner does all of these together: AI-generated code focus, whole repo trace with 4M context, code plus secrets plus dependencies in one scan, AI false positive triage with confidence, and mentor mode in simple words. Snyk, Semgrep, and CodeQL do parts of this, but they cost $29 to $59 per developer per month, and they are built for teams, not for a student learning security. GameChanger and VexilGuard do the basic Bandit plus GPT version, one file, Python only, no repo scan, no confidence, no mentor mode. Ours is the free, student-first version of the paid tools, built for AI code, with a teacher built in.

## Objectives

1. Find at least these 8 vulnerabilities: SQL injection, XSS, hardcoded passwords and API keys, weak crypto, command injection, path traversal, insecure deserialization, missing authentication check.
2. For each finding, show severity High, Medium, or Low, confidence High, Medium, or Low, line number, and a short reason why it is dangerous.
3. Explain each vulnerability in simple words, for a student, not just an expert.
4. Give a fixed version of the code for each finding, that can be copied.
5. Give an overall security score out of 100 for the whole file or repo.
6. Let the user download a report as a text file.

## How it works

- Page 1, upload: upload a .py or .js file, or paste code in a text box, or enter a GitHub repo URL (or a username, to pick from that person's public repos), then click Scan.
- Page 2, results: show a list of findings, with severity colour, red for High, orange for Medium, yellow for Low, line number, confidence, and explanation.
- Page 3, fix: for each finding, show the original code and the fixed code, side by side, with a Copy button.
- Top of results: show overall score, number of High, Medium, Low findings, and a Download Report button.

## Tech stack, use only these

- Python 3.11, Streamlit for the frontend
- Rule based scan first, using regex patterns for the 8 vulnerabilities, in a file called scanner.py
- Then use an LLM, via OpenAI compatible API, base URL https://api.subq.ai/v1, model subq-savant-latest, API key from environment variable SUBQ_API_KEY, to explain, triage false positives, and fix each finding, in a file called ai_explainer.py
- No database for now, keep it simple, store findings in memory only
- Keep the code simple and readable, with comments, for a BE Computer Engineering graduate

## Files to create

- app.py, the main Streamlit app, upload, scan button, results page
- scanner.py, the rule based scanner, with a function scan_code(code, language) that returns a list of findings, each with type, severity, line, code snippet
- ai_explainer.py, a function explain_and_fix(finding, code) that calls the LLM and returns explanation, confidence, and fixed code
- test_vulnerable.py, a test file with at least 5 known vulnerabilities, including SQL injection with f-string, hardcoded password "admin123", and os.system with user input
- requirements.txt, with streamlit, openai, python-dotenv
- README.md, this file

## How to run

```bash
pip install -r requirements.txt

# Load the SubQ key into your shell (or put it in a .env file instead,
# app.py reads .env automatically and it is gitignored).
source ~/.config/subq/env

streamlit run app.py
```

Open http://localhost:8501 in your browser.

## Test

The app must find at least 4 out of 5 vulnerabilities in test_vulnerable.py, with correct severity.

## Rules for building

- Do not use any paid API, only the SubQ API key from SUBQ_API_KEY
- Do not make the UI complicated, keep it clean, dark theme, main focus is the results, not the sidebar
- Write simple, genuine code, with comments, no extra features I did not ask for
- After building, tell me the exact command to run it, and test it with test_vulnerable.py

## Today's target: 40 commits

Break the build into small, clear commits, 40 in total for today, for example:
- 1 to 5: project setup, README, requirements, app skeleton, test file
- 6 to 15: scanner.py, one commit per vulnerability rule, plus tests
- 16 to 25: ai_explainer.py, LLM call, explanation, fix, confidence, error handling
- 26 to 35: app.py UI, upload, paste code, GitHub URL, results page, fix view, score, report download
- 36 to 40: README update, demo, bug fixes, final test, GitHub push

Each commit must be small, with a clear message, for example: `feat: add SQL injection rule to scanner.py`

## Demo, 2 minutes

1. Start the app: `streamlit run app.py`
2. Open http://localhost:8501, choose "Paste code", paste `test_vulnerable.py`, click Scan.
3. Results: 10 findings (6 High, 4 Medium), score 0/100. The `/ping` health check is not flagged.
4. Fixes tab: click "Explain & fix all findings with AI" to get an explanation, attacker story, quiz and fixed code for each finding.
5. Download the report as a text file from the Results tab.

## Limitations

- Regex rules are fast but shallow: they find patterns, not real data flow. Cross-file tracing gives the LLM related context, it is not a full static analysis engine.
- Missing-auth is a heuristic (route plus nearby auth hints), so it is Low confidence and shows as "Needs review" after AI triage.
- Dependency scan checks pinned `requirements.txt` lines plus `poetry.lock` and `package-lock.json` against OSV, and needs network access. At most 50 packages per file are checked.
- The secrets entropy check runs on every scan, but AI-code mode lowers its threshold, so it is more aggressive there.
- The AI can be wrong: verdicts and fixes are suggestions, read them before copying.
- Python and JavaScript only, no database, findings are kept in memory for the session.

# Guide for OpenCode - Read this first if you find any issues

Read README.md first. It has the full idea, objectives, comparison, and Phase 1 to 4 plan. This file lists issues found on 2026-12-07, with the fix, referencing README.

## Issue 1 - False positives, missing-auth
- Scanner flags @app.route("/ping"), "/user", "/file" all as Missing Authentication, Medium, Low confidence.
- /ping is a health check, it should NOT need auth.
- Fix, per README Phase 2: use AI triage. If confidence is Low, mark as "Needs review", do not hide it, do not trust it blindly. Skip routes named ping, health, status, or lower them to Low confidence.
- File: scanner.py, function scan_code

## Issue 2 - Git email wrong, contributions will not count
- DO NOT fix this in code. This is for Pradip, not for OpenCode.
- Commits are authored as bhattsammar04@qmail.com, which is a typo for gmail.com, and not linked to GitHub.
- Pradip must confirm the correct email, then run: git config --global user.email "correct-email@gmail.com"
- Do not rewrite git history to fix old commits.

## Issue 3 - No .env file, SUBQ_API_KEY may not be found
- ai_explainer.py reads SUBQ_API_KEY from the environment. There is no .env file in the project folder.
- Fix: do NOT hardcode the key, do NOT commit .env, .gitignore already covers .env.
- In README, How to run section, tell the user to run: source ~/.config/subq/env before: streamlit run app.py
- Or, in app.py, load dotenv at startup, so a .env file in the project folder is read automatically, if it exists.

## Issue 4 - Scanner test, 9 findings, check them
- Run: .venv/bin/python -c "from scanner import scan_code; print(len(scan_code(open('test_vulnerable.py').read(), 'python')))"
- Expected: at least 4 out of 5 known vulnerabilities, with correct severity.
- Current: 9 findings, including SQL injection High, hardcoded secret High, command injection High, weak crypto, insecure deserialization, path traversal, plus 3 missing-auth.
- If you add a rule, add a test for it, one commit per rule, per README, Today's target: 40 commits.

## Rules
- Read README.md, follow Phase 1 to 4, do not add extra features not in README.
- Keep code simple, with comments, for a BE Computer Engineering graduate.
- Commit after each small step, with a clear message, for example: feat: add SQL injection rule to scanner.py
- Do not commit .env, .venv, __pycache__, or any API key.

## Issue 5 - XSS rule exists but is never tested (found 2026-12-07 19:50)
- scanner.py has an "xss" rule (line 63), but test_vulnerable.py has no XSS case and there is no JavaScript test file.
- README, Phase 1: one commit per rule, with a test for each rule. README Objectives: find at least 8 vulnerabilities including XSS.
- Fix: add an XSS snippet to test_vulnerable.py (for example Flask returning unescaped user input) and a small JavaScript test file, one commit each. Scanner must still find at least 4 out of 5 known Python vulnerabilities.

## Issue 6 - Phases 2 to 4 code exists but is not verified in the running app (found 2026-12-07 19:50)
- AI triage (app.py line 417 calls explain_and_fix), dependency scan (app.py line 232, scanner.py line 468), AI-code mode toggle (app.py line 323), mentor mode attacker story and quiz (app.py lines 465-468), GitHub clone (app.py lines 196-227), report download (app.py lines 373-375) all exist and are wired in.
- But there is no evidence any of this was tested in the running Streamlit app.
- Fix, per README Phase 4 Demo: run streamlit run app.py, open http://localhost:8501, test upload, paste code, GitHub URL scan, AI triage with the real SubQ key, and report download. Fix any UI bug found, one commit per fix. Do not count a feature done until it is seen working in the app.

## Issue 7 - Commit count is behind the features, 17 out of 40 (found 2026-12-07 19:50)
- Features for Phases 1 to 3 are mostly built, but only 17 commits exist. 23 left to reach 40.
- Fix: split the remaining verification and fixes into small commits, one per step, per README Todays target: 40 commits. Do not pad with empty commits. Push after every 3 commits.

## Update - Issue 2 is fixed (2026-12-07 19:50)
- Commits are now authored as pradip01bhatt@gmail.com, which is the correct email. No further action on Issue 2.

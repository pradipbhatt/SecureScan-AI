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

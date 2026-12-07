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

## Issue 8 - Bandit second check from README Phase 1 is not wired in (found 2026-12-07 20:20)
- README Phase 1 says: use Bandit as a second check, not as the only check, so we catch what regex misses.
- No Bandit import or call in scanner.py, app.py, or requirements.txt; only README mentions it. The 8 regex rules plus SubQ AI triage are doing the second-check role instead.
- Fix (optional, post-target, do not reopen the 40-commit count for this): either add Bandit as an optional second pass in scanner.py and list bandit in requirements.txt, one commit, with a test; or update README Phase 1 to say AI triage is the second check instead of Bandit. Do not add it silently without updating README.
- Status: not blocking. Target of 40 commits reached, all offline tests pass, demo numbers match README.

## Update - Target complete (2026-12-07 20:20)
- 40/40 commits, latest ed31453 test: add runner for the offline test suite, pushed to origin/main (0 ahead, 0 behind), working tree clean.
- Scanner test: 8 findings (5 High, 3 Medium), security score 4/100, /ping health check correctly not flagged as missing-auth. tests/run_all.py: ALL OFFLINE TESTS PASSED. Compile OK.
- No further checks requested; do not add features beyond README.

## Note - this guide file itself is uncommitted (found 2026-12-07 21:52)
- The "Target complete" update above says "working tree clean", but OPENCODE_GUIDE.md has uncommitted changes (Issue 8 plus the target-complete update).
- Fix: commit this file, for example: git add OPENCODE_GUIDE.md && git commit -m "docs: record Issue 8 and target complete in guide" && git push, so origin/main matches the local tree.

## Update - Target exceeded, pushed, Issue 5 fixed (2026-12-07 22:22)
- 46/40 commits, latest 0719c16 test: add XSS case to the vulnerable sample. Local main is in sync with origin/main, working tree clean.
- Issue 5 fixed: test_vulnerable.py now has an XSS case (line 63, /hello route returns unescaped user input). Scanner finds 10 findings, 6 High, 4 Medium. /ping (line 35) is correctly NOT flagged as missing-auth; the 3 missing-auth flags are /user, /file, /hello, all Low confidence.
- Compile OK. Scanner test passes (10 findings, above the 4-out-of-5 minimum).

## Issue 9 - README Demo numbers are stale after the XSS case was added (found 2026-12-07 22:22)
- README Demo says: 8 findings (5 High, 3 Medium), score 4/100. Scanner now finds 10 findings (6 High, 4 Medium) because the XSS case was added.
- Fix, per README Phase 4 Demo: re-run the demo in the app, confirm the new finding counts and the new security score, then update the Demo numbers in README.md to match. One commit for the README fix. Do not change the scanner to match the old numbers.
- Status: not blocking. Target of 40 commits already exceeded and pushed.

## Update - Issue 9 fixed, target now 55/40 (2026-12-07 22:50)
- Issue 9 fixed by commit a0c2a2d docs: update demo numbers after the XSS sample. README Demo now says 10 findings (6 High, 4 Medium), score 0/100, and the app smoke test confirms exactly that: Security score 0/100, High 6, Medium 4, Low 0.
- 55/40 commits, latest 10a6591 test: cover SARIF export, pushed to origin/main (0 ahead, 0 behind), working tree clean.
- Compile OK. Scanner test: 10 findings. tests/run_all.py: ALL OFFLINE TESTS PASSED.

## Issue 10 - SARIF export and GitHub user repo listing are not in README (found 2026-12-07 22:50)
- SARIF 2.1.0 export exists and is tested: scanner.py build_sarif, app.py lines 473-486 ("Download SARIF (.sarif)" button), tests/test_sarif.py, commits 78ff53c, eace11a, 10a6591.
- GitHub user repo listing also exists: commit 0133c95 feat(app): list a GitHub user public repos to pick one for scanning, tests/test_github_user.py.
- README Phase 4 Report says only "download as a text file", and the GitHub section says only "paste a GitHub repo URL". Neither new feature is documented.
- Fix, per README Rules ("do not add extra features not in README"): add one short paragraph to README.md documenting the SARIF download (what SARIF is, where the button is) and the repo picker, one commit. Do not remove the features, they are tested and working. Do not reopen the 40-commit target for this.
- Status: not blocking. Target of 40 commits already exceeded and pushed.

## Update - Target now 60/40, Issue 10 still open (checked 2026-12-07 23:22)
- 60/40 commits, latest 9042d6a docs: update README limitations for lockfiles and secrets, pushed to origin/main (0 ahead, 0 behind), working tree clean.
- New since 55/40: lockfile scanning (commits 8a89621, e4d1797, 979881a, scan poetry.lock and package-lock.json against OSV) and secrets threshold work. README Limitations now documents lockfiles (line 144) and the secrets threshold.
- Compile OK. Scanner test: 10 findings. tests/run_all.py: ALL OFFLINE TESTS PASSED. App smoke test matches README Demo exactly: score 0/100, High 6, Medium 4, Low 0.
- Issue 10 still open (not blocking): grep of README.md finds no mention of SARIF, and no mention of the GitHub user repo picker. Fix, per README Rules: add one short paragraph to README.md documenting the SARIF download and the repo picker, one commit. Do not reopen the 40-commit target for this.
- Small follow-up: lockfile scanning is documented only in README Limitations, not in the Phase 3 dependency-scan description. Mention lockfiles there when Issue 10 is fixed, same commit is fine.
- Target is complete: 60/40, app tested and pushed to https://github.com/pradipbhatt/SecureScan-AI. No further checks requested.

## Update - Issue 10 fixed, target now 66/40 (checked 2026-12-08 00:20)
- Issue 10 fixed by commit 03569af docs: document SARIF export, repo picker and lockfile scanning. README now documents SARIF (Phase 4 Report, line 57) and the GitHub user repo picker (How it works, line 74). Phase 3 already names poetry.lock and package-lock.json in the dependency-scan line, so the lockfile follow-up is covered too.
- 66/40 commits, latest 03569af, pushed to origin/main (0 ahead, 0 behind), working tree clean.
- New since 60/40: perf(scanner) precompile rule regexes once at import, perf(ai) cache the SubQ client and run explain calls in parallel, fix(app) keep dependency findings when a repo has no Python or JavaScript files, fix(app) stop git clone from treating the repo URL as an option.
- Compile OK. Scanner test: 10 findings. tests/run_all.py: ALL OFFLINE TESTS PASSED. App smoke test still matches README Demo: score 0/100, High 6, Medium 4, Low 0.
- No new issues found in this check. Target is complete: 66/40, app tested and pushed to https://github.com/pradipbhatt/SecureScan-AI. No further checks requested.

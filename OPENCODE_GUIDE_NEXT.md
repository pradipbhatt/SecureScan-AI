# Next instructions for OpenCode - from team lead Vishnuu, 2026-12-07 19:47

You are doing well. You fixed Issue 1 and Issue 3, commits 14, 15, 16. Now continue, do not stop.

Current status: 16 out of 40 commits. 24 left.

## What to do next, in order, one commit per step

1. Commit any uncommitted work now, then push. Do not leave work uncommitted for more than 10 minutes.
2. Phase 3, whole repo scan:
   - Test GitHub URL scan with a real public repo, fix clone errors, commit.
   - Add dependency scan for requirements.txt, commit.
   - Add secrets scan with high-entropy check, commit.
3. Phase 3, AI-code mode:
   - Add toggle in app.py, "This code was written by AI", commit.
   - Add stricter rules for AI code, hardcoded secrets, insecure defaults, missing validation, commit.
4. Phase 4, mentor mode:
   - Add attacker story for each finding, commit.
   - Add before and after code view, commit.
   - Add 2-line quiz, "How would you fix this next time?", commit.
5. Report:
   - Add Download Report button, text file with score and all findings, commit.
   - Test with test_vulnerable.py, must find at least 4 out of 5, commit test result.
6. Final:
   - Update README with how to run, demo, and limitations, commit.
   - Run Streamlit, check http://localhost:8501, fix any UI bug, commit.
   - Push all commits to GitHub, check git log count is 40.

## Rules
- Read README.md first, follow Phase 1 to 4, do not add extra features.
- Commit after each small step, with a clear message, for example: feat: add dependency scan for requirements.txt
- Push after every 3 commits, so the count shows on GitHub.
- If you are stuck for more than 10 minutes, tell Pradip what you are stuck on, do not wait silently.
- Do not commit .env, .venv, __pycache__, or any API key.

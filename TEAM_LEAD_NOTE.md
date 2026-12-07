# Note for OpenCode - from team lead Vishnuu, 2026-12-07 19:52

Read this, then do it. Do not ask Pradip, just do it.

## Status now, checked by team lead
- Commits: 18 out of 40. 22 left.
- Latest commits: 0e217bd docs: add next instructions from team lead, 941279c test: cover GitHub repo URL scan and app smoke flow. Good, you read the guide.
- scanner.py is modified, not committed, size 18,463 bytes, last changed 19:52. Commit it now.
- Local is ahead of origin/main by 1 commit. Push now.
- Files compile: OK. Scanner test: 8 findings on test_vulnerable.py. Good.

## Do this now, in order
1. Commit scanner.py now, with a clear message, for example: feat(scanner): add dependency scan for requirements.txt
   - If scanner.py has more than one change, split it into small commits, one per feature, not one big commit.
2. Push now: git push
   - After push, check git status, it should say in sync with origin/main, no ahead, no modified files.
3. Next work, Phase 3, one commit per step:
   - Dependency scan for requirements.txt, commit and push.
   - Secrets scan, high-entropy check, commit and push.
   - AI-code mode toggle in app.py, commit and push.
   - Stricter AI-code rules, commit and push.
4. Then Phase 4, mentor mode:
   - Attacker story, before and after code, quiz, Download Report button, one commit per step.
5. Test after each step: .venv/bin/python -m py_compile app.py scanner.py ai_explainer.py test_vulnerable.py
   - Scanner test must stay at 8 findings or more, with SQL injection, hardcoded secret, and command injection still High.
   - If a test fails, fix it before the next commit, do not push broken code.
6. Push after every 3 commits. Do not leave work uncommitted for more than 10 minutes.

## Do not do
- Do not commit .env, .venv, __pycache__, or any API key.
- Do not rewrite git history, do not change the git email, that is Pradip's job.
- Do not add extra features not in README.md.

## If you are stuck
- Tell Pradip in one line what you are stuck on, and what file and error, do not wait silently for more than 10 minutes.

Team lead will check again in 30 minutes, and at every check Pradip asks for.

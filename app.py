"""
app.py
------
SecureScan AI - a small Streamlit frontend for the rule based scanner
(scanner.py) and the AI explainer (ai_explainer.py).

Pages (tabs):
    1. Upload  - upload a .py/.js file, paste code, or paste a GitHub repo URL.
    2. Results - score, severity counts, findings and a text report download.
    3. Fixes   - original code next to the AI suggested fix, with copy buttons.
"""

import html
import json
import os
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

from concurrent.futures import ThreadPoolExecutor, as_completed

import streamlit as st
from dotenv import load_dotenv

from ai_explainer import build_context, explain_and_fix
from scanner import (
    build_sarif,
    calculate_score,
    scan_code,
    scan_dependencies,
    scan_lockfile,
)

# Read a .env file from the project folder, if one exists. The SubQ key can
# also come from the shell environment (SUBQ_API_KEY).
load_dotenv()

# Folders we never want to scan inside a cloned repository.
SKIP_FOLDERS = {".git", "node_modules", "venv", ".venv", "dist", "build", "__pycache__"}
MAX_REPO_FILES = 100
MAX_AI_WORKERS = 4  # parallel SubQ calls

# ---------------------------------------------------------------------------
# Page setup
# ---------------------------------------------------------------------------
st.set_page_config(page_title="SecureScan AI", page_icon="🛡️", layout="wide")

# A little CSS to keep the app dark and the findings easy to read.
st.markdown(
    """
    <style>
    .stApp { background-color: #0e1117; }
    .badge { padding: 2px 8px; border-radius: 6px; font-weight: 600;
             font-size: 0.8rem; display: inline-block; margin-right: 6px; }
    </style>
    """,
    unsafe_allow_html=True,
)

st.title("🛡️ SecureScan AI")
st.caption(
    "Upload Python or JavaScript code and get a security score with findings, "
    "explanations and fixes."
)

# Findings live in memory for this browser session only (no database).
if "findings" not in st.session_state:
    st.session_state.findings = None  # None means "no scan yet"
    st.session_state.file_contents = {}  # file name -> full source code
    st.session_state.ai_results = {}  # finding index -> AI answer
    st.session_state.scan_label = ""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def severity_badge(severity):
    """Return a coloured HTML badge for High / Medium / Low."""
    colors = {
        "High": ("#dc2626", "#ffffff"),
        "Medium": ("#f97316", "#111111"),
        "Low": ("#eab308", "#111111"),
    }
    background, text = colors.get(severity, ("#334155", "#ffffff"))
    return (
        f"<span class='badge' style='background:{background};color:{text};'>"
        f"{severity}</span>"
    )


def confidence_badge(confidence):
    """Return a neutral HTML badge for the confidence level."""
    return (
        f"<span class='badge' style='background:#1e293b;color:#e2e8f0;'>"
        f"Confidence: {confidence}</span>"
    )


def code_context_html(code, line_number, radius=2):
    """
    Small code frame with the flagged line highlighted, like an IDE.

    Showing a few lines around the problem makes it obvious where the
    finding is, instead of just printing the single line.
    """
    lines = code.splitlines()
    if not lines:
        return ""
    start = max(1, line_number - radius)
    end = min(len(lines), line_number + radius)
    rows = []
    for number in range(start, end + 1):
        text = html.escape(lines[number - 1]) or " "
        if number == line_number:
            style = "background:rgba(220,38,38,0.18);border-left:3px solid #dc2626;"
            marker = "▶"
        else:
            style = "border-left:3px solid transparent;"
            marker = " "
        rows.append(
            f"<div style='{style}padding:1px 8px;white-space:pre;'>"
            f"<span style='color:#64748b;'>{number:4d} {marker} </span>"
            f"<span style='color:#e6edf3;'>{text}</span></div>"
        )
    return (
        "<div style='font-family:ui-monospace,monospace;font-size:0.85rem;"
        "background:#0d1117;border:1px solid #30363d;border-radius:8px;"
        "padding:8px 0;overflow-x:auto;'>" + "".join(rows) + "</div>"
    )


def finding_status(ai):
    """
    Short triage label, the way enterprise scanners show it.

    Before the AI runs we say "Pending AI review". After it runs we trust
    the verdict, but a Low confidence answer becomes "Needs review"
    instead of being hidden or blindly trusted.
    """
    if not ai:
        return "Pending AI review"
    verdict = ai.get("verdict", "unknown")
    confidence = ai.get("confidence", "Low")
    if verdict == "false_positive":
        return "Likely false positive"
    if confidence == "Low":
        return "Needs review"
    if verdict == "real":
        return "Confirmed"
    return "Needs review"


def status_badge(status):
    """Coloured HTML badge for the triage status."""
    colors = {
        "Confirmed": ("#dc2626", "#ffffff"),
        "Likely false positive": ("#16a34a", "#ffffff"),
        "Needs review": ("#7c3aed", "#ffffff"),
        "Pending AI review": ("#334155", "#e2e8f0"),
    }
    background, text = colors.get(status, ("#334155", "#ffffff"))
    return (
        f"<span class='badge' style='background:{background};color:{text};'>"
        f"{status}</span>"
    )


def count_by_severity(findings):
    """Count findings per severity, always with all three keys."""
    counts = {"High": 0, "Medium": 0, "Low": 0}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    return counts


def language_for_name(name):
    """Pick the scanner language from a file name."""
    return "javascript" if name.lower().endswith(".js") else "python"


GITHUB_API = "https://api.github.com"


@st.cache_data(ttl=300, show_spinner=False)
def list_public_repos(username):
    """
    Return (repos, error) for a GitHub username.

    Uses the public GitHub API, no token needed. The answer is cached for
    5 minutes so reruns do not hit the rate limit.
    """
    url = f"{GITHUB_API}/users/{username}/repos?per_page=100&sort=updated"
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "SecureScan-AI",
            "Accept": "application/vnd.github+json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.loads(response.read().decode("utf-8")), None
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return [], f"GitHub user '{username}' was not found."
        if exc.code == 403:
            return [], "GitHub API rate limit reached. Paste the repo URL instead."
        return [], f"GitHub API error: HTTP {exc.code}"
    except Exception as exc:  # network down...
        return [], f"Could not reach GitHub: {exc}"


def store_scan(findings, contents, label):
    """Save one scan in the session so the Results and Fixes tabs can use it."""
    for finding in findings:
        finding["file"] = finding.get("file", label)
    st.session_state.findings = findings
    st.session_state.file_contents = contents
    st.session_state.ai_results = {}
    st.session_state.scan_label = label


def scan_repo(repo_url, ai_mode):
    """
    Clone a repository into a temp folder and scan every .py and .js file.

    Returns (findings, contents, error). The folder is deleted afterwards;
    the code we need later for the AI fixes is kept in memory.
    """
    base = "/tmp/opencode" if os.path.isdir("/tmp/opencode") else None
    workdir = tempfile.mkdtemp(prefix="securescan-", dir=base)
    repo_path = Path(workdir) / "repo"

    try:
        result = subprocess.run(
            ["git", "clone", "--depth", "1", "--quiet", "--", repo_url, str(repo_path)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode != 0:
            return [], {}, f"Could not clone the repo: {result.stderr.strip()[:300]}"

        findings = []
        contents = {}
        files = [
            path
            for path in sorted(repo_path.rglob("*"))
            if path.suffix in (".py", ".js")
            and path.is_file()
            and not SKIP_FOLDERS.intersection(path.parts)
        ]
        for path in files[:MAX_REPO_FILES]:
            relative = str(path.relative_to(repo_path))
            code = path.read_text(encoding="utf-8", errors="replace")
            language = language_for_name(relative)
            contents[relative] = code
            for finding in scan_code(code, language, ai_mode=ai_mode):
                finding["file"] = relative
                finding["language"] = language
                findings.append(finding)

        if len(files) > MAX_REPO_FILES:
            st.warning(
                f"This repo has {len(files)} Python/JavaScript files; only "
                f"the first {MAX_REPO_FILES} were scanned."
            )

        # Dependency scan: check requirements.txt files against OSV.
        for requirements_file in sorted(repo_path.rglob("requirements.txt")):
            if not requirements_file.is_file():
                continue
            if SKIP_FOLDERS.intersection(requirements_file.parts):
                continue
            relative = str(requirements_file.relative_to(repo_path))
            text = requirements_file.read_text(encoding="utf-8", errors="replace")
            contents[relative] = text
            findings.extend(scan_dependencies(text, relative))

        # Lockfiles: poetry.lock and package-lock.json.
        lockfiles = sorted(
            set(repo_path.rglob("poetry.lock"))
            | set(repo_path.rglob("package-lock.json"))
        )
        for lockfile in lockfiles:
            if not lockfile.is_file() or SKIP_FOLDERS.intersection(lockfile.parts):
                continue
            relative = str(lockfile.relative_to(repo_path))
            text = lockfile.read_text(encoding="utf-8", errors="replace")
            contents[relative] = text
            findings.extend(scan_lockfile(text, relative))

        if not contents:
            return [], {}, "No .py, .js or dependency files were found in this repo."
        return findings, contents, None
    except subprocess.TimeoutExpired:
        return [], {}, "git clone took too long (120 seconds)."
    except Exception as exc:  # bad URL, git missing, network error...
        return [], {}, str(exc)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def build_report(findings, score, ai_results):
    """Build the downloadable text report."""
    counts = count_by_severity(findings)
    lines = [
        "SecureScan AI - Security Report",
        "=" * 40,
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        f"Scope: {st.session_state.scan_label}",
        f"Security score: {score}/100",
        (
            f"Findings: {len(findings)} (High: {counts['High']}, "
            f"Medium: {counts['Medium']}, Low: {counts['Low']})"
        ),
        "",
    ]

    for index, finding in enumerate(findings, start=1):
        ai = ai_results.get(index - 1, {})
        confidence = ai.get("confidence") or finding.get("confidence", "Medium")
        lines += [
            f"{index}. {finding['title']} [{finding['severity']}] - "
            f"{finding['file']}:{finding['line']}",
            f"   Code:       {finding['code']}",
            f"   Why:        {finding['why']}",
            f"   Confidence: {confidence}",
            f"   Status:     {finding_status(ai)}",
        ]
        if ai.get("verdict"):
            lines.append(f"   AI verdict: {ai['verdict']}")
        if ai.get("explanation"):
            lines.append(f"   AI explanation: {ai['explanation']}")
        if ai.get("attacker_story"):
            lines.append(f"   Attacker story: {ai['attacker_story']}")
        if ai.get("fixed_code"):
            lines.append("   Fixed code:")
            lines += ["     " + line for line in ai["fixed_code"].splitlines()]
        if ai.get("quiz"):
            lines.append(f"   Quiz: {ai['quiz']}")
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Tabs (the three "pages")
# ---------------------------------------------------------------------------
tab_upload, tab_results, tab_fixes = st.tabs(["1 · Upload", "2 · Results", "3 · Fixes"])

# ---------------------------------------------------------------------------
# Page 1: upload / paste / repo URL
# ---------------------------------------------------------------------------
with tab_upload:
    source = st.radio(
        "Where does the code come from?",
        ["Upload file", "Paste code", "GitHub"],
        horizontal=True,
    )

    uploaded_file = None
    pasted_code = ""
    repo_url = ""
    selected_language = "Python"

    if source == "Upload file":
        uploaded_file = st.file_uploader(
            "Upload a .py, .js or requirements.txt file", type=["py", "js", "txt"]
        )
    elif source == "Paste code":
        pasted_code = st.text_area(
            "Paste your code here",
            height=260,
            placeholder="Paste a Python or JavaScript file...",
        )
        selected_language = st.selectbox("Language", ["Python", "JavaScript"])
    else:
        target = st.text_input(
            "GitHub username or repo URL",
            placeholder="pradipbhatt or https://github.com/user/repo",
        )
        if target.strip():
            target = target.strip()
            if target.startswith("http"):
                repo_url = target
            elif "/" in target:
                # "owner/repo" shorthand.
                repo_url = f"https://github.com/{target}"
            else:
                # Just a username: let the user pick one of the public repos.
                repos, error = list_public_repos(target)
                if error:
                    st.error(error)
                elif not repos:
                    st.info(f"{target} has no public repos.")
                else:
                    labels = {
                        repo["full_name"]: (
                            f"{repo['name']} · ★ {repo['stargazers_count']}"
                            f" · {repo['description'] or 'no description'}"
                        )
                        for repo in repos
                    }
                    choice = st.selectbox(
                        f"Public repos of {target} ({len(repos)})",
                        list(labels),
                        format_func=labels.get,
                    )
                    repo_url = f"https://github.com/{choice}"
                    st.caption(f"Will scan: {repo_url}")

    ai_mode = st.checkbox(
        "This code was written by AI (enables stricter rules)",
        help="Adds checks for eval(), debug mode, disabled TLS checks and "
        "high entropy secrets.",
    )

    if st.button("🔍 Scan", type="primary"):
        if source == "Upload file" and uploaded_file is not None:
            code = uploaded_file.getvalue().decode("utf-8", errors="replace")
            label = uploaded_file.name
            if label.lower().endswith(".txt"):
                # requirements.txt goes to the dependency scan instead.
                findings = scan_dependencies(code, label)
            else:
                language = language_for_name(label)
                findings = scan_code(code, language, ai_mode=ai_mode)
            store_scan(findings, {label: code}, label)
            st.success(f"Scanned {label}: {len(findings)} finding(s). Open the Results tab.")

        elif source == "Paste code" and pasted_code.strip():
            language = "javascript" if selected_language == "JavaScript" else "python"
            label = f"pasted code ({language})"
            findings = scan_code(pasted_code, language, ai_mode=ai_mode)
            store_scan(findings, {label: pasted_code}, label)
            st.success(f"Scanned pasted code: {len(findings)} finding(s). Open the Results tab.")

        elif source == "GitHub" and repo_url.strip():
            with st.spinner("Cloning and scanning the repo..."):
                findings, contents, error = scan_repo(repo_url.strip(), ai_mode)
            if error:
                st.error(error)
            else:
                store_scan(findings, contents, repo_url.strip())
                st.success(
                    f"Scanned {len(contents)} file(s): {len(findings)} finding(s). "
                    "Open the Results tab."
                )

        else:
            st.warning("Please provide some code first: upload a file, paste code or give a repo URL.")

# ---------------------------------------------------------------------------
# Page 2: results
# ---------------------------------------------------------------------------
with tab_results:
    findings = st.session_state.findings

    if findings is None:
        st.info("No scan yet. Go to the Upload tab, add some code and click Scan.")
    elif not findings:
        st.success(
            "No obvious vulnerabilities were found by the rule based scanner. "
            "Score: 100/100. A manual review is still a good idea."
        )
    else:
        score = calculate_score(findings)
        counts = count_by_severity(findings)

        col1, col2, col3, col4 = st.columns(4)
        col1.metric("Security score", f"{score}/100")
        col2.metric("High", counts["High"])
        col3.metric("Medium", counts["Medium"])
        col4.metric("Low", counts["Low"])
        st.progress(score / 100)
        st.caption(f"Scope: {st.session_state.scan_label}")

        # After AI triage, say how many findings still need a human look.
        needs_review = sum(
            1
            for index in range(len(findings))
            if finding_status(st.session_state.ai_results.get(index)) == "Needs review"
        )
        if needs_review:
            st.caption(
                f"⚠️ {needs_review} finding(s) marked Needs review: the AI was "
                "not confident, so check them by hand."
            )

        report_column, sarif_column = st.columns(2)
        with report_column:
            st.download_button(
                "⬇️ Download report (.txt)",
                data=build_report(findings, score, st.session_state.ai_results),
                file_name="securescan-report.txt",
                mime="text/plain",
                use_container_width=True,
            )
        with sarif_column:
            st.download_button(
                "⬇️ Download SARIF (.sarif)",
                data=build_sarif(findings, st.session_state.ai_results),
                file_name="securescan-report.sarif",
                mime="application/json",
                use_container_width=True,
            )

        st.divider()
        for index, finding in enumerate(findings):
            ai = st.session_state.ai_results.get(index, {})
            confidence = ai.get("confidence") or finding.get("confidence", "Medium")
            with st.expander(
                f"{finding['severity']} · {finding['title']} "
                f"· {finding['file']}:{finding['line']}"
            ):
                st.markdown(
                    severity_badge(finding["severity"])
                    + confidence_badge(confidence)
                    + status_badge(finding_status(ai)),
                    unsafe_allow_html=True,
                )
                source = st.session_state.file_contents.get(finding["file"], "")
                st.markdown(
                    code_context_html(source, finding["line"]),
                    unsafe_allow_html=True,
                )
                st.write(f"**Why is this dangerous?** {finding['why']}")
                if ai.get("explanation"):
                    st.write(f"**AI explanation:** {ai['explanation']}")
                if ai.get("attacker_story"):
                    st.write(f"**Attacker story:** {ai['attacker_story']}")
                if ai.get("quiz"):
                    st.write(f"**Quick check:** {ai['quiz']}")

# ---------------------------------------------------------------------------
# Page 3: fixes
# ---------------------------------------------------------------------------
with tab_fixes:
    findings = st.session_state.findings

    if not findings:
        st.info("No findings to fix yet. Scan some code first.")
    else:
        if st.button("🤖 Explain & fix all findings with AI", type="primary"):
            if not os.getenv("SUBQ_API_KEY"):
                st.warning(
                    "SUBQ_API_KEY is not set. Run `source ~/.config/subq/env`, "
                    "or add it to a .env file in this folder."
                )
            else:
                results = {}
                progress = st.progress(0.0, text="Calling SubQ...")
                # The API calls are network bound, so run a few in parallel.
                with ThreadPoolExecutor(max_workers=MAX_AI_WORKERS) as pool:
                    futures = {
                        pool.submit(
                            explain_and_fix,
                            finding,
                            build_context(finding, st.session_state.file_contents),
                        ): index
                        for index, finding in enumerate(findings)
                    }
                    for done, future in enumerate(as_completed(futures), start=1):
                        results[futures[future]] = future.result()
                        progress.progress(
                            done / len(findings),
                            text=f"Explained {done} of {len(findings)}",
                        )
                st.session_state.ai_results = results
                progress.empty()

        if not st.session_state.ai_results:
            st.caption(
                "Click the button above to let the AI triage each finding, explain "
                "it in simple words and write a fixed version."
            )
        else:
            for index, finding in enumerate(findings):
                ai = st.session_state.ai_results.get(index)
                if not ai:
                    continue

                st.subheader(
                    f"{index + 1}. {finding['title']} · line {finding['line']}"
                )
                st.markdown(
                    severity_badge(finding["severity"])
                    + confidence_badge(ai.get("confidence", "Low"))
                    + status_badge(finding_status(ai)),
                    unsafe_allow_html=True,
                )

                left, right = st.columns(2)
                with left:
                    st.markdown("**Original**")
                    st.code(
                        finding["code"],
                        language=finding.get("language", "python"),
                    )
                with right:
                    st.markdown("**Fixed**")
                    if ai.get("fixed_code"):
                        st.code(
                            ai["fixed_code"],
                            language=finding.get("language", "python"),
                        )
                    else:
                        st.warning("No fixed code was returned.")

                if ai.get("explanation"):
                    st.write(f"**Explanation:** {ai['explanation']}")
                if ai.get("attacker_story"):
                    st.write(f"**Attacker story:** {ai['attacker_story']}")
                if ai.get("quiz"):
                    st.write(f"**Quick check:** {ai['quiz']}")
                if ai.get("error"):
                    st.caption(f"AI error: {ai['error']}")
                st.divider()

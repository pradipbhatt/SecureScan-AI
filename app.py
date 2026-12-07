"""
app.py
------
SecureScan AI - a small Streamlit app that scans Python or JavaScript code
for common security problems, explains them and suggests fixes.

Pages are handled with st.session_state["stage"]:
    upload  -> upload or paste code and scan
    results -> score, findings and explanations
    fixes   -> original code next to the fixed code
"""

import os

import streamlit as st

from ai_explainer import explain_and_fix
from scanner import HIGH, LOW, MEDIUM, calculate_score, scan_code

# ---------------------------------------------------------------------------
# Page setup
# ---------------------------------------------------------------------------
st.set_page_config(page_title="SecureScan AI", page_icon="🛡️", layout="wide")

SEVERITY_COLORS = {HIGH: "#ff4d4f", MEDIUM: "#fa8c16", LOW: "#fadb14"}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def severity_badge(severity):
    """Return a small coloured HTML badge for a severity."""
    color = SEVERITY_COLORS.get(severity, "#888888")
    return (
        f'<span style="background:{color}22;color:{color};border:1px solid {color};'
        f"padding:2px 10px;border-radius:999px;font-size:0.8rem;font-weight:600;"
        f'">{severity}</span>'
    )


def count_severities(findings):
    """Count findings per severity."""
    return {
        HIGH: sum(1 for finding in findings if finding["severity"] == HIGH),
        MEDIUM: sum(1 for finding in findings if finding["severity"] == MEDIUM),
        LOW: sum(1 for finding in findings if finding["severity"] == LOW),
    }


def reset_scan():
    """Throw away the current scan and go back to the upload page."""
    for key in ("findings", "ai_results", "code", "language", "filename"):
        st.session_state.pop(key, None)
    st.session_state.stage = "upload"


def build_report(filename, language, findings, ai_results):
    """Build the downloadable text report."""
    score = calculate_score(findings)
    counts = count_severities(findings)

    lines = [
        "SecureScan AI - Security Report",
        "=" * 40,
        f"File     : {filename}",
        f"Language : {language}",
        f"Score    : {score} / 100",
        f"Findings : {counts[HIGH]} High, {counts[MEDIUM]} Medium, {counts[LOW]} Low",
        "",
    ]

    if not findings:
        lines.append("No known vulnerabilities found.")
        return "\n".join(lines)

    for index, (finding, ai) in enumerate(zip(findings, ai_results), start=1):
        lines.append(
            f"{index}. [{finding['severity']}] {finding['title']} "
            f"(line {finding['line']})"
        )
        lines.append(f"   Code        : {finding['code']}")
        lines.append(f"   Why         : {finding['why']}")
        lines.append(f"   Explanation : {ai['explanation']}")
        if ai.get("fixed_code"):
            lines.append("   Fix         :")
            for fixed_line in ai["fixed_code"].splitlines():
                lines.append(f"     {fixed_line}")
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Page 1: upload and scan
# ---------------------------------------------------------------------------
def render_upload_page():
    st.title("🛡️ SecureScan AI")
    st.caption("Upload or paste Python / JavaScript code and get a security report in plain English.")

    tab_file, tab_paste = st.tabs(["📄 Upload a file", "📝 Paste code"])

    with tab_file:
        uploaded = st.file_uploader("Choose a .py or .js file", type=["py", "js"])

    with tab_paste:
        pasted = st.text_area(
            "Paste your code",
            height=280,
            placeholder="Paste Python or JavaScript code here...",
        )
        pasted_language = st.selectbox("Language", ["Python", "JavaScript"])

    if st.button("🔍 Scan code", type="primary", use_container_width=True):
        if uploaded is not None:
            code = uploaded.getvalue().decode("utf-8", errors="replace")
            language = "JavaScript" if uploaded.name.endswith(".js") else "Python"
            filename = uploaded.name
        elif pasted.strip():
            code = pasted
            language = pasted_language
            filename = "pasted_code"
        else:
            st.error("Upload a file or paste some code first.")
            return

        findings = scan_code(code, language)

        # Ask the AI to explain and fix every finding.
        ai_results = []
        if findings:
            with st.spinner(f"AI is explaining {len(findings)} finding(s)..."):
                for finding in findings:
                    ai_results.append(explain_and_fix(finding, code))

        st.session_state.stage = "results"
        st.session_state.code = code
        st.session_state.language = language
        st.session_state.filename = filename
        st.session_state.findings = findings
        st.session_state.ai_results = ai_results
        st.rerun()


# ---------------------------------------------------------------------------
# Page 2: results
# ---------------------------------------------------------------------------
def render_results_page():
    findings = st.session_state.findings
    ai_results = st.session_state.ai_results
    score = calculate_score(findings)
    counts = count_severities(findings)

    st.title("Scan results")
    st.caption(f"{st.session_state.filename} · {st.session_state.language}")

    # Score and severity counters at the top.
    score_column, counts_column = st.columns([1, 2])
    with score_column:
        st.metric("Security score", f"{score}/100")
        st.progress(score / 100)
    with counts_column:
        high_col, medium_col, low_col = st.columns(3)
        high_col.metric("🔴 High", counts[HIGH])
        medium_col.metric("🟠 Medium", counts[MEDIUM])
        low_col.metric("🟡 Low", counts[LOW])

    # Download the report as a text file.
    report = build_report(
        st.session_state.filename,
        st.session_state.language,
        findings,
        ai_results,
    )
    st.download_button(
        "⬇️ Download Report",
        data=report,
        file_name="securescan_report.txt",
        mime="text/plain",
    )

    st.divider()

    if not findings:
        st.success("No known vulnerabilities found in this file. 🎉")
    else:
        for index, finding in enumerate(findings):
            with st.container(border=True):
                st.markdown(
                    f"### {severity_badge(finding['severity'])} {finding['title']} "
                    f"<span style='color:#888888;'>· line {finding['line']}</span>",
                    unsafe_allow_html=True,
                )
                st.code(finding["code"], language=st.session_state.language.lower())
                st.markdown(f"**Why it's dangerous:** {finding['why']}")

                ai = ai_results[index]
                st.markdown(f"**In simple words:** {ai['explanation']}")
                if ai.get("error"):
                    st.caption(f"AI note: {ai['error']}")

    st.divider()
    left, right = st.columns(2)
    with left:
        if st.button("🛠️ View fixes", type="primary", use_container_width=True):
            st.session_state.stage = "fixes"
            st.rerun()
    with right:
        if st.button("🔄 New scan", use_container_width=True):
            reset_scan()
            st.rerun()


# ---------------------------------------------------------------------------
# Page 3: fixes
# ---------------------------------------------------------------------------
def render_fixes_page():
    st.title("Fixes")
    st.caption(
        "Original code on the left, suggested fix on the right. "
        "Use the copy icon in the corner of each code block."
    )

    for index, finding in enumerate(st.session_state.findings):
        ai = st.session_state.ai_results[index]

        st.markdown(
            f"### {severity_badge(finding['severity'])} {finding['title']} "
            f"<span style='color:#888888;'>· line {finding['line']}</span>",
            unsafe_allow_html=True,
        )

        original_col, fixed_col = st.columns(2)
        with original_col:
            st.markdown("**Original**")
            st.code(finding["code"], language=st.session_state.language.lower())
        with fixed_col:
            st.markdown("**Fixed**")
            if ai["fixed_code"]:
                st.code(ai["fixed_code"], language=st.session_state.language.lower())
            else:
                st.info("No automatic fix available for this finding.")

        st.caption(ai["explanation"])
        st.divider()

    if st.button("← Back to results"):
        st.session_state.stage = "results"
        st.rerun()


# ---------------------------------------------------------------------------
# Sidebar (kept small: the results are the main focus)
# ---------------------------------------------------------------------------
with st.sidebar:
    st.markdown("### 🛡️ SecureScan AI")
    st.caption("Rule based scan + AI explanations for Python and JavaScript.")
    st.divider()
    st.markdown("**Checks**")
    st.markdown(
        "- SQL injection\n"
        "- XSS\n"
        "- Hardcoded secrets\n"
        "- Weak cryptography\n"
        "- Command injection\n"
        "- Path traversal\n"
        "- Insecure deserialization\n"
        "- Missing authentication"
    )
    st.divider()
    if os.getenv("SUBQ_API_KEY"):
        st.success("AI is ready", icon="✅")
    else:
        st.warning("SUBQ_API_KEY is not set", icon="⚠️")


# ---------------------------------------------------------------------------
# Routing
# ---------------------------------------------------------------------------
if "stage" not in st.session_state:
    st.session_state.stage = "upload"

if st.session_state.stage == "upload":
    render_upload_page()
elif st.session_state.stage == "results":
    render_results_page()
else:
    render_fixes_page()

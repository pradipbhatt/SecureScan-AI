"""
ai_explainer.py
---------------
Uses an LLM (SubQ, OpenAI compatible API) to explain a finding in simple
words and to write a fixed version of the vulnerable code.

The API key is read from the environment variable SUBQ_API_KEY (a .env
file is also supported through python-dotenv).
"""

import json
import os
import re

from dotenv import load_dotenv
from openai import OpenAI

# Load variables from a .env file if one exists.
load_dotenv()

BASE_URL = "https://api.subq.ai/v1"
MODEL = "subq-savant-latest"

SYSTEM_PROMPT = (
    "You are a friendly security teacher for computer engineering students. "
    "You triage findings (real vulnerability or false positive), explain them "
    "in simple words, tell the attacker story and write small, safe fixes. "
    "Always answer with valid JSON, no markdown fences."
)


_client = None


def _get_client():
    """Create the OpenAI client for the SubQ API (once per process)."""
    global _client
    api_key = os.getenv("SUBQ_API_KEY")
    if not api_key:
        raise RuntimeError(
            "SUBQ_API_KEY is not set. Export it or put it in a .env file."
        )
    if _client is None:
        _client = OpenAI(api_key=api_key, base_url=BASE_URL)
    return _client


def _parse_response(text):
    """
    Read the model answer and return a dict with the fields the app needs.

    We asked for JSON, but models sometimes wrap it in a markdown fence,
    so we clean that up first and keep a plain text fallback.
    """
    text = text.strip()

    # Remove a surrounding ```json ... ``` fence if present.
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)

    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        # The model did not return clean JSON: keep its text as explanation.
        return {
            "verdict": "unknown",
            "confidence": "Low",
            "explanation": text,
            "attacker_story": "",
            "fixed_code": "",
            "quiz": "",
        }

    return {
        "verdict": str(data.get("verdict", "unknown")).strip(),
        "confidence": str(data.get("confidence", "Low")).strip(),
        "explanation": str(data.get("explanation", "")).strip(),
        "attacker_story": str(data.get("attacker_story", "")).strip(),
        "fixed_code": str(data.get("fixed_code", "")).strip(),
        "quiz": str(data.get("quiz", "")).strip(),
    }


def explain_and_fix(finding, code):
    """
    Explain one finding in simple words and suggest a fixed snippet.

    Parameters
    ----------
    finding : dict
        One finding produced by scanner.scan_code().
    code : str
        The full file, given to the model as context.

    Returns
    -------
    dict
        verdict, confidence, explanation, attacker_story, fixed_code, quiz
        and error (None when the call worked).
    """
    prompt = f"""A security scanner found this problem in a code file.

Vulnerability: {finding['title']}
Severity: {finding['severity']}
Line number: {finding['line']}
Short reason: {finding['why']}

The vulnerable line:
{finding['code']}

The full file, for context:
{code[:12000]}

Do these things:
1. Say if this is a real vulnerability or a false positive, with High, Medium
   or Low confidence.
2. Explain the problem in 2-4 simple sentences, as if teaching a student who
   has never seen it before.
3. Tell the attacker story: what could an attacker actually do here?
4. Write a fixed version of the vulnerable part: small, practical, ready to copy.
5. Ask one short quiz question so the student can check they understood.

Return only JSON in this shape:
{{"verdict": "real or false_positive", "confidence": "High, Medium or Low",
  "explanation": "simple explanation here",
  "attacker_story": "what an attacker could do, in 2 sentences",
  "fixed_code": "fixed code here",
  "quiz": "one short question"}}
"""

    try:
        client = _get_client()
        response = client.chat.completions.create(
            model=MODEL,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            temperature=1,  # this model only supports the default temperature
            timeout=60,
        )
        result = _parse_response(response.choices[0].message.content or "")
        result["error"] = None
        return result

    except Exception as exc:  # network / API / missing key errors
        return {
            "verdict": "unknown",
            "confidence": "Low",
            "explanation": finding["why"]
            + " (The AI explanation is not available right now.)",
            "attacker_story": "",
            "fixed_code": "",
            "quiz": "",
            "error": str(exc),
        }


def build_context(finding, file_contents):
    """
    Build the context sent to the LLM for one finding.

    For a single file this is just that file. For a repo scan we also add
    up to two related files that mention the same identifiers, so the model
    can follow the call chain across files (a light taint trace).
    """
    code = file_contents.get(finding["file"], "")
    if len(file_contents) <= 1:
        return code

    # Identifiers from the flagged line, e.g. helper names or variables.
    words = set(re.findall(r"[A-Za-z_]\w{3,}", finding["code"]))
    related = []
    for name, content in file_contents.items():
        if name == finding["file"]:
            continue
        if words and any(word in content for word in words):
            related.append((name, content))

    parts = [f"# File: {finding['file']}\n{code}"]
    for name, content in related[:2]:
        parts.append(f"\n# Related file: {name}\n{content}")
    return "\n".join(parts)[:12000]

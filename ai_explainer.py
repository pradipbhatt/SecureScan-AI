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
    "You explain vulnerabilities in simple words and write small, safe fixes. "
    "Always answer with valid JSON, no markdown fences."
)


def _get_client():
    """Create the OpenAI client for the SubQ API."""
    api_key = os.getenv("SUBQ_API_KEY")
    if not api_key:
        raise RuntimeError(
            "SUBQ_API_KEY is not set. Export it or put it in a .env file."
        )
    return OpenAI(api_key=api_key, base_url=BASE_URL)


def _parse_response(text):
    """
    Read the model answer and return (explanation, fixed_code).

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
        return str(data.get("explanation", "")).strip(), str(
            data.get("fixed_code", "")
        ).strip()
    except json.JSONDecodeError:
        # The model did not return clean JSON: keep its text as explanation.
        return text, ""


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
        {"explanation": str, "fixed_code": str, "error": str | None}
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

Explain the problem in 2-4 simple sentences, as if teaching a student who has
never seen it before. Then write a fixed version of the vulnerable part: keep
it small and practical, ready to copy.

Return only JSON in this shape:
{{"explanation": "simple explanation here", "fixed_code": "fixed code here"}}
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
        explanation, fixed_code = _parse_response(
            response.choices[0].message.content or ""
        )
        return {"explanation": explanation, "fixed_code": fixed_code, "error": None}

    except Exception as exc:  # network / API / missing key errors
        return {
            "explanation": finding["why"] + " (The AI explanation is not available right now.)",
            "fixed_code": "",
            "error": str(exc),
        }

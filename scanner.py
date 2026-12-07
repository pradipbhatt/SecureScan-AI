"""
scanner.py
----------
Rule based security scanner for SecureScan AI.

The scanner reads the code line by line and matches every line against a
list of regular expressions. Each match becomes a "finding": a small
dictionary with the type of problem, its severity, the line number and the
offending line of code.

Regexes are not perfect, but they catch the classic mistakes and they are
easy to read and extend.
"""

import json
import math
import re
import urllib.request

# Severity labels used by the app.
HIGH = "High"
MEDIUM = "Medium"
LOW = "Low"


# ---------------------------------------------------------------------------
# Rule definitions
# ---------------------------------------------------------------------------
# Each rule has:
#   id       - short machine friendly name
#   title    - human friendly name shown in the UI
#   severity - High / Medium / Low
#   why      - one short sentence: why is this dangerous?
#   patterns - regexes grouped by language
#
# A rule with an empty pattern list is handled by a special context check
# further down (missing authentication needs to look at several lines).
# ---------------------------------------------------------------------------
RULES = [
    # 1. SQL injection ------------------------------------------------------
    {
        "id": "sql-injection",
        "title": "SQL Injection",
        "severity": HIGH,
        "why": (
            "User input is pasted into a SQL query, so an attacker can change "
            "the query and read, change or delete data."
        ),
        "patterns": {
            "python": [
                r"\.execute\s*\(\s*f['\"]",           # execute(f"SELECT ... {user}")
                r"\.execute\s*\(.*['\"]\s*%\s*[(\w]",  # execute("..." % user)
                r"\.execute\s*\(.*\.format\s*\(",     # execute("...".format(user))
                r"\.execute\s*\(.*['\"]\s*\+\s*\w",    # execute("..." + user)
            ],
            "javascript": [
                r"\.query\s*\(\s*`[^`]*\$\{",          # query(`... ${user}`)
                r"\.query\s*\(\s*['\"].*['\"]\s*\+",   # query("..." + user)
                r"\.raw\s*\(\s*`[^`]*\$\{",            # knex.raw(`... ${user}`)
            ],
        },
    },
    # 2. Cross-site scripting (XSS) -----------------------------------------
    {
        "id": "xss",
        "title": "Cross-Site Scripting (XSS)",
        "severity": HIGH,
        "why": (
            "Untrusted text is written straight into a web page, so an "
            "attacker can inject JavaScript that runs in other users' browsers."
        ),
        "patterns": {
            "python": [
                r"render_template_string\s*\(",  # template built from user input
                r"Markup\s*\(",                 # marks text as safe HTML
                r"\|\s*safe\b",                 # Jinja "| safe" filter
            ],
            "javascript": [
                r"\.innerHTML\s*=",
                r"document\.write\s*\(",
                r"insertAdjacentHTML\s*\(",
                r"dangerouslySetInnerHTML",
            ],
        },
    },
    # 3. Hardcoded password / API key ---------------------------------------
    {
        "id": "hardcoded-secret",
        "title": "Hardcoded Password or API Key",
        "severity": HIGH,
        "why": (
            "Secrets written in the source code end up in git history and are "
            "easy for anyone with the file to steal."
        ),
        "patterns": {
            "python": [
                r"(?i)(password|passwd|pwd|secret|api[_-]?key|apikey|token|access[_-]?key)\s*[:=]\s*['\"][^'\"]{3,}['\"]",
                r"AKIA[0-9A-Z]{16}",  # AWS access key id
            ],
            "javascript": [
                r"(?i)(password|passwd|pwd|secret|api[_-]?key|apikey|token|access[_-]?key)\s*[:=]\s*['\"][^'\"]{3,}['\"]",
                r"AKIA[0-9A-Z]{16}",
            ],
        },
    },
    # 4. Weak cryptography ---------------------------------------------------
    {
        "id": "weak-crypto",
        "title": "Weak Cryptography",
        "severity": MEDIUM,
        "why": (
            "MD5, SHA1, DES and RC4 are broken for security use; attackers can "
            "reverse or forge them."
        ),
        "patterns": {
            "python": [
                r"hashlib\.(md5|sha1)\s*\(",
                r"hashlib\.new\s*\(\s*['\"](md5|sha1)['\"]",
                r"Cipher\.(DES|ARC4)",
            ],
            "javascript": [
                r"createHash\s*\(\s*['\"](md5|sha1)['\"]",
                r"createCipher(?:iv)?\s*\(\s*['\"](des|rc4)",
            ],
        },
    },
    # 5. Command injection ---------------------------------------------------
    {
        "id": "command-injection",
        "title": "Command Injection",
        "severity": HIGH,
        "why": (
            "User input reaches a shell command, so an attacker can run their "
            "own commands on the server."
        ),
        "patterns": {
            "python": [
                r"os\.system\s*\(\s*f['\"]",             # os.system(f"... {user}")
                r"os\.system\s*\(.*(\+|\.format\s*\()",  # os.system("..." + user)
                r"os\.system\s*\(\s*[a-zA-Z_]\w*",       # os.system(command)
                r"os\.popen\s*\(",
                r"subprocess\.\w+\s*\(.*shell\s*=\s*True",
            ],
            "javascript": [
                r"child_process\.(exec|execSync|spawn)\s*\(",
                r"\bexec\s*\(\s*`[^`]*\$\{",  # exec(`... ${user}`)
                r"\bexec\s*\(.*\+\s*\w",       # exec("..." + user)
            ],
        },
    },
    # 6. Path traversal ------------------------------------------------------
    {
        "id": "path-traversal",
        "title": "Path Traversal",
        "severity": HIGH,
        "why": (
            "A file path comes from user input, so an attacker can use ../ to "
            "read or overwrite files outside the intended folder."
        ),
        "patterns": {
            "python": [
                r"open\s*\([^)]*\.\./",                          # open("../secret")
                r"open\s*\([^)]*(request\.|args\[|form\[|files\[)",
                r"os\.path\.join\s*\([^)]*(request\.|args\[|form\[)",
                r"send_file\s*\([^)]*(request\.|args\[|form\[)",
            ],
            "javascript": [
                r"fs\.(readFile|readFileSync|createReadStream)\s*\([^)]*(req\.|params\.|query\.)",
                r"res\.sendFile\s*\([^)]*(req\.|params\.)",
                r"path\.join\s*\([^)]*req\.",
            ],
        },
    },
    # 7. Insecure deserialization -------------------------------------------
    {
        "id": "insecure-deserialization",
        "title": "Insecure Deserialization",
        "severity": HIGH,
        "why": (
            "Loading untrusted data with pickle or unsafe yaml can execute "
            "arbitrary code on the server."
        ),
        "patterns": {
            "python": [
                r"pickle\.loads?\s*\(",
                r"yaml\.load\s*\((?![^)]*SafeLoader)",  # unsafe unless SafeLoader
                r"marshal\.loads?\s*\(",
                r"jsonpickle\.decode\s*\(",
            ],
            "javascript": [
                r"node-serialize",
                r"unserialize\s*\(",
            ],
        },
    },
    # 8. Missing authentication ---------------------------------------------
    # This one is checked separately because it needs the lines around a route.
    {
        "id": "missing-auth",
        "title": "Missing Authentication Check",
        "severity": MEDIUM,
        "why": (
            "The route can be reached without checking who the user is, so "
            "anyone can call it."
        ),
        "patterns": {"python": [], "javascript": []},
    },
]

# Lookup used by the special missing-auth check.
AUTH_RULE = next(rule for rule in RULES if rule["id"] == "missing-auth")

# Words that suggest a route is protected. Kept deliberately simple.
PY_AUTH_HINTS = (
    "login_required",
    "jwt_required",
    "current_user",
    "authenticate",
    "is_authenticated",
    "authorization",
    "depends(",
    "session[",
    "session.get",
    "permission",
)
JS_AUTH_HINTS = (
    "auth",
    "verifytoken",
    "passport",
    "requirelogin",
    "isauthenticated",
    "middleware",
)

# Python route decorators, e.g. @app.route("/admin") or @router.get("/x")
PY_ROUTE_RE = re.compile(r"@\w+\.(route|get|post|put|patch|delete)\s*\(")
# Express style routes, e.g. app.get("/admin", handler)
JS_ROUTE_RE = re.compile(r"\b(app|router)\.(get|post|put|patch|delete)\s*\(\s*['\"]")

# Points removed from the score for each finding.
PENALTIES = {HIGH: 15, MEDIUM: 7, LOW: 3}


# ---------------------------------------------------------------------------
# AI-code mode
# ---------------------------------------------------------------------------
# AI assistants often leave these behind: debug flags, disabled TLS checks
# and eval(). They only run when the user ticks "This code was written by AI",
# so a normal scan stays quiet.
AI_MODE_RULES = [
    {
        "id": "unsafe-eval",
        "title": "Dangerous eval/exec",
        "severity": HIGH,
        "why": (
            "eval() and exec() turn text into code, so user input becomes code "
            "an attacker controls."
        ),
        "patterns": {
            "python": [r"\b(eval|exec)\s*\("],
            "javascript": [r"\beval\s*\(", r"new\s+Function\s*\("],
        },
    },
    {
        "id": "debug-mode",
        "title": "Debug Mode Enabled",
        "severity": MEDIUM,
        "why": (
            "Debug mode leaks internals to the user and, in Flask, exposes a "
            "debugger that can run code on the server."
        ),
        "patterns": {
            "python": [r"debug\s*=\s*True"],
            "javascript": [],
        },
    },
    {
        "id": "disabled-tls-check",
        "title": "TLS Certificate Check Disabled",
        "severity": HIGH,
        "why": (
            "Turning off certificate checks makes it easy to intercept or fake "
            "the server your code talks to."
        ),
        "patterns": {
            "python": [r"verify\s*=\s*False"],
            "javascript": [
                r"rejectUnauthorized\s*:\s*false",
                r"NODE_TLS_REJECT_UNAUTHORIZED",
            ],
        },
    },
    {
        "id": "permissive-cors",
        "title": "Permissive CORS Policy",
        "severity": MEDIUM,
        "why": (
            "Allowing every origin lets any website call your API and read "
            "the answer as the logged-in user."
        ),
        "patterns": {
            "python": [
                r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]",
                r"Access-Control-Allow-Origin['\"]?\s*[,:]\s*['\"]\*",
            ],
            "javascript": [
                r"origin\s*:\s*['\"]\*['\"]",
                r"Access-Control-Allow-Origin.*\*",
            ],
        },
    },
]


# Compile every regex once at import. Matching the same patterns against
# thousands of lines is the hot loop of the scanner, so this saves work.
COMPILED_PATTERNS = {
    rule["id"]: {
        language: [re.compile(pattern) for pattern in patterns]
        for language, patterns in rule["patterns"].items()
    }
    for rule in RULES + AI_MODE_RULES
}


def _entropy(text):
    """Shannon entropy of a string, in bits per character."""
    if not text:
        return 0.0
    counts = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    length = len(text)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


# An assignment of a long string: name = "value"
STRING_ASSIGN_RE = re.compile(r"\b\w+\s*=\s*['\"]([^'\"]{20,})['\"]")


def _check_high_entropy_secrets(lines, findings, threshold=3.5):
    """
    Flag long, random looking strings.

    Keys and tokens usually have high entropy, while normal text like
    "please enter your name" does not. AI-code mode passes a lower
    threshold, so it is more aggressive.
    """
    for line_number, line in enumerate(lines, start=1):
        match = STRING_ASSIGN_RE.search(line)
        if not match:
            continue
        if _entropy(match.group(1)) >= threshold:
            findings.append(
                {
                    "type": "high-entropy-secret",
                    "title": "Possible Hardcoded Secret (high entropy)",
                    "severity": HIGH,
                    "confidence": MEDIUM,
                    "line": line_number,
                    "code": line.strip()[:300],
                    "why": (
                        "This string looks random like a key or token. If it is "
                        "a real secret, anyone with the code can use it."
                    ),
                }
            )


def _make_finding(rule, line_number, snippet):
    """Build one finding dictionary from a rule and a matching line."""
    return {
        "type": rule["id"],
        "title": rule["title"],
        "severity": rule["severity"],
        # Regex rules are decent guesses; the missing-auth heuristic is weaker.
        "confidence": LOW if rule["id"] == "missing-auth" else MEDIUM,
        "line": line_number,
        "code": snippet[:300],
        "why": rule["why"],
    }


def _check_missing_auth(lines, language, findings):
    """
    Flag routes that do not seem to check authentication.

    This is a heuristic: we look at a route definition and the next few
    lines. If none of them mention anything auth related, we warn.
    """
    if language == "python":
        route_re, hints, window_size = PY_ROUTE_RE, PY_AUTH_HINTS, 12
    else:
        route_re, hints, window_size = JS_ROUTE_RE, JS_AUTH_HINTS, 4

    for index, line in enumerate(lines):
        if not route_re.search(line):
            continue
        # Health checks and status pages are meant to be public.
        if re.search(r"['\"][^'\"]*(ping|health|status)[^'\"]*['\"]", line, re.IGNORECASE):
            continue
        window = "\n".join(lines[index : index + window_size]).lower()
        if not any(hint in window for hint in hints):
            findings.append(_make_finding(AUTH_RULE, index + 1, line.strip()))


def scan_code(code, language, ai_mode=False):
    """
    Scan a piece of code and return a list of findings.

    Parameters
    ----------
    code : str
        The full source code of the file.
    language : str
        "python" or "javascript" (a few aliases are accepted).
    ai_mode : bool
        When True, also run the stricter rules for AI-generated code
        (eval, debug mode, disabled TLS checks, high entropy secrets).

    Returns
    -------
    list[dict]
        Each finding has: type, title, severity, confidence, line, code, why.
    """
    language = (language or "python").lower()
    if language in ("js", "javascript", "node", "nodejs"):
        language = "javascript"
    else:
        language = "python"

    rules = RULES + AI_MODE_RULES if ai_mode else RULES
    lines = code.splitlines()
    findings = []

    for line_number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue

        # Skip pure comments, they are not executed.
        if language == "python" and stripped.startswith("#"):
            continue
        if language == "javascript" and stripped.startswith("//"):
            continue

        for rule in rules:
            for pattern in COMPILED_PATTERNS[rule["id"]].get(language, []):
                if pattern.search(line):
                    findings.append(_make_finding(rule, line_number, stripped))
                    break  # one finding per rule per line

    _check_missing_auth(lines, language, findings)

    # Secrets scan runs on every scan; AI-code mode just lowers the bar.
    _check_high_entropy_secrets(lines, findings, threshold=3.5 if ai_mode else 4.0)

    # Sort by line number so the results read like the file.
    findings.sort(key=lambda finding: finding["line"])
    return findings


def calculate_score(findings):
    """
    Return a security score from 0 to 100.

    We start at 100 and remove points for every finding:
    High = 15, Medium = 7, Low = 3. The score never goes below 0.
    """
    score = 100 - sum(PENALTIES.get(finding["severity"], 7) for finding in findings)
    return max(score, 0)


# ---------------------------------------------------------------------------
# Dependency scan
# ---------------------------------------------------------------------------
# OSV is a free, open vulnerability database by Google. We send it a package
# name and version and it answers with the known vulnerabilities.
OSV_API_URL = "https://api.osv.dev/v1/query"
REQUIREMENT_RE = re.compile(r"^([A-Za-z0-9_.-]+)==([0-9][^\s;#]*)")
POETRY_NAME_RE = re.compile(r'^name\s*=\s*"([^"]+)"')
POETRY_VERSION_RE = re.compile(r'^version\s*=\s*"([^"]+)"')
JSON_VERSION_RE = re.compile(r'"version":\s*"([^"]+)"')

# A lockfile can list hundreds of packages and every check is one HTTP
# request, so we stop after this many unique packages.
MAX_DEPENDENCY_CHECKS = 50


def _query_osv(name, version, ecosystem="PyPI"):
    """Ask OSV for the vulnerabilities of one package version."""
    payload = json.dumps(
        {"package": {"name": name, "ecosystem": ecosystem}, "version": version}
    ).encode("utf-8")
    request = urllib.request.Request(
        OSV_API_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        data = json.loads(response.read().decode("utf-8"))
    return data.get("vulns", [])


def parse_requirements(text):
    """Yield (name, version, line number) for pinned requirements lines."""
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = REQUIREMENT_RE.match(line)
        if match:
            yield match.group(1), match.group(2), line_number


def parse_poetry_lock(text):
    """Yield (name, version, line number) from a poetry.lock file."""
    name = version = None
    block_line = 1
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if line == "[[package]]":
            name = version = None
            block_line = line_number
        elif name is None:
            match = POETRY_NAME_RE.match(line)
            if match:
                name = match.group(1)
        elif version is None:
            match = POETRY_VERSION_RE.match(line)
            if match:
                version = match.group(1)
                yield name, version, block_line


def parse_package_lock(text):
    """Yield (name, version, line number) from a package-lock.json."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return

    # First line where each version appears, as an approximate location.
    version_lines = {}
    for line_number, line in enumerate(text.splitlines(), start=1):
        match = JSON_VERSION_RE.search(line)
        if match and match.group(1) not in version_lines:
            version_lines[match.group(1)] = line_number

    packages = data.get("packages")
    if packages:  # lockfile version 2 and 3
        for path, info in packages.items():
            if not path:
                continue  # the root project itself
            version = info.get("version")
            if not version:
                continue
            name = info.get("name") or path.split("node_modules/")[-1]
            yield name, version, version_lines.get(version, 1)
    else:  # old lockfile version 1
        for name, info in data.get("dependencies", {}).items():
            version = info.get("version")
            if version:
                yield name, version, version_lines.get(version, 1)


def _scan_packages(packages, file_name, ecosystem):
    """Check (name, version, line) tuples against OSV and build findings."""
    findings = []
    checked = set()
    for name, version, line_number in packages:
        if (name, version) in checked:
            continue  # the same package listed twice
        if len(checked) >= MAX_DEPENDENCY_CHECKS:
            findings.append(
                {
                    "type": "dependency-scan-limit",
                    "title": "Dependency Scan Limit Reached",
                    "severity": LOW,
                    "confidence": LOW,
                    "line": line_number,
                    "code": f"{name}=={version}",
                    "why": (
                        f"Only the first {MAX_DEPENDENCY_CHECKS} packages were "
                        "checked against OSV."
                    ),
                    "file": file_name,
                }
            )
            break
        checked.add((name, version))

        try:
            vulnerabilities = _query_osv(name, version, ecosystem)
        except Exception as exc:  # network down, OSV unreachable...
            findings.append(
                {
                    "type": "dependency-check-failed",
                    "title": "Dependency Check Failed",
                    "severity": LOW,
                    "confidence": LOW,
                    "line": line_number,
                    "code": f"{name}=={version}",
                    "why": f"Could not check {name} {version} against OSV: {exc}",
                    "file": file_name,
                }
            )
            break  # no point asking again if the network is down

        for vulnerability in vulnerabilities:
            vuln_id = vulnerability.get("id", "unknown")
            summary = (vulnerability.get("summary") or "known vulnerability").strip()
            findings.append(
                {
                    "type": "vulnerable-dependency",
                    "title": f"Vulnerable Dependency: {name} {version}",
                    "severity": HIGH,
                    "confidence": HIGH,
                    "line": line_number,
                    "code": f"{name}=={version}",
                    "why": (
                        f"{name} {version} has a known vulnerability "
                        f"({vuln_id}): {summary}"
                    ),
                    "file": file_name,
                }
            )
    return findings


def scan_dependencies(requirements_text, file_name="requirements.txt"):
    """
    Check every pinned package in a requirements.txt against OSV.

    Only lines like "flask==0.12.0" can be checked exactly. Ranges and
    unpinned packages are skipped because we do not know the version.
    """
    return _scan_packages(parse_requirements(requirements_text), file_name, "PyPI")


def scan_lockfile(text, file_name):
    """
    Check a poetry.lock or package-lock.json against OSV.

    Returns an empty list for any other file name.
    """
    lower = file_name.lower()
    if lower.endswith("poetry.lock"):
        return _scan_packages(parse_poetry_lock(text), file_name, "PyPI")
    if lower.endswith("package-lock.json"):
        return _scan_packages(parse_package_lock(text), file_name, "npm")
    return []


# ---------------------------------------------------------------------------
# SARIF export
# ---------------------------------------------------------------------------
# SARIF is the JSON format that GitHub code scanning, CI tools and IDEs read.
SARIF_LEVELS = {HIGH: "error", MEDIUM: "warning", LOW: "note"}
SARIF_SECURITY_SEVERITY = {HIGH: "8.0", MEDIUM: "5.0", LOW: "2.0"}


def build_sarif(findings, ai_results=None):
    """
    Turn findings into a SARIF 2.1.0 report (as a JSON string).

    ai_results is the optional {index: ai answer} dict from the app; when an
    AI explanation exists it becomes the result message.
    """
    ai_results = ai_results or {}
    rules = {}
    results = []

    for index, finding in enumerate(findings):
        ai = ai_results.get(index, {})
        rule_id = finding["type"]
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": finding["title"],
                "shortDescription": {"text": finding["why"]},
                "properties": {
                    "security-severity": SARIF_SECURITY_SEVERITY.get(
                        finding["severity"], "5.0"
                    )
                },
            },
        )

        message = finding["why"]
        if ai.get("explanation"):
            message = f"{finding['title']}: {ai['explanation']}"

        results.append(
            {
                "ruleId": rule_id,
                "level": SARIF_LEVELS.get(finding["severity"], "warning"),
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": finding.get("file") or "unknown"
                            },
                            "region": {"startLine": max(1, int(finding["line"]))},
                        }
                    }
                ],
                "properties": {
                    "severity": finding["severity"],
                    "confidence": ai.get("confidence")
                    or finding.get("confidence", MEDIUM),
                },
            }
        )

    report = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SecureScan AI",
                        "informationUri": "https://github.com/pradipbhatt/SecureScan-AI",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(report, indent=2)

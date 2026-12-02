"""Safe, non-destructive SQL Injection indicator scanner for VULNEXIS."""

import re
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse
from bs4 import BeautifulSoup
import requests

SQL_ERROR_PATTERNS = [
    (r"you have an error in your sql syntax", "MySQL syntax error"),
    (r"warning:\s*mysql|mysqli_|mysql_fetch", "MySQL driver warning"),
    (r"unclosed quotation mark after the character string", "Microsoft SQL Server syntax error"),
    (r"quoted string not properly terminated|ora-\d{4,5}", "Oracle SQL error"),
    (r"pg_query\(\)|postgresql.*error|unterminated quoted string", "PostgreSQL error"),
    (r"sqlite3\.operationalerror|sqlite error|near \".*\": syntax error", "SQLite syntax error"),
    (r"sqlstate\[\w+\]", "PDO/ODBC SQLSTATE error"),
]

SAFE_SQLI_PROBES = ["'", "' OR '1'='1"]


def _test_url_params(
    session: requests.Session,
    target_url: str,
    baseline_text: str,
    request_budget: Dict[str, int],
    timeout: int,
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    parsed = urlparse(target_url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    if not params:
        # No URL parameters found — skip blind injection attempt rather than
        # probing a fake 'id' parameter (which would create false positives on
        # any page that returns a generic error or error-like text).
        return []

    baseline_lower = baseline_text.lower()
    flagged_params = set()

    for param_name in list(params.keys())[:3]:
        if param_name in flagged_params or request_budget["remaining"] <= 0:
            continue
        for payload in SAFE_SQLI_PROBES:
            if request_budget["remaining"] <= 0:
                break
            mutated = {k: list(v) for k, v in params.items()}
            mutated[param_name] = [f"{params[param_name][0]}{payload}"]
            test_url = urlunparse(
                (parsed.scheme, parsed.netloc, parsed.path or "/", "", urlencode(mutated, doseq=True), "")
            )
            try:
                request_budget["remaining"] -= 1
                request_budget["sent"] += 1
                resp = session.get(test_url, timeout=timeout, allow_redirects=True)
            except requests.RequestException:
                continue

            body_lower = resp.text.lower()
            for pattern, label in SQL_ERROR_PATTERNS:
                if re.search(pattern, body_lower) and not re.search(pattern, baseline_lower):
                    findings.append(
                        {
                            "name": f"Potential Error-Based SQL Injection ({param_name})",
                            "category": "SQL Injection",
                            "severity": "Critical",
                            "confidence": "Potential",
                            "affected_endpoint": test_url,
                            "description": (
                                f"Supplying a harmless SQL syntax probe to query parameter '{param_name}' "
                                "triggered a database error signature in the HTTP response."
                            ),
                            "evidence": f"Detected {label} pattern when testing probe {payload!r} on parameter '{param_name}'.",
                            "impact": "Attackers may manipulate database queries to bypass authentication or exfiltrate sensitive records.",
                            "recommendation": "Use parameterized queries (prepared statements), strict input validation, and suppress raw database errors.",
                        }
                    )
                    flagged_params.add(param_name)
                    break
            if param_name in flagged_params:
                break
    return findings


def scan_sqli(
    session: requests.Session,
    url: str,
    baseline_response: requests.Response,
    request_budget: Dict[str, int],
    timeout: int = 8,
) -> List[Dict[str, Any]]:
    """Run non-destructive SQL Injection error-signature probes on URL parameters and GET forms."""
    findings = _test_url_params(session, url, baseline_response.text, request_budget, timeout)

    # Also check first GET form discovered in HTML if request budget allows
    soup = BeautifulSoup(baseline_response.text, "html.parser")
    for form in soup.find_all("form")[:2]:
        if request_budget["remaining"] <= 0:
            break
        method = (form.get("method") or "get").lower()
        if method != "get":
            continue
        inputs = [inp.get("name") for inp in form.find_all("input") if inp.get("name")]
        if not inputs:
            continue
        action = form.get("action") or url
        parsed_base = urlparse(url)
        if action.startswith("/"):
            action_url = f"{parsed_base.scheme}://{parsed_base.netloc}{action}"
        elif action.startswith(("http://", "https://")):
            action_url = action
        else:
            action_url = url
        # Ensure same-host safety (no SSRF via third-party form action)
        if urlparse(action_url).netloc.lower() != parsed_base.netloc.lower():
            continue
        query_url = f"{action_url}?{urlencode({inputs[0]: '1'})}"
        form_baseline_text = baseline_response.text
        if urlparse(action_url).path != urlparse(url).path and request_budget["remaining"] > 0:
            try:
                request_budget["remaining"] -= 1
                request_budget["sent"] += 1
                clean_resp = session.get(query_url, timeout=timeout, allow_redirects=True)
                form_baseline_text = clean_resp.text
            except requests.RequestException:
                continue
        findings.extend(_test_url_params(session, query_url, form_baseline_text, request_budget, timeout))

    return findings

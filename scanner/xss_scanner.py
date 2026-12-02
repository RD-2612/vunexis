"""Safe, non-destructive Reflected XSS indicator scanner for VULNEXIS."""

from typing import Any, Dict, List
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse
from bs4 import BeautifulSoup
import requests

XSS_CANARY = "vulnexis_probe_<vx>"


def scan_xss(
    session: requests.Session,
    url: str,
    baseline_response: requests.Response,
    request_budget: Dict[str, int],
    timeout: int = 8,
) -> List[Dict[str, Any]]:
    """Test whether harmless angle-bracket canary input is reflected unencoded in HTML responses."""
    findings: List[Dict[str, Any]] = []
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)

    targets: List[tuple] = []
    for p in list(params.keys())[:3]:
        targets.append((url, params, p))

    if not targets:
        soup = BeautifulSoup(baseline_response.text, "html.parser")
        for form in soup.find_all("form")[:2]:
            if (form.get("method") or "get").lower() != "get":
                continue
            action = form.get("action") or url
            action_url = urljoin(url, action)
            parsed_action = urlparse(action_url)
            if parsed_action.netloc.lower() != parsed.netloc.lower():
                continue
            for inp in form.find_all("input"):
                name = inp.get("name")
                if name and len(targets) < 3:
                    targets.append((action_url, parse_qs(parsed_action.query, keep_blank_values=True), name))

    tested = set()
    for target_url, base_params, param_name in targets:
        if request_budget["remaining"] <= 0:
            break
        t_parsed = urlparse(target_url)
        key = (t_parsed.path, param_name)
        if key in tested:
            continue
        tested.add(key)

        mutated = {k: list(v) for k, v in base_params.items()}
        mutated[param_name] = [XSS_CANARY]
        test_url = urlunparse(
            (t_parsed.scheme, t_parsed.netloc, t_parsed.path or "/", "", urlencode(mutated, doseq=True), "")
        )
        try:
            request_budget["remaining"] -= 1
            request_budget["sent"] += 1
            resp = session.get(test_url, timeout=timeout, allow_redirects=True)
        except requests.RequestException:
            continue

        content_type = resp.headers.get("Content-Type", "").lower()
        if "html" not in content_type:
            continue

        if XSS_CANARY in resp.text and XSS_CANARY not in baseline_response.text:
            findings.append(
                {
                    "name": f"Potential Reflected Cross-Site Scripting (XSS) via '{param_name}'",
                    "category": "Cross-Site Scripting (XSS)",
                    "severity": "High",
                    "confidence": "Potential",
                    "affected_endpoint": test_url,
                    "description": (
                        f"A benign canary string containing angle brackets in parameter '{param_name}' "
                        "was reflected back into the HTML response without HTML entity encoding."
                    ),
                    "evidence": f"Unencoded canary '{XSS_CANARY}' observed in HTML response body.",
                    "impact": "Attackers could craft malicious links that execute arbitrary JavaScript in a victim's browser session.",
                    "recommendation": "Apply context-aware HTML output encoding, validate input strictly, and enforce a Content-Security-Policy.",
                }
            )

    return findings

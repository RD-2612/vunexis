"""HTTP security headers analyzer module for VULNEXIS."""

import re
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse
from bs4 import BeautifulSoup
import requests


HEADER_CHECKS = [
    {
        "header": "Content-Security-Policy",
        "severity": "Medium",
        "name": "Missing Content-Security-Policy (CSP) Header",
        "description": "The server response does not include an enforcing Content-Security-Policy header to restrict script, style, and resource origins.",
        "impact": "Increases exposure to Cross-Site Scripting (XSS) and unauthorized third-party resource injection.",
        "recommendation": "Configure a strict Content-Security-Policy header (e.g., default-src 'self'; script-src 'self') tailored to your application.",
    },
    {
        "header": "Strict-Transport-Security",
        "severity": "Medium",
        "name": "Missing Strict-Transport-Security (HSTS) Header",
        "description": "The HTTP Strict-Transport-Security header is absent, so browsers may not enforce HTTPS-only connections.",
        "impact": "Users could be exposed to SSL stripping or protocol downgrade attacks on untrusted networks.",
        "recommendation": "Enable Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses.",
    },
    {
        "header": "X-Content-Type-Options",
        "severity": "Low",
        "name": "Missing X-Content-Type-Options Header",
        "description": "The X-Content-Type-Options: nosniff header was not returned by the server.",
        "impact": "Browsers might perform MIME-type sniffing and interpret uploaded or static content as executable scripts.",
        "recommendation": "Add the response header: X-Content-Type-Options: nosniff.",
    },
    {
        "header": "X-Frame-Options",
        "severity": "Medium",
        "name": "Missing X-Frame-Options Header (Clickjacking Risk)",
        "description": "Neither X-Frame-Options nor a CSP frame-ancestors directive was detected.",
        "impact": "Attackers may embed the application inside an invisible iframe to trick users into unintended actions (Clickjacking).",
        "recommendation": "Set X-Frame-Options: DENY or SAMEORIGIN, and/or define CSP frame-ancestors 'self'.",
    },
    {
        "header": "Referrer-Policy",
        "severity": "Low",
        "name": "Missing Referrer-Policy Header",
        "description": "The server does not specify a Referrer-Policy header or HTML meta referrer tag.",
        "impact": "Sensitive URL query parameters or internal paths may leak to third-party sites in the HTTP Referer header.",
        "recommendation": "Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
    },
]


def _extract_html_security_meta(response: requests.Response) -> Dict[str, str]:
    """Read HTML <meta> security equivalents (referrer, http-equiv CSP) if HTML."""
    ctype = (response.headers.get("Content-Type") or "").lower()
    if "html" not in ctype or not response.text:
        return {}
    meta_vals: Dict[str, str] = {}
    try:
        soup = BeautifulSoup(response.text[:150000], "html.parser")
        ref_tag = soup.find("meta", attrs={"name": re.compile(r"^referrer$", re.I)})
        if ref_tag and ref_tag.get("content"):
            meta_vals["referrer"] = str(ref_tag["content"]).strip()
        csp_tag = soup.find("meta", attrs={"http-equiv": re.compile(r"^content-security-policy$", re.I)})
        if csp_tag and csp_tag.get("content"):
            meta_vals["csp"] = str(csp_tag["content"]).strip()
    except Exception:
        pass
    return meta_vals


def analyze_headers(url: str, response: requests.Response) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Inspect HTTP response headers and HTML meta security tags."""
    findings: List[Dict[str, Any]] = []
    header_results: List[Dict[str, Any]] = []
    headers = {k.lower(): v for k, v in response.headers.items()}
    meta_tags = _extract_html_security_meta(response)

    csp_value = headers.get("content-security-policy", "").strip() or meta_tags.get("csp", "")
    csp_report_only = headers.get("content-security-policy-report-only", "").strip()
    is_https = urlparse(url).scheme == "https"

    for check in HEADER_CHECKS:
        header_name = check["header"]
        key = header_name.lower()
        val = headers.get(key, "").strip()
        is_present = bool(val)

        if key == "content-security-policy" and not is_present and meta_tags.get("csp"):
            is_present = True
            val = f"HTML <meta> CSP: {meta_tags['csp']}"

        if key == "content-security-policy" and not is_present and csp_report_only:
            header_results.append(
                {
                    "header": header_name,
                    "present": True,
                    "value": f"Report-Only: {csp_report_only[:120]}",
                    "severity": "Informational",
                }
            )
            findings.append(
                {
                    "name": "Content-Security-Policy (CSP) in Report-Only Mode",
                    "category": "Security Headers",
                    "severity": "Informational",
                    "confidence": "Confirmed",
                    "affected_endpoint": url,
                    "description": (
                        "The site sends Content-Security-Policy-Report-Only, which monitors script/resource violations "
                        "without actively blocking them yet."
                    ),
                    "evidence": f"Content-Security-Policy-Report-Only: {csp_report_only[:160]}",
                    "impact": "Violations are logged rather than blocked; promoting to enforcing CSP adds active protection.",
                    "recommendation": "Once violation logs are clean, promote Content-Security-Policy-Report-Only to Content-Security-Policy.",
                }
            )
            continue

        if key == "x-frame-options" and not is_present and "frame-ancestors" in csp_value.lower():
            is_present = True
            val = "Protected via CSP frame-ancestors"

        if key == "referrer-policy" and not is_present and meta_tags.get("referrer"):
            is_present = True
            val = f'HTML <meta name="referrer" content="{meta_tags["referrer"]}">'

        if key == "strict-transport-security" and not is_https:
            header_results.append(
                {
                    "header": header_name,
                    "present": False,
                    "value": "N/A — target not on HTTPS",
                    "severity": check["severity"],
                }
            )
            continue

        header_results.append(
            {
                "header": header_name,
                "present": is_present,
                "value": val[:140] if val else "Missing",
                "severity": check["severity"],
            }
        )

        if not is_present:
            findings.append(
                {
                    "name": check["name"],
                    "category": "Security Headers",
                    "severity": check["severity"],
                    "confidence": "Confirmed",
                    "affected_endpoint": url,
                    "description": check["description"],
                    "evidence": f"Header '{header_name}' missing from HTTP {response.status_code} response.",
                    "impact": check["impact"],
                    "recommendation": check["recommendation"],
                }
            )

    perm_val = headers.get("permissions-policy", "").strip()
    header_results.append(
        {
            "header": "Permissions-Policy",
            "present": bool(perm_val),
            "value": perm_val[:140] if perm_val else "Not set (optional)",
            "severity": "Informational",
        }
    )

    server_banner = headers.get("server", "").strip()
    powered_by = headers.get("x-powered-by", "").strip()
    has_server_version = bool(re.search(r"/\d", server_banner))
    if has_server_version or powered_by:
        disclosed = []
        if has_server_version:
            disclosed.append(f"Server: {server_banner}")
        if powered_by:
            disclosed.append(f"X-Powered-By: {powered_by}")
        findings.append(
            {
                "name": "Server Technology Banner Disclosure",
                "category": "Security Headers",
                "severity": "Informational",
                "confidence": "Confirmed",
                "affected_endpoint": url,
                "description": "The web server advertises software or framework version details in HTTP response headers.",
                "evidence": "; ".join(disclosed),
                "impact": "Helps attackers fingerprint exact server versions to look up known CVEs.",
                "recommendation": "Suppress or minimize Server version numbers and X-Powered-By headers in your web server configuration.",
            }
        )

    return findings, header_results

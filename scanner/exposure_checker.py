"""Directory and sensitive file exposure checker for VULNEXIS."""

from typing import Any, Dict, List
from urllib.parse import urlparse
import requests

SENSITIVE_PATHS = [
    (".env", "High", "Exposed Environment Configuration File (.env)", "Environment files often store database credentials and API keys."),
    (".git/HEAD", "High", "Exposed Git Repository Metadata (.git/HEAD)", "Public .git directories can allow source code reconstruction."),
    ("backup.zip", "High", "Accessible Backup Archive (backup.zip)", "Publicly downloadable archive backups may leak source code or database dumps."),
    ("config.php.bak", "High", "Exposed Backup Configuration File (config.php.bak)", "Backup config files are often served as plain text instead of executed."),
    ("phpinfo.php", "Medium", "Exposed PHP Diagnostics Page (phpinfo.php)", "Discloses server paths, PHP extensions, and environment details."),
    ("admin/", "Informational", "Publicly Reachable Admin Endpoint (/admin/)", "Administrative portal path responded with HTTP 200 OK."),
    ("robots.txt", "Informational", "Robots Exclusion File Present (/robots.txt)", "Review robots.txt to ensure sensitive internal paths are not inadvertently listed."),
]

DIR_LISTING_MARKERS = ["index of /", "directory listing for", "parent directory</a>"]

import random
import string


def _soft_404_probe(
    session: requests.Session,
    base_url: str,
    request_budget: Dict[str, int],
    timeout: int,
) -> bool:
    """Detect servers that answer every path with HTTP 200 (soft 404s / catch-alls).

    If a clearly non-existent random path also returns 200, then a 200 on a
    'sensitive' path proves nothing and reporting it would be a false positive.
    Returns True when the server is unreliable for 200-based evidence.
    """
    rand = "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
    probe_url = f"{base_url}/{rand}-{rand}"
    try:
        request_budget["remaining"] -= 1
        request_budget["sent"] += 1
        resp = session.head(probe_url, timeout=timeout, allow_redirects=False)
        if resp.status_code == 405 and request_budget["remaining"] > 0:
            request_budget["remaining"] -= 1
            request_budget["sent"] += 1
            resp = session.get(probe_url, timeout=timeout, allow_redirects=False, stream=True)
            resp.close()
    except requests.RequestException:
        return False
    return resp.status_code == 200


def check_exposures(
    session: requests.Session,
    url: str,
    baseline_response: requests.Response,
    request_budget: Dict[str, int],
    timeout: int = 8,
) -> List[Dict[str, Any]]:
    """Check for directory listing and commonly exposed sensitive files without downloading secrets."""
    findings: List[Dict[str, Any]] = []
    parsed = urlparse(url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"

    # 0. Soft-404 detection: skip exposure reporting on catch-all servers.
    is_soft_404_server = request_budget["remaining"] > 0 and _soft_404_probe(
        session, base_url, request_budget, timeout
    )

    # 1. Directory listing check on target URL
    body_lower = baseline_response.text.lower()
    if any(marker in body_lower for marker in DIR_LISTING_MARKERS):
        findings.append(
            {
                "name": "Directory Listing Enabled",
                "category": "Exposed Files & Directories",
                "severity": "Medium",
                "confidence": "Confirmed",
                "affected_endpoint": url,
                "description": "The web server returns an auto-generated directory index listing files and folders.",
                "evidence": "Response HTML contains standard directory index signature ('Index of /').",
                "impact": "Allows attackers to enumerate internal files, scripts, and backups directly.",
                "recommendation": "Disable directory auto-indexing in your web server configuration (e.g., Options -Indexes).",
            }
        )

    # 2. Non-destructive HEAD/lightweight status check on common sensitive paths
    for rel_path, severity, title, summary in SENSITIVE_PATHS:
        if request_budget["remaining"] <= 0:
            break
        probe_url = f"{base_url}/{rel_path}"
        try:
            request_budget["remaining"] -= 1
            request_budget["sent"] += 1
            resp = session.head(probe_url, timeout=timeout, allow_redirects=False)
            # Fallback to range/streamed GET only if HEAD is unsupported (405)
            if resp.status_code == 405 and request_budget["remaining"] > 0:
                request_budget["remaining"] -= 1
                request_budget["sent"] += 1
                resp = session.get(probe_url, timeout=timeout, allow_redirects=False, stream=True)
                resp.close()
        except requests.RequestException:
            continue

        if resp.status_code == 200:
            content_type = resp.headers.get("Content-Type", "unknown")
            # Avoid false positives from custom soft-404 HTML pages for non-HTML artifacts
            if rel_path in {".env", ".git/HEAD", "backup.zip", "config.php.bak"} and "text/html" in content_type.lower():
                continue
            # Catch-all server: every path answers 200, so 200 alone is not evidence
            if is_soft_404_server and rel_path != "robots.txt":
                continue
            findings.append(
                {
                    "name": title,
                    "category": "Exposed Files & Directories",
                    "severity": severity,
                    "confidence": "Potential" if rel_path != "robots.txt" else "Confirmed",
                    "affected_endpoint": probe_url,
                    "description": f"{summary} VULNEXIS verified only the HTTP status without downloading sensitive file contents.",
                    "evidence": f"HEAD/GET {probe_url} returned HTTP 200 OK (Content-Type: {content_type}).",
                    "impact": "Exposed configuration or backup artifacts can reveal credentials, source code, or internal architecture.",
                    "recommendation": "Restrict public access to sensitive files via web server deny rules and remove backup files from the web root.",
                }
            )

    return findings

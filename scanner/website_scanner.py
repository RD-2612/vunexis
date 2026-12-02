""""Orchestrator for automated web vulnerability checks in VULNEXIS."""

import time
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import requests

from database import add_vulnerabilities, complete_scan, log_event, update_scan_progress
from scanner.exposure_checker import check_exposures
from scanner.header_analyzer import analyze_headers
from scanner.http_checker import check_http_configuration
from scanner.risk_analyzer import classify_and_score
from scanner.sqli_scanner import scan_sqli
from scanner.ssl_analyzer import analyze_ssl
from scanner.xss_scanner import scan_xss

REQUEST_TIMEOUT = 8
MAX_REQUESTS_PER_SCAN = 35
MAX_CRAWL_ENDPOINTS = 3
# Browser-compatible User-Agent ensures servers/CDNs (e.g. Google) return real
# browser security headers and HTTPS redirects rather than legacy bot pages.
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 VULNEXIS/1.1"
)

# In-process cancellation registry (scan workers run in the same process
# as the Flask app, so a simple set is sufficient).
_CANCELLED_SCANS: Set[int] = set()


def request_scan_cancel(scan_id: int) -> bool:
    """Mark a running scan as cancelled. The worker checks this between steps."""
    if scan_id in _CANCELLED_SCANS:
        return True
    _CANCELLED_SCANS.add(scan_id)
    return True


def _is_cancelled(scan_id: int) -> bool:
    if scan_id in _CANCELLED_SCANS:
        _CANCELLED_SCANS.discard(scan_id)
        return True
    return False


class _ScanCancelled(Exception):
    """Raised internally when the user cancels a running scan."""

CHECK_DEFINITIONS = [
    ("reachability", "Target Reachability & Endpoint Discovery"),
    ("ssl", "SSL/TLS Certificate & Encryption Check"),
    ("headers", "HTTP Security Headers Analysis"),
    ("http", "HTTP Configuration & Cookie Security"),
    ("sqli", "SQL Injection Indicator Scan"),
    ("xss", "Reflected XSS Indicator Scan"),
    ("exposure", "Directory & Sensitive File Exposure"),
]


def initial_check_list(selected_modules: Optional[List[str]] = None) -> List[Dict[str, str]]:
    """Build initial check status list for live UI progress tracking."""
    enabled = set(selected_modules) if selected_modules else {key for key, _ in CHECK_DEFINITIONS}
    enabled.add("reachability")
    return [
        {
            "key": key,
            "label": label,
            "status": "pending" if key in enabled else "skipped",
        }
        for key, label in CHECK_DEFINITIONS
    ]


def _set_check_status(checks: List[Dict[str, str]], key: str, status: str) -> None:
    for item in checks:
        if item["key"] == key:
            item["status"] = status
            break


def _discover_same_origin_endpoints(base_url: str, html_text: str) -> List[str]:
    """Extract up to MAX_CRAWL_ENDPOINTS same-origin links with query params or subpaths."""
    parsed_base = urlparse(base_url)
    soup = BeautifulSoup(html_text, "html.parser")
    seen = {base_url}
    candidates: List[str] = []

    for anchor in soup.find_all("a", href=True):
        href = anchor["href"].strip()
        if not href or href.startswith(("#", "mailto:", "javascript:", "tel:")):
            continue
        resolved = urljoin(base_url, href)
        parsed = urlparse(resolved)
        if parsed.scheme not in {"http", "https"}:
            continue
        # Strictly enforce same host/port to prevent off-site or SSRF crawling
        if parsed.netloc.lower() != parsed_base.netloc.lower():
            continue
        clean_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}" + (f"?{parsed.query}" if parsed.query else "")
        if clean_url in seen:
            continue
        seen.add(clean_url)
        # Prioritize parameterized URLs first
        if parsed.query:
            candidates.insert(0, clean_url)
        else:
            candidates.append(clean_url)
        if len(candidates) >= MAX_CRAWL_ENDPOINTS * 2:
            break

    return candidates[:MAX_CRAWL_ENDPOINTS]


def _deduplicate_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    unique: List[Dict[str, Any]] = []
    for item in findings:
        key = (item.get("name"), item.get("affected_endpoint"))
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def run_scan_job(scan_id: int, target_url: str, selected_modules: Optional[List[str]] = None) -> None:
    """Execute enabled security checks sequentially with strict timeout and request caps."""
    start_time = time.monotonic()
    checks = initial_check_list(selected_modules)
    enabled = {c["key"] for c in checks if c["status"] != "skipped"}
    request_budget = {"remaining": MAX_REQUESTS_PER_SCAN, "sent": 0}
    findings: List[Dict[str, Any]] = []
    header_results: List[Dict[str, Any]] = []
    ssl_details: Dict[str, Any] = {}
    http_status: Optional[int] = None
    ssl_status = "Not Checked"

    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"})

    log_event("SCAN_STARTED", target_url, f"Started automated scan #{scan_id}.", scan_id=scan_id)

    try:
        # 1. Reachability, Baseline Fetch & Same-Origin Endpoint Discovery
        if _is_cancelled(scan_id):
            raise _ScanCancelled()
        _set_check_status(checks, "reachability", "running")
        update_scan_progress(scan_id, 10, "Checking target reachability & crawling links", checks, request_budget["sent"])

        request_budget["remaining"] -= 1
        request_budget["sent"] += 1
        baseline_resp = session.get(target_url, timeout=REQUEST_TIMEOUT, allow_redirects=True)
        http_status = baseline_resp.status_code

        discovered_urls = [baseline_resp.url]
        discovered_urls.extend(_discover_same_origin_endpoints(baseline_resp.url, baseline_resp.text))
        _set_check_status(checks, "reachability", "completed")

        steps = [
            ("ssl", 24, "Analyzing SSL/TLS certificate & cipher"),
            ("headers", 38, "Inspecting HTTP security headers"),
            ("http", 52, "Checking HTTP redirects & cookies"),
            ("sqli", 68, "Running safe SQL Injection checks across endpoints"),
            ("xss", 82, "Running safe Reflected XSS checks across endpoints"),
            ("exposure", 93, "Checking exposed files & directories"),
        ]

        for key, pct, label in steps:
            if key not in enabled:
                continue
            if _is_cancelled(scan_id):
                raise _ScanCancelled()
            _set_check_status(checks, key, "running")
            update_scan_progress(scan_id, pct, label, checks, request_budget["sent"])

            if key == "ssl":
                # Pass whether the main HTTPS baseline fetch itself verified OK
                # (via requests+certifi) so ssl_analyzer can suppress false
                # "Invalid Certificate" findings when only the raw-socket probe
                # fails (common on Windows due to incomplete system trust store).
                https_ok = baseline_resp.url.startswith("https://") and not baseline_resp.is_redirect
                ssl_findings, ssl_status, ssl_details = analyze_ssl(
                    baseline_resp.url, timeout=REQUEST_TIMEOUT, https_fetch_verified=https_ok
                )
                findings.extend(ssl_findings)
            elif key == "headers":
                hdr_findings, header_results = analyze_headers(baseline_resp.url, baseline_resp)
                findings.extend(hdr_findings)
            elif key == "http":
                findings.extend(
                    check_http_configuration(session, target_url, baseline_resp, request_budget, timeout=REQUEST_TIMEOUT)
                )
            elif key == "sqli":
                for ep in discovered_urls:
                    if request_budget["remaining"] <= 0:
                        break
                    ep_resp = baseline_resp
                    if ep != baseline_resp.url:
                        try:
                            request_budget["remaining"] -= 1
                            request_budget["sent"] += 1
                            ep_resp = session.get(ep, timeout=REQUEST_TIMEOUT, allow_redirects=True)
                        except requests.RequestException:
                            continue
                    findings.extend(
                        scan_sqli(session, ep, ep_resp, request_budget, timeout=REQUEST_TIMEOUT)
                    )
            elif key == "xss":
                for ep in discovered_urls:
                    if request_budget["remaining"] <= 0:
                        break
                    ep_resp = baseline_resp
                    if ep != baseline_resp.url:
                        try:
                            request_budget["remaining"] -= 1
                            request_budget["sent"] += 1
                            ep_resp = session.get(ep, timeout=REQUEST_TIMEOUT, allow_redirects=True)
                        except requests.RequestException:
                            continue
                    findings.extend(
                        scan_xss(session, ep, ep_resp, request_budget, timeout=REQUEST_TIMEOUT)
                    )
            elif key == "exposure":
                findings.extend(
                    check_exposures(session, baseline_resp.url, baseline_resp, request_budget, timeout=REQUEST_TIMEOUT)
                )

            _set_check_status(checks, key, "completed")
            update_scan_progress(scan_id, pct + 3, label, checks, request_budget["sent"])

        deduped = _deduplicate_findings(findings)
        sorted_findings, score, grade, summary = classify_and_score(deduped)
        add_vulnerabilities(scan_id, sorted_findings)
        duration = time.monotonic() - start_time
        complete_scan(
            scan_id=scan_id,
            status="completed",
            security_score=score,
            risk_grade=grade,
            assessment_summary=summary,
            checks=checks,
            requests_sent=request_budget["sent"],
            duration_seconds=duration,
            http_status=http_status,
            ssl_status=ssl_status,
            header_results=header_results,
            ssl_details=ssl_details,
        )
        log_event(
            "SCAN_COMPLETED",
            target_url,
            f"Scan #{scan_id} completed with {len(sorted_findings)} finding(s), score {score}/100 ({grade}).",
            scan_id=scan_id,
        )
    except _ScanCancelled:
        duration = time.monotonic() - start_time
        for item in checks:
            if item["status"] in {"pending", "running"}:
                item["status"] = "skipped"
        complete_scan(
            scan_id=scan_id,
            status="cancelled",
            security_score=0,
            risk_grade="—",
            assessment_summary="Scan cancelled by the user before completion.",
            checks=checks,
            requests_sent=request_budget["sent"],
            duration_seconds=duration,
            http_status=http_status,
            ssl_status=ssl_status,
            error_message="Cancelled by user.",
        )
        log_event("SCAN_CANCELLED", target_url, f"Scan #{scan_id} was cancelled by the user.", scan_id=scan_id)
    except requests.RequestException as exc:
        _set_check_status(checks, "reachability", "failed")
        duration = time.monotonic() - start_time
        err_msg = f"Target unreachable or request timed out: {exc}"
        complete_scan(
            scan_id=scan_id,
            status="failed",
            security_score=0,
            risk_grade="N/A",
            assessment_summary="Scan failed because the target could not be reached safely.",
            checks=checks,
            requests_sent=request_budget["sent"],
            duration_seconds=duration,
            http_status=http_status,
            ssl_status=ssl_status,
            error_message=err_msg,
        )
        log_event("SCAN_FAILED", target_url, err_msg, scan_id=scan_id)
    except Exception as exc:
        duration = time.monotonic() - start_time
        err_msg = f"Unexpected scanner error: {exc}"
        complete_scan(
            scan_id=scan_id,
            status="failed",
            security_score=0,
            risk_grade="N/A",
            assessment_summary="Scan terminated due to an internal error.",
            checks=checks,
            requests_sent=request_budget["sent"],
            duration_seconds=duration,
            http_status=http_status,
            ssl_status=ssl_status,
            error_message=err_msg,
        )
        log_event("SCAN_ERROR", target_url, err_msg, scan_id=scan_id)
    finally:
        session.close()

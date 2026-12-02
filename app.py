"""Flask application server and REST API for VULNEXIS."""

import json
import re
import threading
from urllib.parse import urlparse
from flask import Flask, Response, jsonify, make_response, render_template, request

from database import (
    add_vulnerabilities,
    complete_scan,
    count_running_scans,
    create_scan,
    delete_scan,
    get_scan,
    init_db,
    list_logs,
    list_scans,
    log_event,
)
from scanner.risk_analyzer import classify_and_score
from scanner.url_validator import validate_target_url
from scanner.website_scanner import initial_check_list, request_scan_cancel, run_scan_job

try:
    from report_generator import generate_pdf_report

    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False

MAX_CONCURRENT_SCANS = 2

app = Flask(__name__, static_folder="static", template_folder=".")
app.config["TEMPLATES_AUTO_RELOAD"] = True
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
init_db()


@app.after_request
def disable_cache(response):
    """Prevent stale browser caching of HTML/CSS/JS during local development."""
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return response


@app.route("/")
def index():
    """Serve the VULNEXIS web dashboard."""
    return render_template("index.html")


@app.route("/lab/demo")
def practice_lab_demo():
    """Safe, intentional educational demo page for local-lab scanning demonstrations."""
    q_val = request.args.get("q", "")
    item_id = request.args.get("id", "1")
    extra = ""
    if q_val:
        # Intentional unencoded reflection strictly on this isolated local lab endpoint
        extra += f"<p class='search-echo'>Showing lab results for: {q_val}</p>"
    if "'" in item_id:
        extra += "<p class='db-err'>Warning: You have an error in your SQL syntax near '''</p>"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>VULNEXIS Practice Lab</title></head>
<body>
  <h1>VULNEXIS Safe Practice Lab Store</h1>
  <p>This isolated local page intentionally simulates common misconfigurations for authorized testing.</p>
  <form method="get" action="/lab/demo">
    <input type="text" name="q" placeholder="Search lab catalog..." />
    <button type="submit">Search</button>
  </form>
  <a href="/lab/demo?id=1">Sample Item #1</a> |
  <a href="/lab/demo?q=laptop">Sample Search</a>
  {extra}
</body>
</html>"""
    resp = make_response(html, 200)
    resp.headers["Set-Cookie"] = "lab_session=demo123"
    resp.headers["X-Powered-By"] = "VULNEXIS-Lab-Server"
    return resp


@app.route("/api/health", methods=["GET"])
def api_health():
    """Health check endpoint confirming Flask backend and PDF engine availability."""
    return jsonify({"status": "ok", "service": "VULNEXIS", "pdf_enabled": REPORTLAB_AVAILABLE})


@app.route("/api/scans", methods=["GET"])
def api_list_scans():
    """Return scan history ordered newest-first."""
    return jsonify({"scans": list_scans()})


@app.route("/api/scans", methods=["POST"])
def api_start_scan():
    """Validate target URL, enforce authorization & SSRF rules, and launch scan worker."""
    payload = request.get_json(silent=True) or {}
    raw_url = str(payload.get("url", "")).strip()
    authorized = bool(payload.get("authorized", False))
    allow_local_lab = bool(payload.get("allow_local_lab", False))
    modules = payload.get("modules")

    if not authorized:
        return jsonify({"error": "You must confirm explicit authorization to scan this website."}), 400

    if count_running_scans() >= MAX_CONCURRENT_SCANS:
        return jsonify({"error": "Another scan is already running. Please wait for it to finish."}), 429

    validation = validate_target_url(raw_url, allow_local_lab=allow_local_lab)
    if not validation.valid:
        log_event("URL_BLOCKED", raw_url or "(empty)", validation.error)
        return jsonify({"error": validation.error}), 400

    checks = initial_check_list(modules if isinstance(modules, list) else None)
    scan_id = create_scan(raw_url, validation.normalized_url, checks)

    worker = threading.Thread(
        target=run_scan_job,
        args=(scan_id, validation.normalized_url, modules if isinstance(modules, list) else None),
        daemon=True,
    )
    worker.start()

    return jsonify({"scan_id": scan_id, "normalized_url": validation.normalized_url, "status": "running"}), 202


@app.route("/api/scans/sample", methods=["POST"])
def api_create_sample_scan():
    """Create a realistic sample assessment record in SQLite for demonstration."""
    target = "https://demo-store.vulnexis-lab.example"
    checks = initial_check_list()
    for c in checks:
        c["status"] = "completed"

    sample_findings = [
        {
            "name": "Potential Error-Based SQL Injection (product_id)",
            "category": "SQL Injection",
            "severity": "Critical",
            "confidence": "Potential",
            "affected_endpoint": f"{target}/catalog?product_id=12'",
            "description": "Supplying a harmless single-quote probe to parameter 'product_id' triggered a SQL syntax error pattern in the response.",
            "evidence": "Detected SQLite/MySQL syntax error signature when testing probe \"'\" on parameter 'product_id'.",
            "impact": "Attackers could manipulate backend SQL queries to bypass authentication or read confidential customer tables.",
            "recommendation": "Use parameterized queries (prepared statements) for all database operations and disable verbose SQL errors.",
        },
        {
            "name": "Potential Reflected Cross-Site Scripting (XSS) via 'search'",
            "category": "Cross-Site Scripting (XSS)",
            "severity": "High",
            "confidence": "Potential",
            "affected_endpoint": f"{target}/search?q=vulnexis_probe_%3Cvx%3E",
            "description": "Benign angle-bracket probe input in 'q' was reflected into the HTML document without output encoding.",
            "evidence": "Unencoded canary 'vulnexis_probe_<vx>' observed inside search results heading.",
            "impact": "Crafted phishing links could run arbitrary JavaScript inside a logged-in user's browser.",
            "recommendation": "Apply context-aware HTML entity encoding on all reflected user input and deploy a strict Content-Security-Policy.",
        },
        {
            "name": "Exposed Environment Configuration File (.env)",
            "category": "Exposed Files & Directories",
            "severity": "High",
            "confidence": "Potential",
            "affected_endpoint": f"{target}/.env",
            "description": "The web server responded with HTTP 200 OK for /.env. VULNEXIS checked status only without downloading contents.",
            "evidence": f"HEAD {target}/.env returned HTTP 200 OK (Content-Type: text/plain).",
            "impact": "Environment files often contain database passwords, JWT secrets, and third-party API keys.",
            "recommendation": "Block public access to dotfiles (.env, .git) at the web server level and rotate any exposed secrets.",
        },
        {
            "name": "Missing Content-Security-Policy (CSP) Header",
            "category": "Security Headers",
            "severity": "Medium",
            "confidence": "Confirmed",
            "affected_endpoint": target,
            "description": "The server response does not include a Content-Security-Policy header to restrict script and resource origins.",
            "evidence": "Header 'Content-Security-Policy' missing from HTTP 200 response.",
            "impact": "Increases blast radius of Cross-Site Scripting and unauthorized script injection.",
            "recommendation": "Configure Content-Security-Policy: default-src 'self'; script-src 'self'.",
        },
        {
            "name": "Missing Strict-Transport-Security (HSTS) Header",
            "category": "Security Headers",
            "severity": "Medium",
            "confidence": "Confirmed",
            "affected_endpoint": target,
            "description": "Strict-Transport-Security header is absent from HTTPS responses.",
            "evidence": "Header 'Strict-Transport-Security' missing from HTTP 200 response.",
            "impact": "Browsers may allow initial plain-HTTP connections susceptible to SSL stripping.",
            "recommendation": "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
        },
        {
            "name": "Insecure Cookie Configuration (session_id)",
            "category": "HTTP Configuration",
            "severity": "Medium",
            "confidence": "Confirmed",
            "affected_endpoint": f"{target}/login",
            "description": "Cookie 'session_id' is missing HttpOnly and SameSite security attributes.",
            "evidence": "Set-Cookie header observed without HttpOnly, SameSite.",
            "impact": "Allows client-side scripts to read session identifiers or weakens CSRF protections.",
            "recommendation": "Mark session cookies with Secure, HttpOnly, and SameSite=Lax.",
        },
        {
            "name": "Missing X-Content-Type-Options Header",
            "category": "Security Headers",
            "severity": "Low",
            "confidence": "Confirmed",
            "affected_endpoint": target,
            "description": "The X-Content-Type-Options: nosniff header was not returned.",
            "evidence": "Header 'X-Content-Type-Options' missing from HTTP 200 response.",
            "impact": "Browsers may MIME-sniff responses into executable content types.",
            "recommendation": "Add X-Content-Type-Options: nosniff to all responses.",
        },
        {
            "name": "Server Technology Banner Disclosure",
            "category": "Security Headers",
            "severity": "Informational",
            "confidence": "Confirmed",
            "affected_endpoint": target,
            "description": "Server response headers disclose software version details.",
            "evidence": "Server: nginx/1.18.0; X-Powered-By: Express",
            "impact": "Assists attackers in fingerprinting web server software.",
            "recommendation": "Disable X-Powered-By and suppress detailed Server version tokens.",
        },
    ]

    sample_headers = [
        {"header": "Content-Security-Policy", "present": False, "value": "Missing", "severity": "Medium"},
        {"header": "Strict-Transport-Security", "present": False, "value": "Missing", "severity": "Medium"},
        {"header": "X-Content-Type-Options", "present": False, "value": "Missing", "severity": "Low"},
        {"header": "X-Frame-Options", "present": True, "value": "SAMEORIGIN", "severity": "Medium"},
        {"header": "Referrer-Policy", "present": True, "value": "strict-origin-when-cross-origin", "severity": "Low"},
        {"header": "Permissions-Policy", "present": False, "value": "Not set (optional)", "severity": "Informational"},
    ]

    sample_ssl = {
        "enabled": True,
        "protocol": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "issuer": "Let's Encrypt, R10",
        "subject": "demo-store.vulnexis-lab.example",
        "expires_at": "Jun 28 23:59:59 2027 GMT",
        "days_remaining": 214,
    }

    sorted_findings, score, grade, summary = classify_and_score(sample_findings)
    scan_id = create_scan(target, target, checks)
    add_vulnerabilities(scan_id, sorted_findings)
    complete_scan(
        scan_id=scan_id,
        status="completed",
        security_score=score,
        risk_grade=grade,
        assessment_summary=f"[Sample Assessment] {summary}",
        checks=checks,
        requests_sent=24,
        duration_seconds=3.84,
        http_status=200,
        ssl_status="Valid (TLSv1.3, 214d left)",
        header_results=sample_headers,
        ssl_details=sample_ssl,
    )
    log_event("SAMPLE_LOADED", target, f"Loaded sample assessment #{scan_id}.", scan_id=scan_id)
    return jsonify({"scan": get_scan(scan_id)}), 201


@app.route("/api/scans/<int:scan_id>/cancel", methods=["POST"])
def api_cancel_scan(scan_id: int):
    """Request cancellation of a running scan. The worker checks between steps."""
    scan = get_scan(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found."}), 404
    if scan.get("status") != "running":
        return jsonify({"error": "Scan is not running."}), 409
    request_scan_cancel(scan_id)
    log_event("SCAN_CANCEL_REQUESTED", scan.get("normalized_url", ""), f"User requested cancellation of scan #{scan_id}.", scan_id=scan_id)
    return jsonify({"cancelled": True, "scan_id": scan_id}), 202


@app.route("/api/scans/<int:scan_id>", methods=["GET"])
def api_get_scan(scan_id: int):
    """Fetch complete details for a single scan."""
    scan = get_scan(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found."}), 404
    return jsonify({"scan": scan})


@app.route("/api/scans/<int:scan_id>", methods=["DELETE"])
def api_delete_scan(scan_id: int):
    """Delete a stored scan from SQLite history."""
    scan = get_scan(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found."}), 404
    delete_scan(scan_id)
    log_event("SCAN_DELETED", scan.get("normalized_url", ""), f"Deleted scan #{scan_id} from history.")
    return jsonify({"deleted": True, "scan_id": scan_id})


def _build_report_filename(scan: dict, ext: str) -> str:
    """Build a descriptive filename containing the scanned website name (e.g. VULNEXIS_instagram_report_scan_3.pdf)."""
    raw_url = scan.get("normalized_url") or scan.get("target_url") or "website"
    parsed = urlparse(raw_url)
    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    if "/lab/demo" in (parsed.path or ""):
        site_slug = "practice_lab"
    elif host in {"127.0.0.1", "localhost", "::1"}:
        site_slug = "localhost"
    elif "." in host:
        site_slug = host.split(".")[0]
    else:
        site_slug = host or "website"
    safe_slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", site_slug).strip("_") or "website"
    return f"VULNEXIS_{safe_slug}_report_scan_{scan['id']}.{ext}"


@app.route("/api/scans/<int:scan_id>/json", methods=["GET"])
def api_download_json(scan_id: int):
    """Export a scan report as a downloadable JSON file."""
    scan = get_scan(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found."}), 404
    filename = _build_report_filename(scan, "json")
    return Response(
        json.dumps(scan, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@app.route("/api/scans/compare", methods=["GET"])
def api_compare_scans():
    """Compare two scans to show resolved, persistent, and newly introduced findings."""
    base_id = request.args.get("base", type=int)
    target_id = request.args.get("target", type=int)
    if not base_id or not target_id:
        return jsonify({"error": "Provide 'base' and 'target' scan IDs."}), 400

    base_scan = get_scan(base_id)
    target_scan = get_scan(target_id)
    if not base_scan or not target_scan:
        return jsonify({"error": "One or both scans could not be found."}), 404

    base_names = {v["name"]: v for v in base_scan["vulnerabilities"]}
    target_names = {v["name"]: v for v in target_scan["vulnerabilities"]}

    resolved = [v for k, v in base_names.items() if k not in target_names]
    persistent = [v for k, v in target_names.items() if k in base_names]
    introduced = [v for k, v in target_names.items() if k not in base_names]

    return jsonify(
        {
            "base": base_scan,
            "target": target_scan,
            "resolved": resolved,
            "persistent": persistent,
            "introduced": introduced,
            "score_delta": target_scan["security_score"] - base_scan["security_score"],
        }
    )


@app.route("/api/scans/<int:scan_id>/pdf", methods=["GET"])
def api_download_pdf(scan_id: int):
    """Generate and return a downloadable PDF vulnerability report."""
    scan = get_scan(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found."}), 404
    if not REPORTLAB_AVAILABLE:
        return jsonify({"error": "ReportLab is not installed. Run pip install -r requirements.txt."}), 501

    pdf_bytes = generate_pdf_report(scan)
    filename = _build_report_filename(scan, "pdf")
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@app.route("/api/logs", methods=["GET"])
def api_list_logs():
    """Return scan audit log entries."""
    return jsonify({"logs": list_logs()})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)

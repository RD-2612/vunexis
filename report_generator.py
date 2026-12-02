"""Downloadable PDF report generator for VULNEXIS using ReportLab."""

from io import BytesIO
from typing import Any, Dict, List
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

NAVY = colors.HexColor("#171625")
NAVY_LIGHT = colors.HexColor("#2B2845")
GREEN_TEXT = colors.HexColor("#14532D")
GREEN_PALE = colors.HexColor("#F0FDF4")
GREEN_BORDER = colors.HexColor("#86EFAC")
TEXT = colors.HexColor("#171625")
MUTED = colors.HexColor("#535068")
BORDER = colors.HexColor("#E2DFEE")
SURFACE = colors.HexColor("#F5F5FA")
TECH_BG = colors.HexColor("#F8F7FC")

SEVERITY_COLORS = {
    "Critical": colors.HexColor("#DC2626"),
    "High": colors.HexColor("#EA580C"),
    "Medium": colors.HexColor("#CA8A04"),
    "Low": colors.HexColor("#2563EB"),
    "Informational": colors.HexColor("#64748B"),
}


def _simple_solution_guide(vuln: Dict[str, Any]) -> Dict[str, Any]:
    """Return short, beginner-friendly explanation, real-life example, solution, steps, code, and prevention."""
    cat = (vuln.get("category") or "").lower()
    name = (vuln.get("name") or "").lower()
    ev = (vuln.get("evidence") or "").lower()

    if "sql injection" in cat:
        return {
            "what": "User input from a URL parameter or search form appears to go straight into a database query without separating commands from data.",
            "danger": "An attacker could trick the database into leaking private user data, bypassing logins, or changing records.",
            "example": "A search or login form accepts \"' OR '1'='1\" and runs it as a database command instead of plain text.",
            "solution": "Use parameterized queries (prepared statements) so the database always treats user input strictly as data.",
            "steps": [
                "1. Find the backend database query handling this parameter.",
                "2. Replace string formatting (+ or f-strings) with placeholders (? or %s).",
                "3. Hide raw SQL error details on public error pages.",
            ],
            "code": ['cursor.execute("SELECT * FROM items WHERE id = ?", (item_id,))'],
            "prevention": "Always use prepared statements or an ORM and apply least-privilege database permissions.",
        }

    if "cross-site scripting" in cat or "xss" in name:
        return {
            "what": "Text typed into a URL or search bar is echoed back onto the webpage without escaping HTML symbols like < and >.",
            "danger": "An attacker could share a link containing hidden JavaScript that runs inside another visitor's browser.",
            "example": "A search page prints \"Results for <script>...</script>\" straight into HTML so the browser executes it.",
            "solution": "HTML-encode all user input before displaying it and enforce a Content-Security-Policy header.",
            "steps": [
                "1. Escape all user values before placing them inside HTML templates.",
                "2. Avoid inserting untrusted input with innerHTML.",
                "3. Add a Content-Security-Policy header to block inline scripts.",
            ],
            "code": ["from markupsafe import escape", "return f\"Results for: {escape(query)}\""],
            "prevention": "Keep template auto-escaping turned on and validate unexpected input characters.",
        }

    if "report-only" in name:
        return {
            "what": "A Content-Security-Policy (CSP) is active in monitoring mode, logging violations without blocking scripts yet.",
            "danger": "Because it only monitors, unauthorized scripts could still run until enforcement mode is enabled.",
            "example": "Like a security camera recording someone entering a room without locking the door yet.",
            "solution": "Review your CSP violation logs and switch from Report-Only to the enforcing Content-Security-Policy header.",
            "steps": [
                "1. Check your CSP violation logs to confirm legitimate scripts are allowed.",
                "2. Rename Content-Security-Policy-Report-Only to Content-Security-Policy.",
            ],
            "code": ["Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'"],
            "prevention": "Test policy changes briefly in Report-Only during deploys, then enforce them.",
        }

    if "content-security-policy" in name:
        return {
            "what": "The server did not send a Content-Security-Policy (CSP) header telling browsers which script and style sources are trusted.",
            "danger": "If a script injection bug exists, browsers cannot separate your real scripts from malicious scripts.",
            "example": "A browser executes an unauthorized external script injected onto a page because no allow-list is set.",
            "solution": "Configure a Content-Security-Policy header restricting scripts and styles to trusted domains.",
            "steps": [
                "1. List the trusted domains your website loads scripts, styles, and images from.",
                "2. Add Content-Security-Policy to all HTML responses.",
            ],
            "code": ["Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'"],
            "prevention": "Add baseline security headers in a shared middleware template for every site.",
        }

    if "strict-transport-security" in name or "hsts" in name:
        return {
            "what": "The Strict-Transport-Security (HSTS) header is missing, so browsers are not told to force encrypted HTTPS connections.",
            "danger": "Users on public Wi-Fi could briefly connect over unencrypted HTTP before redirecting.",
            "example": "Someone types your domain on cafe Wi-Fi and an attacker intercepts the first plain HTTP request.",
            "solution": "Enable the Strict-Transport-Security header on all HTTPS responses.",
            "steps": [
                "1. Verify all pages and subdomains work properly over HTTPS.",
                "2. Add Strict-Transport-Security with at least a 1-year max-age.",
            ],
            "code": ["Strict-Transport-Security: max-age=31536000; includeSubDomains"],
            "prevention": "Turn on HSTS globally in your web server or CDN configuration.",
        }

    if "x-frame-options" in name or "clickjacking" in name:
        return {
            "what": "The website allows other domains to embed its pages inside an invisible frame (iframe).",
            "danger": "Attackers could overlay fake buttons over your invisible page to trick users into accidental clicks (Clickjacking).",
            "example": "A visitor clicks 'Claim Offer' on a fake site while actually clicking 'Delete Account' in a hidden frame.",
            "solution": "Send X-Frame-Options: SAMEORIGIN (or DENY) and/or CSP frame-ancestors 'self'.",
            "steps": [
                "1. Confirm whether external sites ever need to iframe your pages.",
                "2. Add X-Frame-Options: SAMEORIGIN (or DENY) to server responses.",
            ],
            "code": ["X-Frame-Options: SAMEORIGIN"],
            "prevention": "Include clickjacking headers automatically across all HTML routes.",
        }

    if "x-content-type-options" in name:
        return {
            "what": "The server did not send X-Content-Type-Options: nosniff, allowing browsers to guess file types.",
            "danger": "Browsers might interpret disguised text or image uploads as executable HTML/JavaScript.",
            "example": "An uploaded text file containing script tags is treated as a webpage by the browser.",
            "solution": "Add the X-Content-Type-Options: nosniff header to every response.",
            "steps": [
                "1. Open your Nginx, Apache, CDN, or Flask header configuration.",
                "2. Add X-Content-Type-Options: nosniff globally.",
            ],
            "code": ["X-Content-Type-Options: nosniff"],
            "prevention": "Apply standard security headers across all production deployments.",
        }

    if "referrer-policy" in name:
        return {
            "what": "The server does not specify a Referrer-Policy header or meta tag to limit URL sharing on outbound links.",
            "danger": "Full page URLs (including query parameters) may leak to external websites when users click links.",
            "example": "A user clicks an external link from /reset?token=abc and the third-party site sees that URL in logs.",
            "solution": "Set Referrer-Policy: strict-origin-when-cross-origin in HTTP headers or an HTML meta tag.",
            "steps": [
                "1. Add Referrer-Policy to server headers or the base HTML <head>.",
                "2. Avoid placing secret tokens inside URL query parameters.",
            ],
            "code": ["Referrer-Policy: strict-origin-when-cross-origin"],
            "prevention": "Keep sensitive data out of URLs and configure Referrer-Policy by default.",
        }

    if "banner disclosure" in name:
        code_hint = (
            ["app.disable('x-powered-by');"]
            if "express" in ev
            else (["ServerTokens Prod", "ServerSignature Off"] if "apache" in ev else ["server_tokens off;"])
        )
        return {
            "what": "HTTP headers reveal the exact software or framework version running on your server.",
            "danger": "Attackers use version numbers to search for known CVEs matching that software version.",
            "example": "An automated scanner sees 'nginx/1.18.0' and immediately tests exploits built for 1.18.0.",
            "solution": "Hide version details in Server and X-Powered-By response headers.",
            "steps": [
                "1. Turn off detailed version banners in your web server settings.",
                "2. Disable X-Powered-By in your backend framework.",
            ],
            "code": code_hint,
            "prevention": "Use hardened production server configs and keep server packages updated.",
        }

    if "deep inspection skipped" in name:
        return {
            "what": "Your site's HTTPS worked normally, though a CDN or firewall blocked our deeper direct-socket certificate check.",
            "danger": "No vulnerability was confirmed — this is only an informational note about probe connectivity.",
            "example": "Cloudflare permits normal browser HTTPS traffic while blocking direct raw port-443 probes.",
            "solution": "No urgent change needed; optionally inspect certificate metadata with Qualys SSL Labs.",
            "steps": [
                "1. Verify the HTTPS padlock appears cleanly in your browser.",
                "2. Use an external TLS checker only if a deep cipher audit is required.",
            ],
            "code": ["# HTTPS verified normally; no code change required"],
            "prevention": "Enable automatic certificate renewal alerts from your hosting provider.",
        }

    if "ssl/tls" in cat or "https" in name or "certificate" in name:
        return {
            "what": "The website uses unencrypted HTTP, an outdated TLS protocol, or an expired/untrusted certificate.",
            "danger": "Passwords, session cookies, and form submissions can be intercepted or modified in transit.",
            "example": "Logging in on public Wi-Fi over plain HTTP sends the password in readable text.",
            "solution": "Enable HTTPS with a valid trusted TLS certificate and support only TLS 1.2 and TLS 1.3.",
            "steps": [
                "1. Install a valid TLS certificate (e.g., Let's Encrypt or Cloudflare).",
                "2. Disable outdated TLS 1.0 and TLS 1.1 protocols.",
                "3. Redirect all plain HTTP traffic to HTTPS.",
            ],
            "code": ["ssl_protocols TLSv1.2 TLSv1.3;", "return 301 https://$host$request_uri;"],
            "prevention": "Turn on automated certificate renewal so certificates never expire.",
        }

    if "redirection" in name or "redirect" in name:
        return {
            "what": "Opening the site over plain http:// stayed on HTTP instead of redirecting to encrypted https://.",
            "danger": "Visitors who type your address without https:// may communicate over an unencrypted connection.",
            "example": "Typing example.com opens http://example.com instead of forwarding to https://example.com.",
            "solution": "Add a permanent 301 redirect from HTTP (port 80) to HTTPS (port 443).",
            "steps": [
                "1. Open your server, CDN, or hosting port 80 settings.",
                "2. Enable automatic 301 redirection to HTTPS.",
            ],
            "code": ["server { listen 80; return 301 https://$host$request_uri; }"],
            "prevention": "Turn on 'Always Use HTTPS' in your hosting or CDN dashboard.",
        }

    if "cookie attribute note" in name:
        return {
            "what": "A non-session helper cookie does not include Secure or HttpOnly, though it enforces SameSite protection.",
            "danger": "Minimal risk provided this cookie never stores login tokens or private personal data.",
            "example": "A preference or test cookie works across pages without holding any account credentials.",
            "solution": "Verify the cookie stores no sensitive values, and add Secure on HTTPS if possible.",
            "steps": [
                "1. Confirm this cookie holds only non-sensitive preference data.",
                "2. Add Secure if it is only used over HTTPS.",
            ],
            "code": ["Set-Cookie: pref=1; Secure; SameSite=Lax; Path=/"],
            "prevention": "Keep authentication tokens strictly in separate Secure, HttpOnly, SameSite cookies.",
        }

    if "cookie" in name or "http configuration" in cat:
        return {
            "what": "A cookie was issued without recommended security flags (Secure, HttpOnly, or SameSite).",
            "danger": "Missing flags make cookies easier to steal via XSS scripts, unencrypted HTTP, or cross-site requests.",
            "example": "An injected script reads document.cookie because HttpOnly is absent and hijacks a user session.",
            "solution": "Set Secure, HttpOnly, and SameSite=Lax (or Strict) on all session cookies.",
            "steps": [
                "1. Locate where your login or session middleware creates this cookie.",
                "2. Enable Secure, HttpOnly, and SameSite=Lax attributes.",
            ],
            "code": ["SESSION_COOKIE_SECURE = True", "SESSION_COOKIE_HTTPONLY = True", "SESSION_COOKIE_SAMESITE = 'Lax'"],
            "prevention": "Configure secure cookie defaults globally in your framework settings.",
        }

    if "robots.txt" in name:
        return {
            "what": "A public /robots.txt file is present instructing search engines which URLs not to index.",
            "danger": "Having robots.txt is normal, but listing secret admin folders inside it reveals them to anyone.",
            "example": "Someone checks /robots.txt and discovers a hidden /private-backup/ path listed under Disallow.",
            "solution": "Review /robots.txt to make sure no confidential internal paths are listed.",
            "steps": [
                "1. Open /robots.txt in your browser.",
                "2. Remove sensitive URLs and protect private routes with authentication instead.",
            ],
            "code": ["User-agent: *", "Disallow: /temp-public/  # Keep secret paths out of robots.txt"],
            "prevention": "Never rely on robots.txt for security; enforce login and access control on private paths.",
        }

    if "admin" in name:
        return {
            "what": "An administrative URL path (/admin/) responded openly with HTTP 200 OK.",
            "danger": "Publicly accessible admin login portals attract automated password-guessing attacks.",
            "example": "Bots repeatedly try common passwords against /admin/.",
            "solution": "Secure the admin panel with strong passwords, 2FA, login rate-limiting, and IP restrictions if practical.",
            "steps": [
                "1. Verify Two-Factor Authentication (2FA) and login throttling are enabled.",
                "2. Restrict /admin/ to trusted VPN or office IP addresses if possible.",
            ],
            "code": ["location /admin/ { allow 203.0.113.10; deny all; }"],
            "prevention": "Avoid default admin credentials and monitor failed admin login attempts.",
        }

    if "exposed" in cat or "directory listing" in name:
        return {
            "what": "Sensitive setup files (.env, .git, backups) or an auto-generated directory file list appear reachable publicly.",
            "danger": "These files often store database passwords, API keys, or source code that attackers can steal.",
            "example": "Opening example.com/.env directly in a browser shows database credentials in plain text.",
            "solution": "Move .env files outside the web root, delete public backup files, block dotfiles, and disable directory indexing.",
            "steps": [
                "1. Remove backup archives (.zip/.bak) and move .env outside public folders.",
                "2. Block hidden dotfiles and turn off folder listing in server settings.",
                "3. Rotate any exposed passwords or API keys immediately.",
            ],
            "code": ["Nginx: location ~ /\\. { deny all; }  |  Apache: Options -Indexes"],
            "prevention": "Store secrets in environment variables outside the web root and audit deployments before release.",
        }

    return {
        "what": vuln.get("description", "A security configuration item was observed."),
        "danger": vuln.get("impact", "May weaken application defenses if left unfixed."),
        "example": f"Observed at {vuln.get('affected_endpoint', 'the scanned endpoint')}.",
        "solution": vuln.get("recommendation", "Review the affected endpoint and apply secure configuration defaults."),
        "steps": [
            "1. Review the affected endpoint and evidence under Technical Details.",
            f"2. {vuln.get('recommendation', 'Apply the recommended fix and re-test.')}",
        ],
        "code": ["# Apply configuration update and re-scan with Vulnexis to confirm"],
        "prevention": "Re-scan your site regularly after server or code updates.",
    }


def generate_pdf_report(scan: Dict[str, Any]) -> bytes:
    """Render a short, clean, beginner-friendly VULNEXIS vulnerability & solution report as PDF bytes."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=15 * mm,
        leftMargin=15 * mm,
        topMargin=15 * mm,
        bottomMargin=15 * mm,
        title=f"VULNEXIS Security Report - {scan.get('normalized_url') or scan.get('target_url', '')}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("VulnexisTitle", parent=styles["Title"], fontSize=18, textColor=NAVY, spaceAfter=4)
    subtitle_style = ParagraphStyle("VulnexisSub", parent=styles["Normal"], fontSize=9.2, textColor=MUTED, spaceAfter=10)
    heading_style = ParagraphStyle("VulnexisHeading", parent=styles["Heading2"], fontSize=12.5, textColor=NAVY, spaceBefore=10, spaceAfter=6)
    body_style = ParagraphStyle("VulnexisBody", parent=styles["Normal"], fontSize=9, leading=13, textColor=TEXT)
    solution_box_style = ParagraphStyle(
        "VulnexisSolutionBox",
        parent=styles["Normal"],
        fontSize=8.8,
        leading=12.8,
        textColor=GREEN_TEXT,
        backColor=GREEN_PALE,
        borderColor=GREEN_BORDER,
        borderWidth=0.6,
        borderPadding=7,
    )
    tech_box_style = ParagraphStyle(
        "VulnexisTechBox",
        parent=styles["Normal"],
        fontSize=8.0,
        leading=11.5,
        textColor=MUTED,
        backColor=TECH_BG,
        borderColor=BORDER,
        borderWidth=0.5,
        borderPadding=5,
    )

    target_display = str(scan.get("normalized_url") or scan.get("target_url", "-"))
    counts = scan.get("counts", {})
    overall_status = f"{scan.get('assessment_summary', '')} (Score {scan.get('security_score', 0)}/100, Grade {scan.get('risk_grade', '-')})"

    elements: List[Any] = [
        Paragraph("VULNEXIS — Vulnerability &amp; Solution Report", title_style),
        Paragraph("Short, beginner-friendly security findings with practical fixes.", subtitle_style),
        Paragraph("1. Report Summary", heading_style),
    ]

    summary_meta = [
        ["Website URL", target_display, "Scan Date & Time", str(scan.get("created_at", "-"))],
        ["Overall Security Status", overall_status, "Total Vulnerabilities Found", str(counts.get("total", 0))],
        ["Critical Issues", str(counts.get("Critical", 0)), "High Issues", str(counts.get("High", 0))],
        ["Medium Issues", str(counts.get("Medium", 0)), "Low / Info Issues", f"{counts.get('Low', 0)} Low / {counts.get('Informational', 0)} Info"],
    ]
    summary_tbl = Table(summary_meta, colWidths=[38 * mm, 58 * mm, 42 * mm, 42 * mm])
    summary_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), SURFACE),
                ("BACKGROUND", (2, 0), (2, -1), SURFACE),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.4),
                ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    elements.extend([summary_tbl, Spacer(1, 8)])

    elements.append(
        Paragraph(
            "<b>Note on Accuracy:</b> <b>Confirmed</b> means a missing setting or header was directly observed. "
            "<b>Potential</b> means a safe probe saw an indicator that a developer should double-check in source code.",
            body_style,
        )
    )

    vulns = scan.get("vulnerabilities", [])
    elements.append(Paragraph("2. Detected Vulnerabilities &amp; Solutions", heading_style))

    if not vulns:
        elements.append(Paragraph("No security vulnerabilities were detected during this scan.", body_style))
    else:
        for idx, vuln in enumerate(vulns, start=1):
            sev = vuln.get("severity", "Informational")
            sev_color = SEVERITY_COLORS.get(sev, MUTED)
            conf = vuln.get("confidence", "Potential")
            guide = _simple_solution_guide(vuln)

            header_tbl = Table(
                [[f"Vulnerability #{idx}: {vuln.get('name', 'Finding')}", f"Severity: {sev} ({conf})"]],
                colWidths=[134 * mm, 46 * mm],
            )
            header_tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (0, 0), SURFACE),
                        ("BACKGROUND", (1, 0), (1, 0), sev_color),
                        ("TEXTCOLOR", (1, 0), (1, 0), colors.white),
                        ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
                        ("ALIGN", (1, 0), (1, 0), "CENTER"),
                        ("FONTSIZE", (0, 0), (-1, -1), 9.0),
                        ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
                        ("PADDING", (0, 0), (-1, -1), 5),
                    ]
                )
            )

            explain_html = (
                f"<b>What is it?</b> {escape(guide['what'])}<br/>"
                f"<b>Why is it dangerous?</b> {escape(guide['danger'])}<br/>"
                f"<b>Real-life Example:</b> {escape(guide['example'])}"
            )

            steps_html = "<br/>".join(escape(line) for line in guide["steps"])
            code_html = "<br/>".join(escape(line) for line in guide["code"])
            sol_html = (
                f"<b>Solution:</b> {escape(guide['solution'])}<br/>"
                f"<b>How to fix:</b><br/>{steps_html}<br/>"
                f"<b>Code Example:</b> <font face='Courier'>{code_html}</font><br/>"
                f"<b>Prevention:</b> {escape(guide['prevention'])}"
            )

            tech_html = (
                f"<b>Technical Details:</b> URL: {escape(str(vuln.get('affected_endpoint', '-')))} | "
                f"Evidence: {escape(str(vuln.get('evidence', '-')))}"
            )

            elements.append(
                KeepTogether(
                    [
                        header_tbl,
                        Spacer(1, 3),
                        Paragraph(explain_html, body_style),
                        Spacer(1, 3),
                        Paragraph(sol_html, solution_box_style),
                        Spacer(1, 3),
                        Paragraph(tech_html, tech_box_style),
                        Spacer(1, 9),
                    ]
                )
            )

    elements.append(Spacer(1, 6))
    elements.append(
        Paragraph(
            "<i>Generated by VULNEXIS for authorized security testing and educational assessment only.</i>",
            subtitle_style,
        )
    )

    doc.build(elements)
    return buffer.getvalue()

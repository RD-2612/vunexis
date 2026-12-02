/* ============================================================
   Vulnexis Frontend — v8.0
   SPA: dashboard-first. No landing page. Navbar-only nav.
   ============================================================ */
(function () {
  "use strict";

  const PAGE_META = {
    landing:         ["Vulnexis", "Automated Web Vulnerability Scanner"],
    dashboard:       ["Dashboard", "Your website security posture at a glance"],
    scanner:         ["Scanner", "Configure and monitor an authorized target scan"],
    vulnerabilities: ["Vulnerability Reports", "Findings, plain-English fixes, and PDF exports"],
    reports:         ["Scan History", "Stored assessments, scan comparison, and audit logs"],
    settings:        ["Settings", "User profile, appearance, scan defaults, and notifications"],
    docs:            ["Documentation", "Setup on Windows 11, accuracy rules, and guide"],
    about:           ["About & Safety", "Project objectives and authorized-use guardrails"],
    profile:         ["Profile", "Your account and scan statistics"],
    targets:         ["Targets & Assets", "Unique scanned hosts from your scan history"],
  };

  const HEADER_HINTS = {
    "Content-Security-Policy":   "Controls which scripts, styles, and media can run on your page",
    "Strict-Transport-Security": "Reminds browsers to connect exclusively via encrypted HTTPS",
    "X-Content-Type-Options":    "Prevents browsers from MIME-sniffing files into executable scripts",
    "X-Frame-Options":           "Blocks other sites from hiding yours inside an invisible iframe",
    "Referrer-Policy":           "Limits URL query leakage when clicking links to external websites",
    "Permissions-Policy":        "Restricts browser features like camera, microphone, and geolocation",
  };

  const LOCAL_STORAGE_SCANS = "vulnexis_scans_v1";
  const LOCAL_STORAGE_LOGS  = "vulnexis_logs_v1";
  const SETTINGS_KEY        = "vulnexis_settings_v1";

  const state = {
    page: "dashboard",
    backendOnline: false,
    pdfEnabled: false,
    currentScan: null,
    currentScanId: null,
    scans: [],
    logs: [],
    activePollTimer: null,
    elapsedTimer: null,
    scanStartedAtMs: 0,
    vulnFilters: { search: "", severity: "All", confidence: "All", category: "All" },
    settings: {
      name: "",
      notifScanDone: true,
      notifErrorsOnly: false,
      defaultModules: ["ssl", "headers", "http", "sqli", "xss", "exposure"],
    },
  };

  const $ = (id) => document.getElementById(id);

  function on(id, event, fn) {
    const el = $(id);
    if (el) el.addEventListener(event, fn);
  }

  function esc(v) {
    return String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(message, isError = false) {
    if (!isError && state.settings.notifErrorsOnly) return;
    if (!isError && !state.settings.notifScanDone) return;
    const c = $("toastContainer");
    if (!c) return;
    const t = document.createElement("div");
    t.className = `toast${isError ? " toast-error" : ""}`;
    t.textContent = message;
    c.appendChild(t);
    setTimeout(() => t.remove(), 3600);
  }

  function hostLabel(url) {
    try { return new URL(url).hostname.replace(/^www\./, ""); } catch (_) { return url || "—"; }
  }

  function istNowString() {
    const d = new Date(Date.now() + 330 * 60 * 1000);
    const yyyy = d.getUTCFullYear();
    const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
    const dd = String(d.getUTCDate()).padStart(2, "0");
    let hrs = d.getUTCHours();
    const ampm = hrs >= 12 ? "PM" : "AM";
    hrs = hrs % 12 || 12;
    return `${yyyy}-${mm}-${dd} ${String(hrs).padStart(2, "0")}:${String(d.getUTCMinutes()).padStart(2, "0")}:${String(d.getUTCSeconds()).padStart(2, "0")} ${ampm} IST`;
  }

  function buildReportFilename(scan, ext) {
    const rawUrl = scan?.normalized_url || scan?.target_url || "website";
    let siteSlug = "website";
    try {
      const parsed = new URL(rawUrl);
      let host = (parsed.hostname || "").toLowerCase();
      if (host.startsWith("www.")) host = host.slice(4);
      if ((parsed.pathname || "").includes("/lab/demo")) siteSlug = "practice_lab";
      else if (host === "127.0.0.1" || host === "localhost") siteSlug = "localhost";
      else if (host.includes(".")) siteSlug = host.split(".")[0];
      else if (host) siteSlug = host;
    } catch (_) {}
    const safeSlug = siteSlug.replace(/[^a-zA-Z0-9_-]+/g, "_").replace(/^_+|_+$/g, "") || "website";
    return `VULNEXIS_${safeSlug}_report_scan_${scan?.id ?? 1}.${ext}`;
  }

  function severityBadgeClass(sev) {
    return {
      Critical: "badge-critical",
      High: "badge-high",
      Medium: "badge-medium",
      Low: "badge-low",
      Informational: "badge-info",
    }[sev] || "badge-info";
  }

  function statusBadgeClass(s) {
    return s === "completed" ? "badge-confirmed" : (s === "failed" || s === "cancelled") ? "badge-critical" : "badge-info";
  }

  function simpleVulnGuide(v) {
    const cat = (v.category || "").toLowerCase();
    const name = (v.name || "").toLowerCase();
    const ev = (v.evidence || "").toLowerCase();

    if (cat.includes("sql injection")) {
      return {
        what: "User input from a URL parameter or search form appears to go straight into a database command without separating data from SQL code.",
        danger: "An attacker could trick the database into leaking private user data, bypassing logins, or altering stored records.",
        example: "A search or login box receives \"' OR '1'='1\" and returns another user's data instead of treating it as plain text.",
        solution: "Use parameterized queries (prepared statements) so the database always treats user input strictly as data.",
        steps: [
          "Locate the backend query using this input parameter.",
          "Replace string concatenation (+ or f-strings) with placeholders (? or %s).",
          "Disable detailed database error messages on public pages."
        ],
        code: 'cursor.execute("SELECT * FROM items WHERE id = ?", (item_id,))',
        prevention: "Always use parameterized queries or an ORM and apply least-privilege database accounts."
      };
    }
    if (cat.includes("cross-site scripting") || name.includes("xss")) {
      return {
        what: "Text entered into a URL or search bar is shown back on the webpage without escaping HTML symbols like < and >.",
        danger: "An attacker can send a crafted link that runs hidden JavaScript inside another visitor's browser.",
        example: "A search results page prints \"Results for <script>...</script>\" directly into the HTML so the browser executes it.",
        solution: "HTML-encode all user input before rendering it inside web pages and enforce a Content-Security-Policy header.",
        steps: [
          "Escape all user values before placing them into HTML templates.",
          "Avoid writing untrusted text into innerHTML on the frontend.",
          "Add a Content-Security-Policy header to restrict inline scripts."
        ],
        code: 'from markupsafe import escape\nreturn f"Results for: {escape(query)}"',
        prevention: "Keep template auto-escaping enabled everywhere and validate unexpected input characters."
      };
    }
    if (name.includes("report-only")) {
      return {
        what: "A Content-Security-Policy (CSP) is active in monitoring mode, meaning it logs violations without blocking scripts yet.",
        danger: "Because it is only monitoring, unauthorized scripts could still execute until enforcement mode is turned on.",
        example: "A security camera records someone entering a restricted room, without locking the door yet.",
        solution: "Review your CSP violation logs and switch from Report-Only to the enforcing Content-Security-Policy header.",
        steps: [
          "Check your CSP report logs to confirm legitimate scripts are allowed.",
          "Rename Content-Security-Policy-Report-Only to Content-Security-Policy."
        ],
        code: "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'",
        prevention: "Test CSP updates in Report-Only briefly during deployments, then promote to enforcing mode."
      };
    }
    if (name.includes("content-security-policy")) {
      return {
        what: "The server did not send a Content-Security-Policy (CSP) header telling browsers which scripts and resources are trusted.",
        danger: "If an injection bug exists, browsers cannot tell your real scripts apart from an attacker's malicious script.",
        example: "A browser loads an unauthorized third-party script injected into a comment or search page because no allow-list exists.",
        solution: "Configure a Content-Security-Policy header that allows scripts and styles only from trusted sources.",
        steps: [
          "List the domains your site legitimately loads scripts, styles, and images from.",
          "Send the Content-Security-Policy header on all HTML responses."
        ],
        code: "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'",
        prevention: "Include baseline CSP rules in your web server or framework middleware template for all new projects."
      };
    }
    if (name.includes("strict-transport-security") || name.includes("hsts")) {
      return {
        what: "The Strict-Transport-Security (HSTS) header is missing, so browsers are not told to always use encrypted HTTPS.",
        danger: "Users on public Wi-Fi could briefly connect over unencrypted HTTP before redirecting, allowing interception.",
        example: "Someone types your site name on cafe Wi-Fi and an attacker intercepts the first unencrypted request.",
        solution: "Enable the Strict-Transport-Security header on all HTTPS responses.",
        steps: [
          "Verify every page on your domain works properly over HTTPS.",
          "Add the Strict-Transport-Security header with at least a 1-year max-age."
        ],
        code: "Strict-Transport-Security: max-age=31536000; includeSubDomains",
        prevention: "Turn on HSTS globally in your reverse proxy, CDN, or hosting settings once HTTPS is verified."
      };
    }
    if (name.includes("x-frame-options") || name.includes("clickjacking")) {
      return {
        what: "The site does not block other websites from embedding its pages inside an invisible frame (iframe).",
        danger: "Attackers can overlay fake buttons on top of your invisible page to trick users into clicking unintended actions (Clickjacking).",
        example: "A user clicks 'Claim Prize' on a fake page while actually clicking 'Delete Account' inside your hidden frame.",
        solution: "Send X-Frame-Options: SAMEORIGIN (or DENY) and/or CSP frame-ancestors 'self'.",
        steps: [
          "Decide if your pages ever need to be embedded on external domains.",
          "Add X-Frame-Options: SAMEORIGIN (or DENY) to your server response headers."
        ],
        code: "X-Frame-Options: SAMEORIGIN",
        prevention: "Apply clickjacking headers automatically across every HTML route via middleware."
      };
    }
    if (name.includes("x-content-type-options")) {
      return {
        what: "The server did not send X-Content-Type-Options: nosniff, allowing browsers to guess file types.",
        danger: "A disguised text or image upload could be guessed as executable JavaScript by a browser (MIME sniffing).",
        example: "A user uploads a profile file containing script tags and the browser tries to run it as HTML.",
        solution: "Add the X-Content-Type-Options: nosniff header to every server response.",
        steps: [
          "Open your web server (Nginx/Apache) or Flask response middleware.",
          "Add X-Content-Type-Options: nosniff globally."
        ],
        code: "X-Content-Type-Options: nosniff",
        prevention: "Include standard security headers in a shared base configuration for all deployments."
      };
    }
    if (name.includes("referrer-policy")) {
      return {
        what: "The site does not set a Referrer-Policy header or meta tag to limit what URL details are shared on outbound clicks.",
        danger: "Full page URLs (which might hold search queries or tokens) can leak to external websites when users click links.",
        example: "A user clicks an external link from /reset?token=abc and the external site sees that URL in its logs.",
        solution: "Set Referrer-Policy: strict-origin-when-cross-origin in HTTP headers or an HTML meta tag.",
        steps: [
          "Add the Referrer-Policy header in your server config or base HTML head.",
          "Never store secret tokens directly in URL query strings."
        ],
        code: "Referrer-Policy: strict-origin-when-cross-origin",
        prevention: "Keep sensitive IDs out of query parameters and set Referrer-Policy by default."
      };
    }
    if (name.includes("banner disclosure")) {
      const codeHint = ev.includes("express")
        ? "app.disable('x-powered-by');"
        : ev.includes("apache")
          ? "ServerTokens Prod\nServerSignature Off"
          : "server_tokens off;";
      return {
        what: "Response headers reveal the exact software or framework version powering your server.",
        danger: "Attackers use version numbers to quickly check which known bugs (CVEs) affect that exact version.",
        example: "A header advertising 'nginx/1.18.0' lets automated bots target vulnerabilities specific to version 1.18.0.",
        solution: "Hide version numbers in Server and X-Powered-By response headers.",
        steps: [
          "Disable detailed server version banners in your web server config.",
          "Remove X-Powered-By headers in your application framework."
        ],
        code: codeHint,
        prevention: "Harden production server templates and keep server software updated regularly."
      };
    }
    if (name.includes("deep inspection skipped")) {
      return {
        what: "Your site's HTTPS worked fine, though a CDN or firewall blocked our scanner's deeper direct-socket certificate probe.",
        danger: "No vulnerability was confirmed — this is an informational note about probe access, not a security flaw.",
        example: "Cloudflare or an enterprise firewall permits normal browser HTTPS while blocking raw non-browser port-443 probes.",
        solution: "No urgent fix needed; optionally review certificate details using Qualys SSL Labs.",
        steps: [
          "Confirm your site loads with the padlock icon in a normal browser.",
          "Use an external TLS checker only if you need a full cipher audit."
        ],
        code: "# HTTPS connection verified normally; no code change required",
        prevention: "Monitor certificate expiry reminders from your hosting or certificate provider."
      };
    }
    if (cat.includes("ssl/tls") || name.includes("certificate") || name.includes("https")) {
      return {
        what: "The site either uses unencrypted HTTP, an outdated TLS version, or an expired/untrusted certificate.",
        danger: "Passwords, cookies, and private form data sent between visitors and the server can be read or tampered with.",
        example: "Someone logging in over public Wi-Fi sends their password in plain readable text without HTTPS encryption.",
        solution: "Enable HTTPS with a valid trusted TLS certificate and allow only modern TLS 1.2 and TLS 1.3.",
        steps: [
          "Install a free trusted TLS certificate (such as Let's Encrypt or Cloudflare).",
          "Disable outdated TLS 1.0 and TLS 1.1 protocols.",
          "Redirect all plain HTTP requests to HTTPS."
        ],
        code: "ssl_protocols TLSv1.2 TLSv1.3;\nreturn 301 https://$host$request_uri;",
        prevention: "Enable automatic certificate renewal so certificates never expire silently."
      };
    }
    if (name.includes("redirection") || name.includes("redirect")) {
      return {
        what: "Opening the website over plain http:// stayed on unencrypted HTTP instead of automatically forwarding to https://.",
        danger: "Visitors who type the domain without https:// may browse over an unencrypted connection.",
        example: "Typing example.com in a browser opens http://example.com instead of redirecting to https://example.com.",
        solution: "Configure a permanent 301 redirect from HTTP (port 80) to HTTPS (port 443).",
        steps: [
          "Open your hosting, CDN, or web server port 80 configuration.",
          "Enable automatic 301 redirection to the HTTPS URL."
        ],
        code: "server {\n  listen 80;\n  return 301 https://$host$request_uri;\n}",
        prevention: "Enable 'Always Use HTTPS' on your hosting or CDN dashboard for every domain."
      };
    }
    if (name.includes("cookie attribute note")) {
      return {
        what: "A non-session helper cookie does not include Secure or HttpOnly, though it already enforces SameSite protection.",
        danger: "Low or minimal risk as long as this cookie never stores login tokens or private personal data.",
        example: "A language preference or feature-test cookie works across pages without holding any user password or session ID.",
        solution: "Verify this cookie stores no sensitive data, and add Secure on HTTPS if feasible.",
        steps: [
          "Confirm the cookie holds only non-sensitive preference or telemetry values.",
          "Add Secure if it is only needed over HTTPS."
        ],
        code: "Set-Cookie: pref=1; Secure; SameSite=Lax; Path=/",
        prevention: "Keep authentication tokens strictly in separate Secure, HttpOnly, SameSite session cookies."
      };
    }
    if (name.includes("cookie") || cat.includes("http configuration")) {
      return {
        what: "A cookie was sent without protective security flags (such as Secure, HttpOnly, or SameSite).",
        danger: "Missing flags make cookies easier to steal through XSS scripts, unencrypted HTTP traffic, or cross-site requests.",
        example: "An injected script reads document.cookie because HttpOnly was missing and hijacks a logged-in session.",
        solution: "Set Secure, HttpOnly, and SameSite=Lax (or Strict) whenever issuing session cookies.",
        steps: [
          "Find where your login or session middleware creates this cookie.",
          "Turn on Secure, HttpOnly, and SameSite=Lax attributes."
        ],
        code: "app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax')",
        prevention: "Configure secure cookie defaults globally in your framework settings."
      };
    }
    if (name.includes("robots.txt")) {
      return {
        what: "The site has a public /robots.txt file telling search engines which folders not to index.",
        danger: "Having robots.txt is normal, but listing secret admin URLs inside it exposes those paths to anyone.",
        example: "Someone opens /robots.txt and discovers a hidden /backup-portal/ path listed under Disallow.",
        solution: "Review /robots.txt and ensure no confidential internal paths are listed inside it.",
        steps: [
          "Open your /robots.txt file in a browser.",
          "Remove sensitive URLs and protect private pages with real authentication instead."
        ],
        code: "User-agent: *\nDisallow: /temp-public/  # Never list secret paths here",
        prevention: "Use real login checks and firewall rules for private routes rather than hiding them in robots.txt."
      };
    }
    if (name.includes("admin")) {
      return {
        what: "An administrative URL path (/admin/) responded with HTTP 200 OK to a public request.",
        danger: "Publicly reachable admin panels are frequent targets for password guessing and brute-force attacks.",
        example: "Automated bots repeatedly try default admin passwords on /admin/.",
        solution: "Protect the admin portal with strong authentication, rate limiting, and IP restrictions if possible.",
        steps: [
          "Verify strong passwords, Two-Factor Auth (2FA), and login rate limiting are active.",
          "Restrict /admin/ access to trusted office/VPN IP addresses if practical."
        ],
        code: "location /admin/ {\n  allow 203.0.113.10;\n  deny all;\n}",
        prevention: "Avoid predictable admin URLs with default credentials and monitor failed login alerts."
      };
    }
    if (cat.includes("exposed") || name.includes("directory listing")) {
      return {
        what: "Sensitive setup files (.env, .git, backups) or an auto-generated folder file list appear publicly accessible.",
        danger: "These files frequently contain database passwords, API keys, or source code that attackers can misuse immediately.",
        example: "Opening example.com/.env directly in a browser exposes the database password in plain text.",
        solution: "Remove backup archives from the public web root, block dotfiles, and disable directory auto-indexing.",
        steps: [
          "Move .env files and delete backup archives (.zip/.bak) from public folders.",
          "Configure your web server to deny hidden dotfiles and folder listings.",
          "Rotate any passwords or API keys if a secret file was publicly reachable."
        ],
        code: "# Nginx\nlocation ~ /\\. { deny all; }\n# Apache\nOptions -Indexes",
        prevention: "Keep secrets in environment variables outside the web root and verify deployments before going live."
      };
    }

    return {
      what: v.description || "A potential security configuration weakness was observed on this endpoint.",
      danger: v.impact || "May weaken application defenses if left unaddressed.",
      example: `Observed on ${v.affected_endpoint || "the scanned endpoint"}.`,
      solution: v.recommendation || "Apply secure configuration defaults for this setting.",
      steps: [
        "Review the affected URL and evidence in Technical Details below.",
        v.recommendation || "Apply the recommended fix and re-test."
      ],
      code: "# Apply configuration update and re-run Vulnexis scan to confirm",
      prevention: "Re-scan your site regularly after server or code updates."
    };
  }

  /* ── Settings & Theme ───────────────────────────────────── */
  function loadSettings() {
    try {
      const s = JSON.parse(localStorage.getItem(SETTINGS_KEY) || "{}");
      state.settings = Object.assign(state.settings, s);
    } catch (_) {}
  }

  function saveSettings() {
    try { localStorage.setItem(SETTINGS_KEY, JSON.stringify(state.settings)); } catch (_) {}
  }

  function applySettingsToUI() {
    if ($("settingsNameInput")) $("settingsNameInput").value = state.settings.name || "";
    if ($("notifScanDone"))     $("notifScanDone").checked = Boolean(state.settings.notifScanDone);
    if ($("notifErrorsOnly"))   $("notifErrorsOnly").checked = Boolean(state.settings.notifErrorsOnly);
    const mods = Array.isArray(state.settings.defaultModules) ? state.settings.defaultModules : [];
    if (mods.length > 0) {
      document.querySelectorAll(".default-module").forEach((cb) => { cb.checked = mods.includes(cb.value); });
      document.querySelectorAll('input[name="modules"]').forEach((cb) => { cb.checked = mods.includes(cb.value); });
    }
  }

  function updateWelcomeMessage() {
    const hr = new Date().getHours();
    const part = hr < 12 ? "Good morning" : hr < 17 ? "Good afternoon" : "Good evening";
    const name = (state.settings.name || "").trim();
    if ($("welcomeTitle")) {
      $("welcomeTitle").textContent = name ? `${part}, ${name}` : `${part} — welcome to your security workspace`;
    }
  }

  /* ── Navigation ─────────────────────────────────────────── */  function navigateTo(page) {
    if (!page || !PAGE_META[page]) page = "dashboard";

    document.querySelectorAll(".page").forEach((el) => el.classList.remove("active"));
    document.querySelectorAll(".app-nav-item").forEach((el) => {
      el.classList.remove("active");
      el.removeAttribute("aria-current");
    });

    const pageEl = $(`page-${page}`);
    const navEl  = document.querySelector(`.app-nav-item[data-goto="${page}"]`);
    if (pageEl) pageEl.classList.add("active");
    if (navEl) {
      navEl.classList.add("active");
      navEl.setAttribute("aria-current", "page");
    }

    // Close mobile nav if open
    const appNavLinks = $("appNavLinks");
    if (appNavLinks) appNavLinks.classList.remove("open");
    const appNavToggle = $("appNavToggle");
    if (appNavToggle) appNavToggle.setAttribute("aria-expanded", "false");

    state.page = page;
    window.scrollTo({ top: 0 });

    try { history.pushState({ page }, "", `#${page}`); } catch (_) {}

    if (page === "reports")         refreshHistoryAndLogs();
    if (page === "dashboard")       updateDashboardStats();
    if (page === "settings")        applySettingsToUI();
    if (page === "vulnerabilities") renderVulnerabilities();
    if (page === "profile")         renderProfilePage();
    if (page === "targets")         renderTargetsPage();
  }

  /* ── Backend & Data Loading ─────────────────────────────── */
  function setStatusPill(cls, text) {
    if ($("backendStatusDot"))  $("backendStatusDot").className = `dot ${cls}`;
    if ($("backendStatusText")) $("backendStatusText").textContent = text;
  }

  function loadLocalState() {
    try {
      state.scans = JSON.parse(localStorage.getItem(LOCAL_STORAGE_SCANS) || "[]");
      state.logs  = JSON.parse(localStorage.getItem(LOCAL_STORAGE_LOGS) || "[]");
    } catch (_) {
      state.scans = [];
      state.logs = [];
    }
  }

  function saveLocalState() {
    try {
      localStorage.setItem(LOCAL_STORAGE_SCANS, JSON.stringify(state.scans.slice(0, 25)));
      localStorage.setItem(LOCAL_STORAGE_LOGS, JSON.stringify(state.logs.slice(0, 60)));
    } catch (_) {}
  }

  function addLocalLog(eventType, targetUrl, message) {
    state.logs.unshift({ event_type: eventType, target_url: targetUrl, message, created_at: istNowString() });
    saveLocalState();
  }

  function setStandaloneMode() {
    state.backendOnline = false;
    state.pdfEnabled = false;
    setStatusPill("standalone", "Engine offline (demo only)");
    loadLocalState();
    if (state.scans.length > 0) state.currentScan = state.scans[0];
    renderDashboard();
    renderVulnerabilities();
    renderReportsPage();
  }

  async function detectBackend() {
    if (window.location.protocol === "file:") { setStandaloneMode(); return; }
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 2000);
      const r = await fetch("/api/health", { signal: ctrl.signal });
      clearTimeout(timer);
      if (r.ok) {
        const d = await r.json();
        state.backendOnline = true;
        state.pdfEnabled = Boolean(d.pdf_enabled);
        setStatusPill("online", "Flask engine connected");
        await refreshHistoryAndLogs();
        const firstCompleted = state.scans.find((s) => s.status === "completed") || state.scans[0];
        if (firstCompleted) {
          await loadScanIntoDashboard(firstCompleted.id);
        } else {
          renderDashboard();
          renderVulnerabilities();
        }
        return;
      }
    } catch (_) {}
    setStandaloneMode();
  }

  async function refreshHistoryAndLogs() {
    if (state.backendOnline) {
      try {
        const [sr, lr] = await Promise.all([fetch("/api/scans"), fetch("/api/logs")]);
        if (sr.ok) state.scans = (await sr.json()).scans || [];
        if (lr.ok) state.logs  = (await lr.json()).logs || [];
      } catch (_) {}
    } else {
      loadLocalState();
    }
    renderReportsPage();
    renderActivityChart();
    updateDashboardStats();
  }

  async function loadScanIntoDashboard(scanId) {
    if (state.backendOnline) {
      const r = await fetch(`/api/scans/${scanId}`);
      if (r.ok) state.currentScan = (await r.json()).scan;
    } else {
      state.currentScan = state.scans.find((s) => s.id === Number(scanId)) || null;
    }
    renderDashboard();
    renderVulnerabilities();
  }

  /* ── Demo Sample (never disguised as real scan) ─────────── */
  function buildSampleScan(targetUrl = "https://demo-store.vulnexis-lab.example") {
    const findings = [
      { name: "Potential Error-Based SQL Injection (product_id)", category: "SQL Injection", severity: "Critical", confidence: "Potential", affected_endpoint: `${targetUrl}/catalog?product_id=12'`, description: "Supplying a harmless SQL syntax probe triggered a database error signature in the response.", evidence: "Detected SQLite/MySQL syntax error pattern when testing probe \"'\" on parameter 'product_id'.", impact: "Attackers could manipulate database queries to bypass authentication or leak sensitive data.", recommendation: "Use parameterized queries (prepared statements) and suppress raw database errors." },
      { name: "Potential Reflected XSS via 'search'", category: "Cross-Site Scripting (XSS)", severity: "High", confidence: "Potential", affected_endpoint: `${targetUrl}/search?q=vulnexis_probe_%3Cvx%3E`, description: "Benign angle-bracket canary tokens reflected unencoded inside HTML responses.", evidence: "Unencoded canary 'vulnexis_probe_<vx>' observed in search results heading.", impact: "Crafted links could execute arbitrary JavaScript in a visitor's browser.", recommendation: "Encode reflected output by HTML context and enforce a strict Content-Security-Policy." },
      { name: "Exposed Environment Configuration File (.env)", category: "Exposed Files & Directories", severity: "High", confidence: "Potential", affected_endpoint: `${targetUrl}/.env`, description: "Public HEAD request to /.env returned HTTP 200 OK without downloading file contents.", evidence: `HEAD ${targetUrl}/.env returned HTTP 200 OK (Content-Type: text/plain).`, impact: "Configuration files often expose database credentials and API keys.", recommendation: "Block public web access to dotfiles and rotate exposed credentials." },
      { name: "Missing Content-Security-Policy (CSP) Header", category: "Security Headers", severity: "Medium", confidence: "Confirmed", affected_endpoint: targetUrl, description: "The HTTP response does not include a Content-Security-Policy header.", evidence: "Header 'Content-Security-Policy' missing from HTTP 200 response.", impact: "Increases susceptibility to XSS and unauthorized script injection.", recommendation: "Add Content-Security-Policy: default-src 'self'; script-src 'self'." },
      { name: "Missing Strict-Transport-Security (HSTS) Header", category: "Security Headers", severity: "Medium", confidence: "Confirmed", affected_endpoint: targetUrl, description: "Strict-Transport-Security header is missing on HTTPS responses.", evidence: "Header 'Strict-Transport-Security' missing from HTTP 200 response.", impact: "Exposes users to SSL stripping or downgrade attacks.", recommendation: "Configure Strict-Transport-Security: max-age=31536000; includeSubDomains." },
      { name: "Insecure Cookie Configuration (session_id)", category: "HTTP Configuration", severity: "Medium", confidence: "Confirmed", affected_endpoint: `${targetUrl}/login`, description: "Cookie 'session_id' lacks HttpOnly and SameSite attributes.", evidence: "Set-Cookie header observed without HttpOnly, SameSite.", impact: "Client-side scripts may read session cookies and CSRF risk increases.", recommendation: "Set Secure, HttpOnly, and SameSite=Lax on authentication cookies." },
      { name: "Missing X-Content-Type-Options Header", category: "Security Headers", severity: "Low", confidence: "Confirmed", affected_endpoint: targetUrl, description: "X-Content-Type-Options: nosniff header was not returned.", evidence: "Header 'X-Content-Type-Options' missing from HTTP 200 response.", impact: "Browsers may MIME-sniff files into executable content.", recommendation: "Add X-Content-Type-Options: nosniff." },
      { name: "Server Technology Banner Disclosure", category: "Security Headers", severity: "Informational", confidence: "Confirmed", affected_endpoint: targetUrl, description: "Response headers reveal software and framework versions.", evidence: "Server: nginx/1.18.0; X-Powered-By: Express", impact: "Helps attackers fingerprint server versions.", recommendation: "Suppress or minimize Server and X-Powered-By headers." },
    ];
    const counts = { Critical: 1, High: 2, Medium: 3, Low: 1, Informational: 1, total: findings.length };
    const id = state.scans.length > 0 ? Math.max(...state.scans.map((s) => s.id)) + 1 : 1;
    return {
      id,
      _is_demo: true,
      target_url: targetUrl,
      normalized_url: targetUrl,
      status: "completed",
      progress: 100,
      security_score: 37,
      risk_grade: "D",
      assessment_summary: "[Demo Data] Realistic sample assessment — run a live scan or use the Practice Lab for real checks.",
      requests_sent: 24,
      duration_seconds: 3.4,
      http_status: 200,
      ssl_status: "Valid (TLSv1.3, 214d left)",
      created_at: istNowString(),
      counts,
      vulnerabilities: findings,
      header_results: [
        { header: "Content-Security-Policy", present: false, value: "Missing", severity: "Medium" },
        { header: "Strict-Transport-Security", present: false, value: "Missing", severity: "Medium" },
        { header: "X-Content-Type-Options", present: false, value: "Missing", severity: "Low" },
        { header: "X-Frame-Options", present: true, value: "SAMEORIGIN", severity: "Medium" },
        { header: "Referrer-Policy", present: true, value: "strict-origin-when-cross-origin", severity: "Low" },
        { header: "Permissions-Policy", present: false, value: "Not set (optional)", severity: "Informational" },
      ],
      ssl_details: { enabled: true, protocol: "TLSv1.3", cipher: "TLS_AES_256_GCM_SHA384", issuer: "Let's Encrypt, R10", subject: "demo-store.vulnexis-lab.example", expires_at: "Jun 28 23:59:59 2027 GMT", days_remaining: 214 },
      checks: [
        { key: "reachability", label: "Target Reachability & Endpoint Discovery", status: "completed" },
        { key: "ssl", label: "SSL/TLS Certificate & Encryption Check", status: "completed" },
        { key: "headers", label: "HTTP Security Headers Analysis", status: "completed" },
        { key: "http", label: "HTTP Configuration & Cookie Security", status: "completed" },
        { key: "sqli", label: "SQL Injection Indicator Scan", status: "completed" },
        { key: "xss", label: "Reflected XSS Indicator Scan", status: "completed" },
        { key: "exposure", label: "Directory & Sensitive File Exposure", status: "completed" },
      ],
    };
  }

  async function handleLoadSample() {
    if (state.backendOnline) {
      try {
        const r = await fetch("/api/scans/sample", { method: "POST" });
        if (r.ok) {
          const d = await r.json();
          state.currentScan = { ...d.scan, _is_demo: true };
          await refreshHistoryAndLogs();
          renderDashboard();
          renderVulnerabilities();
          showToast("Demo report loaded (labeled as sample data).");
          navigateTo("dashboard");
          return;
        }
      } catch (_) {}
    }
    const sample = buildSampleScan();
    state.scans.unshift(sample);
    state.currentScan = sample;
    addLocalLog("SAMPLE_LOADED", sample.target_url, `Loaded demo assessment #${sample.id}.`);
    saveLocalState();
    renderDashboard();
    renderVulnerabilities();
    renderReportsPage();
    showToast("Demo report loaded (labeled as sample data).");
    navigateTo("dashboard");
  }

  /* ── Scanner ────────────────────────────────────────────── */
  function validateUrlClient(rawUrl, allowLocalLab) {
    let u = (rawUrl || "").trim();
    if (!u) return { valid: false, error: "Please enter a target website URL." };
    if (/\s/.test(u)) return { valid: false, error: "URLs cannot contain spaces." };
    if (!u.includes("://")) u = `https://${u}`;
    let parsed;
    try { parsed = new URL(u); } catch (_) {
      return { valid: false, error: "Please enter a valid web address such as https://example.com." };
    }
    if (!["http:", "https:"].includes(parsed.protocol)) {
      return { valid: false, error: "Only http:// and https:// URLs are allowed." };
    }
    const host = parsed.hostname.toLowerCase();
    if (host === "169.254.169.254" || host === "metadata.google.internal") {
      return { valid: false, error: "Cloud metadata IP addresses are blocked for SSRF protection." };
    }
    const isLocal = host === "localhost" || host === "127.0.0.1" || host === "::1" || host.startsWith("192.168.") || host.startsWith("10.");
    if (!allowLocalLab && isLocal) {
      return { valid: false, error: "Localhost and private IPs are blocked by default. Tick Controlled Local Lab Mode for local practice targets." };
    }
    return { valid: true, normalized: parsed.href };
  }

  function showError(htmlOrText) {
    const b = $("scanErrorBanner");
    if (!b) return;
    b.innerHTML = htmlOrText;
    b.classList.remove("hidden");
  }

  function appendConsoleLine(msg) {
    const el = $("scannerConsole");
    if (!el) return;
    const ts = new Date().toTimeString().slice(0, 8);
    el.textContent += `\n[${ts}] ${msg}`;
    el.scrollTop = el.scrollHeight;
  }

  function renderScanChecklist(checks) {
    const c = $("scanChecklist");
    if (!c) return;
    c.innerHTML = checks.map((x) => `
      <div class="check-row ${esc(x.status)}">
        <span class="check-dot"></span>
        <span>${esc(x.label)}</span>
        <span class="check-state">${esc(x.status)}</span>
      </div>`).join("");
  }

  function startElapsedClock() {
    stopElapsedClock();
    state.scanStartedAtMs = performance.now();
    state.elapsedTimer = setInterval(() => {
      if ($("elapsedTimeText")) {
        $("elapsedTimeText").textContent = `${((performance.now() - state.scanStartedAtMs) / 1000).toFixed(1)}s`;
      }
    }, 100);
  }

  function stopElapsedClock() {
    if (state.elapsedTimer) {
      clearInterval(state.elapsedTimer);
      state.elapsedTimer = null;
    }
  }

  function setStartScanBtnState(isRunning) {
    const btn = $("startScanBtn");
    if (btn) {
      btn.disabled = isRunning;
      btn.textContent = isRunning ? "Scanning…" : "Start Scan";
    }
    const badge = $("scanStateBadge");
    if (badge && isRunning) {
      badge.textContent = "Running";
      badge.className = "badge badge-info";
    }
  }

  function showCancelBtn(scanId) {
    const btn = $("cancelScanBtn");
    if (!btn) return;
    btn.classList.remove("hidden");
    btn.disabled = false;
    btn.onclick = async () => {
      btn.disabled = true;
      try {
        await fetch(`/api/scans/${scanId}/cancel`, { method: "POST" });
        appendConsoleLine("Cancellation requested — finishing current check…");
        showToast("Scan cancellation requested.");
      } catch (_) {}
    };
  }

  function hideCancelBtn() {
    const btn = $("cancelScanBtn");
    if (btn) {
      btn.classList.add("hidden");
      btn.disabled = false;
    }
  }

  async function handleStartScan(e) {
    e.preventDefault();
    if ($("scanErrorBanner")) $("scanErrorBanner").classList.add("hidden");

    const rawUrl     = ($("targetUrlInput")?.value || "").trim();
    const authorized = Boolean($("authConfirmCheckbox")?.checked);
    const allowLab   = Boolean($("localLabCheckbox")?.checked);
    const modules    = Array.from(document.querySelectorAll('input[name="modules"]:checked')).map((el) => el.value);

    if (!authorized) {
      showError("Please confirm that you own this website or have explicit permission to scan it.");
      return;
    }
    if (modules.length === 0) {
      showError("Select at least one security check module before starting.");
      return;
    }

    const cv = validateUrlClient(rawUrl, allowLab);
    if (!cv.valid) { showError(cv.error); return; }

    if (!state.backendOnline) {
      showError(
        `<strong>Python Flask engine is offline.</strong><br/>
        Vulnexis never fakes live scan results. To run real checks:<br/>
        <ol style="margin:6px 0 0 18px; padding:0;">
          <li>Open PowerShell in the project directory.</li>
          <li>Run: <code>py app.py</code></li>
          <li>Open <code>http://127.0.0.1:5000</code> and start your scan.</li>
        </ol>`
      );
      appendConsoleLine("Engine offline — start py app.py to run live scans.");
      showToast("Engine offline — start Flask first.", true);
      return;
    }

    setStartScanBtnState(true);
    if ($("scanCompleteActions")) $("scanCompleteActions").classList.add("hidden");
    if ($("scannerConsole")) $("scannerConsole").textContent = `[vulnexis] Target validated: ${cv.normalized}`;
    startElapsedClock();

    try {
      const r = await fetch("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: rawUrl, authorized, allow_local_lab: allowLab, modules }),
      });
      const d = await r.json();
      if (!r.ok) throw new Error(d.error || "Unable to start the scan.");
      state.currentScanId = d.scan_id;
      appendConsoleLine(`Scan #${d.scan_id} started on Flask backend.`);
      showToast(`Scan #${d.scan_id} started.`);
      showCancelBtn(d.scan_id);
      pollBackendScan(d.scan_id);
    } catch (err) {
      stopElapsedClock();
      setStartScanBtnState(false);
      hideCancelBtn();
      showError(esc(err.message));
      showToast(err.message, true);
    }
  }

  function pollBackendScan(scanId) {
    if (state.activePollTimer) clearInterval(state.activePollTimer);
    let lastCheck = "";

    const tick = async () => {
      try {
        const r = await fetch(`/api/scans/${scanId}`);
        if (!r.ok) return;
        const { scan } = await r.json();

        if ($("progressBarFill"))     $("progressBarFill").style.width = `${scan.progress}%`;
        if ($("progressPercentText")) $("progressPercentText").textContent = `${scan.progress}%`;
        if ($("currentCheckLabel"))   $("currentCheckLabel").textContent = scan.current_check || "Scanning…";
        if ($("requestsSentText"))    $("requestsSentText").textContent = `${scan.requests_sent || 0} / 35`;

        if (scan.checks) renderScanChecklist(scan.checks);
        if (scan.current_check && scan.current_check !== lastCheck) {
          lastCheck = scan.current_check;
          appendConsoleLine(`Stage: ${scan.current_check}`);
        }

        const badge = $("scanStateBadge");
        if (badge) {
          badge.textContent = scan.status.toUpperCase();
          badge.className = `badge ${statusBadgeClass(scan.status)}`;
        }

        if (["completed", "failed", "cancelled"].includes(scan.status)) {
          clearInterval(state.activePollTimer);
          state.activePollTimer = null;
          state.currentScanId = null;
          stopElapsedClock();
          setStartScanBtnState(false);
          hideCancelBtn();

          if (scan.status === "completed") {
            state.currentScan = scan;
            appendConsoleLine(`Completed: ${scan.counts.total} finding(s) · Score ${scan.security_score}/100 (Grade ${scan.risk_grade}).`);
            if ($("scanCompleteActions")) $("scanCompleteActions").classList.remove("hidden");
            showToast(`Scan #${scan.id} complete — Score ${scan.security_score}/100 (${scan.risk_grade}).`);
          } else if (scan.status === "cancelled") {
            appendConsoleLine("Scan was cancelled before completion.");
            showToast("Scan cancelled.", true);
          } else {
            appendConsoleLine(`Scan failed: ${scan.error_message || "Target unreachable."}`);
            showError(esc(scan.error_message || "Scan failed."));
            showToast("Scan failed — check the error message.", true);
          }

          await refreshHistoryAndLogs();
          renderDashboard();
          renderVulnerabilities();
        }
      } catch (_) {}
    };

    tick();
    state.activePollTimer = setInterval(tick, 600);
  }

  /* ── Dashboard Rendering ────────────────────────────────── */
  function updateDashboardStats() {
    const realScans = state.scans.filter((s) => !s._is_demo && !(s.target_url || "").includes("vulnexis-lab"));
    const completedReal = realScans.filter((s) => s.status === "completed");

    if ($("statTotalScans")) $("statTotalScans").textContent = String(realScans.length);

    let totalVulns = 0;
    let critHigh = 0;
    completedReal.forEach((s) => {
      totalVulns += s.counts?.total || 0;
      critHigh += (s.counts?.Critical || 0) + (s.counts?.High || 0);
    });
    if ($("statTotalVulns"))   $("statTotalVulns").textContent = String(totalVulns);
    if ($("statCriticalHigh")) $("statCriticalHigh").textContent = String(critHigh);

    const latest = completedReal[0];
    if ($("statAvgScore")) $("statAvgScore").textContent = latest ? `${latest.security_score}/100` : "—";
    if ($("statAvgHint"))  $("statAvgHint").textContent = latest ? `Latest: ${hostLabel(latest.normalized_url)}` : "No completed scan yet";

    renderRecentList();
    renderActivityChart();
  }

  function renderRecentList() {
    const scansEl   = $("recentScansList");
    const reportsEl = $("recentReportsList");
    const items = state.scans.slice(0, 5);

    if (scansEl) {
      if (!items.length) {
        scansEl.innerHTML = `<li style="color:var(--text-muted);font-size:13px">No scans recorded yet.</li>`;
      } else {
        scansEl.innerHTML = items.map((s) => {
          const scoreCol = s.security_score >= 75 ? "var(--success)" : s.security_score >= 55 ? "var(--sev-medium)" : "var(--sev-critical)";
          return `
            <li class="clickable-row" data-load-scan="${s.id}" title="Click to load into Dashboard">
              <div class="recent-item-main">
                <b>${esc(hostLabel(s.normalized_url || s.target_url))}</b>
                <span>#${s.id} · ${esc(s.created_at || "—")}</span>
              </div>
              <div class="recent-item-side">
                <strong style="font-family:var(--font-mono);color:${scoreCol}">${s.security_score}/100</strong>
                <span class="badge ${statusBadgeClass(s.status)}">${esc(s.status)}</span>
              </div>
            </li>`;
        }).join("");
      }
    }

    if (reportsEl) {
      const completed = items.filter((s) => s.status === "completed");
      if (!completed.length) {
        reportsEl.innerHTML = `<li style="color:var(--text-muted);font-size:13px">Reports appear here after your first completed scan.</li>`;
      } else {
        reportsEl.innerHTML = completed.map((s) => `
          <li>
            <div class="recent-item-main">
              <b>${esc(hostLabel(s.normalized_url || s.target_url))}</b>
              <span>Scan #${s.id} · Grade ${esc(s.risk_grade || "—")} · ${s.counts?.total || 0} item(s)</span>
            </div>
            <div class="recent-item-side">
              <button type="button" class="btn btn-ghost btn-sm quick-view-btn" data-id="${s.id}">View</button>
              <button type="button" class="btn btn-primary btn-sm quick-pdf-btn" data-id="${s.id}">PDF</button>
            </div>
          </li>`).join("");
      }
    }
  }

  function renderActivityChart() {
    const svg  = $("activityChartSvg");
    const note = $("activityEmptyNote");
    if (!svg) return;

    const completed = state.scans.filter((s) => s.status === "completed");
    if (!completed.length) {
      svg.innerHTML = `<text x="320" y="104" text-anchor="middle" fill="var(--text-muted)" font-size="13">Run scans to visualize your website security score trend.</text>`;
      if (note) note.hidden = false;
      return;
    }
    if (note) note.hidden = true;

    const padX = 40, padY = 24, w = 640 - padX * 2, h = 200 - padY * 2;
    const pts = completed.slice(0, 12).reverse().map((s, i, arr) => ({
      x: padX + (arr.length === 1 ? w / 2 : (i / (arr.length - 1)) * w),
      y: padY + h - (Number(s.security_score || 0) / 100) * h,
      score: s.security_score,
      label: `#${s.id}`,
    }));

    const grid = [0, 50, 100].map((v) => {
      const y = padY + h - (v / 100) * h;
      return `<line x1="${padX}" y1="${y}" x2="${padX + w}" y2="${y}" stroke="var(--border)" stroke-dasharray="3 3"/>
              <text x="${padX - 8}" y="${y + 4}" text-anchor="end" fill="var(--text-muted)" font-size="10">${v}</text>`;
    }).join("");

    const pathD = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
    const areaD = `${pathD} L${pts[pts.length - 1].x.toFixed(1)},${padY + h} L${pts[0].x.toFixed(1)},${padY + h} Z`;

    const dots = pts.map((p) => `
      <circle cx="${p.x}" cy="${p.y}" r="4.5" fill="var(--accent)" stroke="var(--bg-card)" stroke-width="2"/>
      <text x="${p.x}" y="${p.y - 9}" text-anchor="middle" fill="var(--text-primary)" font-size="10" font-weight="600">${p.score}</text>
      <text x="${p.x}" y="${padY + h + 15}" text-anchor="middle" fill="var(--text-muted)" font-size="10">${p.label}</text>`).join("");

    svg.innerHTML = `${grid}<path d="${areaD}" fill="var(--accent)" opacity="0.09"/><path d="${pathD}" fill="none" stroke="var(--accent)" stroke-width="2.2" stroke-linejoin="round"/>${dots}`;
  }

  function renderHeaderMatrix(headersList) {
    const c = $("headerMatrixContainer");
    if (!c) return;
    if (!headersList || !headersList.length) {
      c.innerHTML = `<p class="muted" style="margin:0">Security header matrix is not available for this scan.</p>`;
      return;
    }
    c.innerHTML = headersList.map((h) => {
      const hint = HEADER_HINTS[h.header] || "";
      return `
        <div class="matrix-row" title="${esc(hint)}">
          <div>
            <strong>${esc(h.header)}</strong>
            ${hint ? `<div class="matrix-sub">${esc(hint)}</div>` : ""}
            <div class="matrix-val" title="${esc(h.value)}">${esc(h.value)}</div>
          </div>
          <span class="badge ${h.present ? "badge-confirmed" : h.severity === "Informational" ? "badge-info" : "badge-medium"}">
            ${h.present ? "Pass" : String(h.value || "").includes("N/A") ? "N/A" : h.severity === "Informational" ? "Optional" : "Missing"}
          </span>
        </div>`;
    }).join("");
  }

  function renderSslInspector(ssl) {
    const c = $("sslInspectorContainer");
    if (!c) return;
    if (!ssl || Object.keys(ssl).length === 0) {
      c.innerHTML = `<p class="muted" style="margin:0">TLS certificate metadata was not collected for this scan.</p>`;
      return;
    }
    c.innerHTML = `
      <div class="ssl-kv-grid">
        <div class="ssl-kv"><span>TLS protocol</span><strong>${esc(ssl.protocol || "Unknown")}</strong></div>
        <div class="ssl-kv"><span>Cipher suite</span><strong>${esc(ssl.cipher || "Unknown")}</strong></div>
        <div class="ssl-kv"><span>Subject</span><strong>${esc(ssl.subject || "—")}</strong></div>
        <div class="ssl-kv"><span>Issuer</span><strong>${esc(ssl.issuer || "—")}</strong></div>
        <div class="ssl-kv"><span>Expires</span><strong>${esc(ssl.expires_at || "N/A")}</strong></div>
        <div class="ssl-kv"><span>Days remaining</span><strong>${ssl.days_remaining != null ? `${ssl.days_remaining} days` : "N/A"}</strong></div>
      </div>`;
  }

  function renderDashboard() {
    const scan = state.currentScan;
    if (!scan) {
      if ($("dashboardEmptyState"))    $("dashboardEmptyState").classList.remove("hidden");
      if ($("dashboardContent"))       $("dashboardContent").classList.add("hidden");
      if ($("activeTargetText"))       $("activeTargetText").textContent = "None";
      if ($("navVulnCount"))           $("navVulnCount").textContent = "0";
      if ($("currentAssessmentTarget")) $("currentAssessmentTarget").textContent = "Run a scan or load the demo report";
      updateDashboardStats();
      return;
    }

    if ($("dashboardEmptyState")) $("dashboardEmptyState").classList.add("hidden");
    if ($("dashboardContent"))    $("dashboardContent").classList.remove("hidden");

    const urlLabel = scan.normalized_url || scan.target_url;
    if ($("activeTargetText"))        $("activeTargetText").textContent = hostLabel(urlLabel);
    if ($("navVulnCount"))            $("navVulnCount").textContent = String(scan.counts?.total || 0);
    if ($("currentAssessmentTarget")) $("currentAssessmentTarget").textContent = urlLabel;

    const isDemo = Boolean(scan._is_demo || (scan.target_url || "").includes("vulnexis-lab"));
    if ($("currentAssessmentBadge")) $("currentAssessmentBadge").hidden = !isDemo;

    const vulns = scan.vulnerabilities || [];
    const confirmedCount = vulns.filter((v) => v.confidence === "Confirmed").length;
    const potentialCount = vulns.length - confirmedCount;

    if ($("kpiScore"))           $("kpiScore").textContent = String(scan.security_score ?? 0);
    if ($("kpiGrade"))           $("kpiGrade").textContent = scan.risk_grade || "—";
    if ($("kpiAssessment"))      $("kpiAssessment").textContent = scan.assessment_summary || "";
    if ($("kpiTotal"))           $("kpiTotal").textContent = String(scan.counts?.total || 0);
    if ($("kpiConfidenceSplit")) $("kpiConfidenceSplit").textContent = `(${confirmedCount} Confirmed · ${potentialCount} Potential)`;
    if ($("kpiCritical"))        $("kpiCritical").textContent = String(scan.counts?.Critical || 0);
    if ($("kpiHigh"))            $("kpiHigh").textContent = String(scan.counts?.High || 0);
    if ($("kpiMedium"))          $("kpiMedium").textContent = String(scan.counts?.Medium || 0);
    if ($("kpiLowInfo"))         $("kpiLowInfo").textContent = String((scan.counts?.Low || 0) + (scan.counts?.Informational || 0));

    if ($("dashTargetUrl"))  $("dashTargetUrl").textContent = urlLabel;
    if ($("dashScanDate"))   $("dashScanDate").textContent = scan.created_at || "—";
    if ($("dashHttpStatus")) $("dashHttpStatus").textContent = scan.http_status ? `HTTP ${scan.http_status}` : "—";
    if ($("dashSslStatus"))  $("dashSslStatus").textContent = scan.ssl_status || "—";
    if ($("dashPerf"))       $("dashPerf").textContent = `${scan.requests_sent || 0} reqs · ${scan.duration_seconds || 0}s`;

    const barWrap = $("dashSeverityBar");
    if (barWrap) {
      const c = scan.counts || {};
      const total = Math.max(c.total || 0, 1);
      if ((c.total || 0) === 0) {
        barWrap.innerHTML = `<div class="sev-seg sev-seg-ok" style="width:100%" title="No security issues detected"></div>`;
      } else {
        const segs = [
          ["Critical", c.Critical || 0, "sev-seg-crit"],
          ["High", c.High || 0, "sev-seg-high"],
          ["Medium", c.Medium || 0, "sev-seg-med"],
          ["Low", c.Low || 0, "sev-seg-low"],
          ["Informational", c.Informational || 0, "sev-seg-info"],
        ].filter(([, n]) => n > 0);
        barWrap.innerHTML = segs.map(([lbl, n, cls]) =>
          `<div class="sev-seg ${cls}" style="width:${((n / total) * 100).toFixed(1)}%" title="${lbl}: ${n}"></div>`
        ).join("");
      }
    }

    renderHeaderMatrix(scan.header_results || []);
    renderSslInspector(scan.ssl_details || {});
    updateDashboardStats();
  }

  /* ── Vulnerability Reports Rendering ────────────────────── */
  function filterVulnerabilitiesBySeverity(sev) {
    state.vulnFilters.severity = sev;
    document.querySelectorAll("#severityFilterPills .pill").forEach((p) => {
      p.classList.toggle("active", p.dataset.sev === sev);
    });
    renderVulnerabilities();
    navigateTo("vulnerabilities");
  }

  function renderVulnerabilities() {
    const container = $("vulnListContainer");
    const scan = state.currentScan;
    if (!container) return;

    const c = scan?.counts || {};
    if ($("vulnSummaryTitle")) {
      $("vulnSummaryTitle").textContent = scan
        ? `Vulnerability Report — ${hostLabel(scan.normalized_url || scan.target_url)}`
        : "Vulnerability Report Summary";
    }
    if ($("vulnSummarySub")) {
      $("vulnSummarySub").textContent = scan
        ? "Short explanations, real-life risks, and step-by-step solutions for every finding."
        : "Run a scan or open the demo report to inspect plain-English explanations and step-by-step solutions.";
    }
    if ($("repSumUrl"))    $("repSumUrl").textContent    = scan ? (scan.normalized_url || scan.target_url) : "—";
    if ($("repSumDate"))   $("repSumDate").textContent   = scan ? (scan.created_at || "—") : "—";
    if ($("repSumStatus")) $("repSumStatus").textContent = scan ? `${scan.assessment_summary || ""} (${scan.security_score}/100 · Grade ${scan.risk_grade})` : "—";
    if ($("repSumTotal"))  $("repSumTotal").textContent  = String(c.total || 0);
    if ($("repSumCrit"))   $("repSumCrit").textContent   = String(c.Critical || 0);
    if ($("repSumHigh"))   $("repSumHigh").textContent   = String(c.High || 0);
    if ($("repSumMed"))    $("repSumMed").textContent    = String(c.Medium || 0);
    if ($("repSumLow")) {
      const lowCnt = c.Low || 0;
      const infoCnt = c.Informational || 0;
      $("repSumLow").textContent = infoCnt > 0 ? `${lowCnt} Low · ${infoCnt} Info` : String(lowCnt);
    }

    if (!scan || !scan.vulnerabilities || scan.vulnerabilities.length === 0) {
      document.querySelectorAll("#severityFilterPills .pill").forEach((p) => {
        const base = p.dataset.sev === "Informational" ? "Info" : p.dataset.sev;
        p.textContent = `${base} (0)`;
      });
      container.innerHTML = `<div class="card"><p class="muted" style="margin:0">${scan ? "No security vulnerabilities or warnings were detected for this scan." : "No vulnerabilities loaded yet. Start a scan or open the demo report."}</p></div>`;
      return;
    }

    const sevCounts = { All: scan.vulnerabilities.length, Critical: 0, High: 0, Medium: 0, Low: 0, Informational: 0 };
    scan.vulnerabilities.forEach((v) => { sevCounts[v.severity] = (sevCounts[v.severity] || 0) + 1; });
    document.querySelectorAll("#severityFilterPills .pill").forEach((p) => {
      const s = p.dataset.sev;
      const lbl = s === "Informational" ? "Info" : s;
      p.textContent = `${lbl} (${sevCounts[s] || 0})`;
    });

    const cats = Array.from(new Set(scan.vulnerabilities.map((v) => v.category)));
    const catSel = $("categoryFilter");
    if (catSel) {
      const prev = catSel.value;
      catSel.innerHTML = `<option value="All">All categories</option>` + cats.map((cName) => `<option value="${esc(cName)}">${esc(cName)}</option>`).join("");
      catSel.value = cats.includes(prev) ? prev : "All";
    }

    const q = state.vulnFilters.search.toLowerCase();
    const filtered = scan.vulnerabilities.filter((v) => {
      if (state.vulnFilters.severity !== "All" && v.severity !== state.vulnFilters.severity) return false;
      if (state.vulnFilters.confidence !== "All" && v.confidence !== state.vulnFilters.confidence) return false;
      if (state.vulnFilters.category !== "All" && v.category !== state.vulnFilters.category) return false;
      if (q) {
        const hay = `${v.name} ${v.category} ${v.affected_endpoint} ${v.description} ${v.evidence} ${v.recommendation}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      container.innerHTML = `<div class="card"><p class="muted" style="margin:0">No findings match your current filters.</p></div>`;
      return;
    }

    container.innerHTML = filtered.map((v, idx) => {
      const g = simpleVulnGuide(v);
      const confNote = v.confidence === "Confirmed"
        ? "Confirmed — directly observed in server configuration or response."
        : "Potential — safe probe triggered an indicator; verify in source code.";
      return `
        <article class="vuln-card">
          <div class="vuln-card-top">
            <div>
              <h4 class="vuln-title">Vulnerability #${idx + 1}: ${esc(v.name)}</h4>
              <span class="muted">${esc(v.category)}</span>
            </div>
            <div class="vuln-badges">
              <span class="badge ${severityBadgeClass(v.severity)}">Severity: ${esc(v.severity)}</span>
              <span class="badge ${v.confidence === "Confirmed" ? "badge-confirmed" : "badge-potential"}">${esc(v.confidence)}</span>
            </div>
          </div>

          <div class="vuln-simple-list">
            <div class="vuln-simple-item"><strong>What is it?</strong> ${esc(g.what)}</div>
            <div class="vuln-simple-item"><strong>Why is it dangerous?</strong> ${esc(g.danger)}</div>
            <div class="vuln-simple-item"><strong>Real-life Example:</strong> ${esc(g.example)}</div>
          </div>

          <div class="vuln-solution-box">
            <h5>Recommended Solution</h5>
            <div><strong>Solution:</strong> ${esc(g.solution)}</div>
            <div>
              <strong>How to fix:</strong>
              <ol class="vuln-solution-steps">${g.steps.map((s) => `<li>${esc(s)}</li>`).join("")}</ol>
            </div>
            <div>
              <strong>Code Example:</strong>
              <code class="vuln-code-snippet">${esc(g.code)}</code>
            </div>
            <div><strong>Prevention Tips:</strong> ${esc(g.prevention)}</div>
          </div>

          <details class="tech-details">
            <summary>Technical Details</summary>
            <div class="tech-details-grid">
              <div class="vuln-field"><label>Affected URL</label><div class="evidence-code">${esc(v.affected_endpoint)}</div></div>
              <div class="vuln-field"><label>Evidence Observed</label><div class="evidence-code">${esc(v.evidence)}</div></div>
              <div class="vuln-field"><label>Technical Description</label><p>${esc(v.description)}</p></div>
              <div class="vuln-field"><label>Confidence</label><p>${esc(confNote)}</p></div>
            </div>
          </details>
        </article>`;
    }).join("");
  }

  /* ── Reports, Exports & History ─────────────────────────── */
  function renderReportsPage() {
    const tbody     = $("reportsHistoryTbody");
    const baseSel   = $("compareBaseSelect");
    const targetSel = $("compareTargetSelect");

    if (tbody) {
      if (!state.scans.length) {
        tbody.innerHTML = `<tr><td colspan="7" class="muted">No scans recorded yet. Run a scan to build history.</td></tr>`;
      } else {
        tbody.innerHTML = state.scans.map((s) => {
          const c = s.counts || {};
          const demoTag = (s._is_demo || (s.target_url || "").includes("vulnexis-lab")) ? ' <span class="badge badge-demo" style="margin-left:4px">demo</span>' : "";
          return `
            <tr class="clickable-row" data-scan-id="${s.id}">
              <td class="mono">#${s.id}</td>
              <td class="mono" style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(s.normalized_url || s.target_url)}">${esc(hostLabel(s.normalized_url || s.target_url))}${demoTag}</td>
              <td>${esc(s.created_at)}</td>
              <td><strong>${s.security_score}/100</strong> (${esc(s.risk_grade)})</td>
              <td>
                <span class="badge badge-critical">${c.Critical || 0}</span>
                <span class="badge badge-high">${c.High || 0}</span>
                <span class="badge badge-medium">${c.Medium || 0}</span>
                <span class="badge badge-low">${c.Low || 0}</span>
              </td>
              <td><span class="badge ${statusBadgeClass(s.status)}">${esc(s.status)}</span></td>
              <td>
                <div class="action-group">
                  <button type="button" class="btn btn-ghost btn-sm view-report-btn" data-id="${s.id}">View</button>
                  <button type="button" class="btn btn-ghost btn-sm pdf-report-btn" data-id="${s.id}">PDF</button>
                  <button type="button" class="btn btn-ghost btn-sm json-report-btn" data-id="${s.id}">JSON</button>
                  <button type="button" class="btn btn-danger btn-sm delete-report-btn" data-id="${s.id}">Delete</button>
                </div>
              </td>
            </tr>`;
        }).join("");
      }
    }

    const opts = state.scans
      .filter((s) => s.status === "completed")
      .map((s) => `<option value="${s.id}">#${s.id} — ${esc(hostLabel(s.normalized_url))} (${s.security_score}/100)</option>`)
      .join("");
    if (baseSel)   baseSel.innerHTML   = `<option value="">Baseline scan…</option>${opts}`;
    if (targetSel) targetSel.innerHTML = `<option value="">Newer scan…</option>${opts}`;

    const logBox = $("auditLogList");
    if (logBox) {
      logBox.innerHTML = !state.logs.length
        ? `<p class="muted" style="margin:0">No audit events logged yet.</p>`
        : state.logs.slice(0, 20).map((l) => `
            <div class="audit-row">
              <strong>[${esc(l.event_type)}]</strong> ${esc(l.message)}
              <div class="muted">${esc(l.created_at)} · ${esc(l.target_url)}</div>
            </div>`).join("");
    }
  }

  async function deleteScanById(scanId) {
    if (state.backendOnline) {
      const r = await fetch(`/api/scans/${scanId}`, { method: "DELETE" });
      if (!r.ok) { showToast("Could not delete scan.", true); return; }
    } else {
      state.scans = state.scans.filter((s) => s.id !== Number(scanId));
      addLocalLog("SCAN_DELETED", "-", `Deleted scan #${scanId}.`);
      saveLocalState();
    }
    if (state.currentScan?.id === Number(scanId)) {
      state.currentScan = state.scans.find((s) => s.id !== Number(scanId)) || null;
    }
    await refreshHistoryAndLogs();
    renderDashboard();
    renderVulnerabilities();
    showToast(`Scan #${scanId} deleted.`);
  }

  function exportJsonReport(scanId) {
    if (state.backendOnline) { window.open(`/api/scans/${scanId}/json`, "_blank"); return; }
    const scan = state.scans.find((s) => s.id === Number(scanId)) || state.currentScan;
    if (!scan) return;
    const a = Object.assign(document.createElement("a"), {
      href: URL.createObjectURL(new Blob([JSON.stringify(scan, null, 2)], { type: "application/json" })),
      download: buildReportFilename(scan, "json"),
    });
    a.click();
    URL.revokeObjectURL(a.href);
    showToast(`Exported JSON report for Scan #${scan.id}.`);
  }

  async function openReportPreviewModal(scanId) {
    let scan = state.currentScan;
    if (!scan || scan.id !== Number(scanId)) {
      await loadScanIntoDashboard(scanId);
      scan = state.currentScan;
    }
    if (!scan) return;

    const c = scan.counts || {};
    const mb = $("reportModalBody");
    if (!mb) return;
    mb.innerHTML = `
      <h2>Vulnexis — Vulnerability &amp; Solution Report</h2>
      <p>
        <strong>Website URL:</strong> ${esc(scan.normalized_url)}<br/>
        <strong>Scan Date &amp; Time:</strong> ${esc(scan.created_at)}<br/>
        <strong>Overall Security Status:</strong> ${esc(scan.assessment_summary)} (Score ${scan.security_score}/100 · Grade ${esc(scan.risk_grade)})<br/>
        <strong>Total Vulnerabilities Found:</strong> ${c.total || 0}
        (Critical: ${c.Critical || 0} · High: ${c.High || 0} · Medium: ${c.Medium || 0} · Low: ${c.Low || 0} · Info: ${c.Informational || 0})
      </p>
      <hr/>
      <h3>Detected Issues &amp; Solutions (${c.total || 0})</h3>
      ${!(scan.vulnerabilities || []).length
        ? "<p>No vulnerabilities or warnings were detected during this scan.</p>"
        : (scan.vulnerabilities || []).map((v, i) => {
            const g = simpleVulnGuide(v);
            return `
              <div class="report-finding">
                <strong>Vulnerability #${i + 1}: ${esc(v.name)}</strong> — <em>Severity: ${esc(v.severity)} (${esc(v.confidence)})</em>
                <p><b>What is it?</b> ${esc(g.what)}</p>
                <p><b>Why is it dangerous?</b> ${esc(g.danger)}</p>
                <p><b>Real-life Example:</b> ${esc(g.example)}</p>
                <p><b>Solution:</b> ${esc(g.solution)}</p>
                <p><b>How to fix:</b></p>
                <ol style="margin:4px 0 6px 20px">${g.steps.map((s) => `<li>${esc(s)}</li>`).join("")}</ol>
                <p><b>Code Example:</b> <code>${esc(g.code)}</code></p>
                <p><b>Prevention:</b> ${esc(g.prevention)}</p>
                <details style="margin-top:8px">
                  <summary style="cursor:pointer;font-size:12px;color:#535068">Technical Details</summary>
                  <p style="font-size:12px;margin-top:6px"><b>Affected URL:</b> <code>${esc(v.affected_endpoint)}</code><br/><b>Evidence:</b> <code>${esc(v.evidence)}</code></p>
                </details>
              </div>`;
          }).join("")}`;
    if ($("reportModal")) $("reportModal").classList.remove("hidden");
  }

  async function downloadOrPreviewPdf(scanId) {
    if (state.backendOnline && state.pdfEnabled) {
      window.open(`/api/scans/${scanId}/pdf`, "_blank");
      return;
    }
    await openReportPreviewModal(scanId);
  }

  async function handleCompareScans() {
    const base   = Number($("compareBaseSelect")?.value);
    const target = Number($("compareTargetSelect")?.value);
    const box = $("compareResultBox");
    if (!box) return;

    if (!base || !target) {
      box.innerHTML = `<span class="muted">Please choose both a baseline scan and a newer scan.</span>`;
      box.classList.remove("hidden");
      return;
    }

    let result;
    if (state.backendOnline) {
      const r = await fetch(`/api/scans/compare?base=${base}&target=${target}`);
      if (r.ok) result = await r.json();
    } else {
      const b = state.scans.find((s) => s.id === base);
      const t = state.scans.find((s) => s.id === target);
      if (b && t) {
        const bmap = new Map(b.vulnerabilities.map((v) => [v.name, v]));
        const tmap = new Map(t.vulnerabilities.map((v) => [v.name, v]));
        result = {
          resolved: b.vulnerabilities.filter((v) => !tmap.has(v.name)),
          persistent: t.vulnerabilities.filter((v) => bmap.has(v.name)),
          introduced: t.vulnerabilities.filter((v) => !bmap.has(v.name)),
          score_delta: t.security_score - b.security_score,
        };
      }
    }
    if (!result) return;
    const sign = result.score_delta >= 0 ? "+" : "";
    box.innerHTML = `
      <div><strong>Score change:</strong> ${sign}${result.score_delta} pts</div>
      <div><strong>Resolved (${result.resolved.length}):</strong> ${result.resolved.map((v) => esc(v.name)).join(", ") || "None"}</div>
      <div><strong>Persistent (${result.persistent.length}):</strong> ${result.persistent.map((v) => esc(v.name)).join(", ") || "None"}</div>
      <div><strong>Newly introduced (${result.introduced.length}):</strong> ${result.introduced.map((v) => esc(v.name)).join(", ") || "None"}</div>`;
    box.classList.remove("hidden");
  }

  /* ── Profile & Targets Pages ───────────────────────────── */
  function renderProfilePage() {
    if ($("profileNameInput")) $("profileNameInput").value = state.settings.name || "";

    const grid = $("profileStatsGrid");
    if (!grid) return;
    const completed = state.scans.filter((s) => s.status === "completed");
    const bestScore = completed.length > 0 ? Math.max(...completed.map((s) => s.security_score || 0)) : null;
    const latestTarget = state.scans.length > 0 ? hostLabel(state.scans[0].normalized_url || state.scans[0].target_url) : "—";
    grid.innerHTML = `
      <div class="kpi-card">
        <span class="kpi-label">Total scans</span>
        <span class="kpi-value">${state.scans.length}</span>
        <span class="kpi-sub">All recorded assessments</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Completed</span>
        <span class="kpi-value">${completed.length}</span>
        <span class="kpi-sub">Fully finished scans</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Best score</span>
        <span class="kpi-value">${bestScore !== null ? bestScore : "—"}</span>
        <span class="kpi-sub">Highest security score</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Last target</span>
        <span class="kpi-value" style="font-size:14px;font-family:var(--font-mono)">${esc(latestTarget)}</span>
        <span class="kpi-sub">Most recently scanned</span>
      </div>
    `;
  }

  function renderTargetsPage() {
    const container = $("targetsListContainer");
    if (!container) return;

    // Build unique targets map keyed by hostname, keeping most-recent scan per host
    const targetsMap = new Map();
    state.scans.forEach((scan) => {
      const url = scan.normalized_url || scan.target_url || "";
      let host;
      try { host = new URL(url).hostname; } catch (_) { host = url; }
      if (!host) return;
      if (!targetsMap.has(host) || new Date(scan.created_at) > new Date(targetsMap.get(host).created_at)) {
        targetsMap.set(host, scan);
      }
    });

    if (targetsMap.size === 0) {
      container.innerHTML = `<div class="empty-state" style="grid-column:1/-1">
        <div class="empty-art" aria-hidden="true">
          <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.3"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/></svg>
        </div>
        <h3>No targets yet</h3>
        <p>Run your first scan to see scanned hosts here.</p>
        <div class="empty-actions">
          <button type="button" class="btn btn-primary" data-goto="scanner">Start a Scan</button>
        </div>
      </div>`;
      container.querySelectorAll("[data-goto]").forEach((el) => {
        el.addEventListener("click", (e) => { e.preventDefault(); navigateTo(el.dataset.goto); });
      });
      return;
    }

    container.innerHTML = Array.from(targetsMap.entries()).map(([host, scan]) => {
      const grade  = scan.risk_grade || "—";
      const score  = scan.security_score != null ? scan.security_score : "—";
      const gradeClass = { A: "badge-confirmed", B: "badge-confirmed", C: "badge-info", D: "badge-high", F: "badge-critical" }[grade] || "badge-info";
      return `
        <div class="target-card">
          <div class="target-card-domain">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
            ${esc(host)}
          </div>
          <div class="target-card-meta">
            <span>Last scan: ${esc(scan.created_at || "—")}</span>
            <span>Score: <strong>${esc(String(score))}</strong> / 100 &nbsp;<span class="badge ${gradeClass}">${esc(grade)}</span></span>
            <span>Status: ${esc(scan.status || "—")}</span>
          </div>
          <div class="target-card-actions">
            <button type="button" class="btn btn-ghost btn-sm" data-scan-again="${esc(scan.normalized_url || scan.target_url || "")}">Scan again</button>
            <button type="button" class="btn btn-ghost btn-sm" data-view-target="${esc(String(scan.id))}">View report</button>
          </div>
        </div>`;
    }).join("");

    container.querySelectorAll("[data-scan-again]").forEach((btn) => {
      btn.addEventListener("click", () => {
        if ($("targetUrlInput")) $("targetUrlInput").value = btn.dataset.scanAgain;
        navigateTo("scanner");
      });
    });

    container.querySelectorAll("[data-view-target]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await loadScanIntoDashboard(Number(btn.dataset.viewTarget));
        navigateTo("dashboard");
      });
    });
  }

  /* ── Event Binding ──────────────────────────────────────── */
  function bindEvents() {
    // Any [data-goto] link or button (covers all app-nav-items + landing links + inline buttons)
    document.querySelectorAll("[data-goto]").forEach((el) => {
      el.addEventListener("click", (e) => {
        e.preventDefault();
        navigateTo(el.dataset.goto);
      });
    });

    // Mobile nav toggle
    on("appNavToggle", "click", () => {
      const links = $("appNavLinks");
      if (!links) return;
      const open = links.classList.toggle("open");
      $("appNavToggle").setAttribute("aria-expanded", String(open));
    });

    // Demo report buttons
    ["loadSampleBtn", "emptySampleBtn", "qaSampleBtn"].forEach((id) => {
      on(id, "click", handleLoadSample);
    });

    // Dashboard Quick Scan form -> Scanner
    on("dashQuickScanForm", "submit", (e) => {
      e.preventDefault();
      const url = ($("dashQuickScanInput")?.value || "").trim();
      if (url && $("targetUrlInput")) $("targetUrlInput").value = url;
      navigateTo("scanner");
    });

    // Scanner form & presets
    on("scanForm", "submit", handleStartScan);
    document.querySelectorAll(".preset-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        if ($("targetUrlInput")) $("targetUrlInput").value = chip.dataset.url;
        if ($("localLabCheckbox")) $("localLabCheckbox").checked = chip.dataset.lab === "true";
      });
    });

    // Dashboard KPI & recent interactions
    document.querySelectorAll(".sev-mini[data-filter-sev]").forEach((btn) => {
      btn.addEventListener("click", () => filterVulnerabilitiesBySeverity(btn.dataset.filterSev));
    });
    document.querySelectorAll(".kpi-card[data-goto]").forEach((card) => {
      card.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          navigateTo(card.dataset.goto);
        }
      });
    });

    on("recentScansList", "click", async (e) => {
      const row = e.target.closest("li[data-load-scan]");
      if (row) {
        await loadScanIntoDashboard(row.dataset.loadScan);
        showToast("Loaded scan into Dashboard.");
      }
    });

    on("recentReportsList", "click", async (e) => {
      const vBtn = e.target.closest(".quick-view-btn");
      const pBtn = e.target.closest(".quick-pdf-btn");
      if (vBtn) {
        await loadScanIntoDashboard(vBtn.dataset.id);
        navigateTo("vulnerabilities");
      } else if (pBtn) {
        await downloadOrPreviewPdf(pBtn.dataset.id);
      }
    });

    // PDF / Preview / JSON buttons
    on("dashPdfBtn",            "click", () => { if (state.currentScan) downloadOrPreviewPdf(state.currentScan.id); });
    on("dashPreviewBtn",        "click", () => { if (state.currentScan) openReportPreviewModal(state.currentScan.id); });
    on("dashJsonBtn",           "click", () => { if (state.currentScan) exportJsonReport(state.currentScan.id); });
    on("scannerDownloadPdfBtn", "click", () => { if (state.currentScan) downloadOrPreviewPdf(state.currentScan.id); });
    on("vulnPdfBtn",            "click", () => { if (state.currentScan) downloadOrPreviewPdf(state.currentScan.id); });
    on("vulnPreviewBtn",        "click", () => { if (state.currentScan) openReportPreviewModal(state.currentScan.id); });

    // Reports & History table
    on("refreshReportsBtn", "click", refreshHistoryAndLogs);
    on("runCompareBtn", "click", handleCompareScans);
    on("reportsHistoryTbody", "click", async (e) => {
      const v = e.target.closest(".view-report-btn");
      const p = e.target.closest(".pdf-report-btn");
      const j = e.target.closest(".json-report-btn");
      const d = e.target.closest(".delete-report-btn");
      if (v) { await loadScanIntoDashboard(v.dataset.id); navigateTo("dashboard"); }
      else if (p) { await downloadOrPreviewPdf(p.dataset.id); }
      else if (j) { exportJsonReport(j.dataset.id); }
      else if (d) { await deleteScanById(d.dataset.id); }
      else {
        const row = e.target.closest("tr[data-scan-id]");
        if (row) { await loadScanIntoDashboard(row.dataset.scanId); navigateTo("dashboard"); }
      }
    });

    // Vulnerability filters
    on("vulnSearchInput", "input", (e) => {
      state.vulnFilters.search = e.target.value;
      renderVulnerabilities();
    });
    on("confidenceFilter", "change", (e) => {
      state.vulnFilters.confidence = e.target.value;
      renderVulnerabilities();
    });
    on("categoryFilter", "change", (e) => {
      state.vulnFilters.category = e.target.value;
      renderVulnerabilities();
    });
    document.querySelectorAll("#severityFilterPills .pill").forEach((pill) => {
      pill.addEventListener("click", () => filterVulnerabilitiesBySeverity(pill.dataset.sev));
    });

    // Modal
    on("printReportBtn", "click", () => {
      const w = window.open("", "_blank");
      if (!w) return;
      w.document.write(`<!doctype html><html><head><title>Vulnexis Report</title><style>body{font-family:Segoe UI,Arial,sans-serif;max-width:820px;margin:28px auto;color:#111;line-height:1.55;font-size:13.5px}code{background:#f1f5f9;padding:2px 6px;border-radius:4px;font-family:Consolas,monospace;font-size:12px}.report-finding{border:1px solid #cbd5e1;border-radius:8px;padding:14px;margin:14px 0;break-inside:avoid}</style></head><body>${$("reportModalBody")?.innerHTML || ""}</body></html>`);
      w.document.close();
      setTimeout(() => w.print(), 120);
    });
    on("closeModalBtn", "click", () => $("reportModal")?.classList.add("hidden"));
    on("reportModal", "click", (e) => { if (e.target === $("reportModal")) $("reportModal")?.classList.add("hidden"); });

    // Settings
    on("saveProfileBtn", "click", () => {
      state.settings.name = ($("settingsNameInput")?.value || "").trim().slice(0, 40);
      saveSettings();
      updateWelcomeMessage();
      showToast("Profile saved.");
    });
    on("saveProfileBtn2", "click", () => {
      const name = ($("profileNameInput")?.value || "").trim().slice(0, 40);
      state.settings.name = name;
      if ($("settingsNameInput")) $("settingsNameInput").value = name;
      saveSettings();
      updateWelcomeMessage();
      showToast("Profile saved.");
    });
    on("saveScanPrefsBtn", "click", () => {
      state.settings.defaultModules = Array.from(document.querySelectorAll(".default-module:checked")).map((cb) => cb.value);
      saveSettings();
      applySettingsToUI();
      showToast("Scan defaults saved and applied.");
    });
    on("notifScanDone",   "change", (e) => { state.settings.notifScanDone = e.target.checked; saveSettings(); });
    on("notifErrorsOnly", "change", (e) => { state.settings.notifErrorsOnly = e.target.checked; saveSettings(); });
  }

  /* ── Initialize ─────────────────────────────────────────── */
  document.documentElement.removeAttribute("data-theme");
  loadSettings();
  applySettingsToUI();
  updateWelcomeMessage();

  bindEvents();

  window.addEventListener("popstate", (e) => {
    const pg = e.state?.page || location.hash.slice(1) || "dashboard";
    navigateTo(pg);
  });

  const initPage = location.hash.slice(1);
  navigateTo(PAGE_META[initPage] ? initPage : "dashboard");

  detectBackend();
})();

"""HTTP configuration, HTTPS redirect, and cookie security checker."""

import re
from typing import Any, Dict, List
from urllib.parse import urlparse
import requests

SESSION_COOKIE_HINTS = (
    "sess", "sid", "auth", "token", "jwt", "login", "user",
    "account", "connect.sid", "remember", "id_token", "access_token",
)

CLIENT_JS_COOKIE_HINTS = (
    "csrf", "xsrf", "strp", "consent", "pref", "theme", "lang", "_ga", "_gid",
)


def _split_set_cookie_headers(response: requests.Response) -> List[str]:
    """Extract individual Set-Cookie header lines without splitting on Expires commas."""
    if hasattr(response.raw, "headers") and hasattr(response.raw.headers, "getlist"):
        raw_list = response.raw.headers.getlist("Set-Cookie")
        if raw_list:
            return raw_list
    combined = response.headers.get("Set-Cookie", "")
    if not combined:
        return []
    return re.split(r",\s*(?=[A-Za-z0-9_!#$%&'*+.^`|~-]+=)", combined)


def _is_cookie_deletion(cookie_header: str) -> bool:
    """Return True if Set-Cookie is deleting/expiring an old cookie rather than setting a live one."""
    parts = [p.strip() for p in cookie_header.split(";")]
    if not parts:
        return True
    name_val = parts[0].split("=", 1)
    if len(name_val) == 2 and name_val[1].strip() == "":
        return True
    lower = cookie_header.lower()
    if re.search(r"\bmax-age\s*=\s*0\b", lower):
        return True
    if re.search(r"\bexpires\s*=\s*[^;]*\b(19\d{2}|20[01]\d)\b", lower):
        return True
    return False


def check_http_configuration(
    session: requests.Session,
    url: str,
    response: requests.Response,
    request_budget: Dict[str, int],
    timeout: int = 8,
) -> List[Dict[str, Any]]:
    """Inspect HTTP->HTTPS redirection, cookie security attributes, and server responses."""
    findings: List[Dict[str, Any]] = []
    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    # 1. Follow multi-hop HTTP->HTTPS redirects (e.g. http://domain -> http://www.domain -> https://www.domain)
    if parsed.scheme == "https" and hostname and request_budget["remaining"] > 0:
        http_url = f"http://{parsed.netloc}{parsed.path or '/'}"
        try:
            request_budget["remaining"] -= 1
            request_budget["sent"] += 1
            http_resp = session.get(http_url, timeout=timeout, allow_redirects=True)
            final_scheme = urlparse(http_resp.url).scheme.lower()
            if final_scheme != "https" and http_resp.status_code < 400:
                findings.append(
                    {
                        "name": "Missing Automatic HTTP-to-HTTPS Redirection",
                        "category": "HTTP Configuration",
                        "severity": "Medium",
                        "confidence": "Confirmed",
                        "affected_endpoint": http_url,
                        "description": "Accessing the site over plain HTTP did not redirect the browser to an encrypted HTTPS URL.",
                        "evidence": f"HTTP GET {http_url} ended at {http_resp.url} with status {http_resp.status_code}.",
                        "impact": "Visitors typing the domain without https:// may initially communicate over unencrypted HTTP.",
                        "recommendation": "Configure a permanent 301 redirect from HTTP (port 80) to HTTPS (port 443).",
                    }
                )
        except requests.RequestException:
            pass

    # 2. Inspect live Set-Cookie flags
    raw_cookies = _split_set_cookie_headers(response)
    seen_cookies = set()
    final_scheme = urlparse(response.url or url).scheme.lower()

    for cookie_header in raw_cookies:
        if _is_cookie_deletion(cookie_header):
            continue
        cookie_name = cookie_header.split("=", 1)[0].strip()
        if not cookie_name or cookie_name in seen_cookies:
            continue
        seen_cookies.add(cookie_name)

        lower = cookie_header.lower()
        name_lower = cookie_name.lower()
        is_session_like = any(hint in name_lower for hint in SESSION_COOKIE_HINTS)
        is_client_js = any(hint in name_lower for hint in CLIENT_JS_COOKIE_HINTS)

        has_secure = bool(re.search(r";\s*secure\b", lower)) or final_scheme != "https"
        has_httponly = bool(re.search(r";\s*httponly\b", lower))
        has_samesite = bool(re.search(r";\s*samesite\s*=", lower))

        missing_flags: List[str] = []
        if final_scheme == "https" and not has_secure:
            missing_flags.append("Secure")
        if not has_httponly:
            if is_session_like or (not is_client_js and not (has_secure and has_samesite)):
                missing_flags.append("HttpOnly")
        if not has_samesite:
            missing_flags.append("SameSite")

        if missing_flags:
            is_serious = (is_session_like and ("Secure" in missing_flags or "HttpOnly" in missing_flags)) or (
                "Secure" in missing_flags and not has_samesite and not is_client_js
            )
            if not is_session_like and has_samesite and set(missing_flags) <= {"Secure", "HttpOnly"}:
                sev = "Informational"
                title = f"Cookie Attribute Note ({cookie_name})"
                desc = (
                    f"Non-session cookie '{cookie_name}' does not specify {', '.join(missing_flags)}. "
                    "Because it sets SameSite and does not appear to hold authentication credentials, risk is minimal."
                )
            else:
                sev = "Medium" if is_serious else "Low"
                title = f"Insecure Cookie Configuration ({cookie_name})"
                desc = f"Cookie '{cookie_name}' is missing recommended security attributes: {', '.join(missing_flags)}."

            findings.append(
                {
                    "name": title,
                    "category": "HTTP Configuration",
                    "severity": sev,
                    "confidence": "Confirmed",
                    "affected_endpoint": response.url or url,
                    "description": desc,
                    "evidence": f"Set-Cookie '{cookie_name}' observed without {', '.join(missing_flags)}.",
                    "impact": "Weakens cookie protection against XSS script access, unencrypted transport, or CSRF." if sev != "Informational" else "Minimal impact if this cookie stores no sensitive session data.",
                    "recommendation": "Set Secure, HttpOnly, and SameSite=Lax (or Strict) attributes on all sensitive or session cookies.",
                }
            )

    return findings

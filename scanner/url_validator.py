"""URL validation and SSRF prevention module for VULNEXIS."""

import ipaddress
import socket
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse, urlunparse


METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
}

LOCAL_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}


@dataclass
class ValidationResult:
    """Outcome of URL validation and SSRF safety checks."""

    valid: bool
    normalized_url: str = ""
    hostname: str = ""
    port: Optional[int] = None
    error: str = ""


def _is_disallowed_ip(ip_str: str, allow_local_lab: bool) -> Optional[str]:
    """Return a rejection reason if an IP address violates SSRF guardrails."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return "Target resolved to an invalid IP address."

    if str(ip_obj) in METADATA_HOSTS or ip_obj.is_link_local:
        return "Blocked cloud metadata or link-local IP address (SSRF protection)."

    if ip_obj.is_multicast or ip_obj.is_unspecified:
        return "Blocked non-routable or multicast IP address."

    if not allow_local_lab and (ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_reserved):
        return (
            "Blocked localhost or private network address. "
            "Enable 'Controlled Local Lab Mode' only for authorized local targets."
        )

    return None


def validate_target_url(raw_url: str, allow_local_lab: bool = False) -> ValidationResult:
    """Validate URL syntax, scheme, and resolved IP addresses against SSRF rules."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return ValidationResult(valid=False, error="Please enter a target website URL.")

    if len(cleaned) > 2048:
        return ValidationResult(valid=False, error="URL exceeds maximum allowed length (2048 chars).")

    if any(ch.isspace() for ch in cleaned):
        return ValidationResult(valid=False, error="URL must not contain whitespace characters.")

    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return ValidationResult(valid=False, error="Only HTTP and HTTPS protocols are supported.")

    if not parsed.hostname:
        return ValidationResult(valid=False, error="URL does not contain a valid hostname.")

    if parsed.username or parsed.password:
        return ValidationResult(
            valid=False,
            error="Embedded credentials in URLs are not permitted for security reasons.",
        )

    hostname = parsed.hostname.lower().rstrip(".")

    if hostname in METADATA_HOSTS:
        return ValidationResult(
            valid=False,
            error="Blocked cloud metadata endpoint (SSRF protection).",
        )

    if not allow_local_lab and hostname in LOCAL_HOSTNAMES:
        return ValidationResult(
            valid=False,
            error="Scanning localhost is blocked by default (SSRF protection).",
        )

    try:
        port = parsed.port
    except ValueError:
        return ValidationResult(valid=False, error="URL contains an invalid port number.")

    # Resolve hostname to check all A/AAAA targets against private/metadata ranges
    try:
        ip_literal = ipaddress.ip_address(hostname)
        resolved_ips = [str(ip_literal)]
    except ValueError:
        try:
            addr_info = socket.getaddrinfo(hostname, port or (443 if scheme == "https" else 80))
            resolved_ips = list({info[4][0].split("%")[0] for info in addr_info if info[4]})
        except socket.gaierror:
            return ValidationResult(
                valid=False,
                error=f"Unable to resolve hostname '{hostname}'. Check DNS or connectivity.",
            )

    if not resolved_ips:
        return ValidationResult(valid=False, error=f"No IP addresses resolved for '{hostname}'.")

    for ip_str in resolved_ips:
        reason = _is_disallowed_ip(ip_str, allow_local_lab)
        if reason:
            return ValidationResult(valid=False, error=reason)

    normalized_path = parsed.path or "/"
    normalized_url = urlunparse((scheme, parsed.netloc.lower(), normalized_path, "", parsed.query, ""))
    return ValidationResult(
        valid=True,
        normalized_url=normalized_url,
        hostname=hostname,
        port=port or (443 if scheme == "https" else 80),
    )

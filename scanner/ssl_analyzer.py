"""SSL/TLS certificate and HTTPS configuration analyzer for VULNEXIS."""

import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

try:
    import certifi
    _CA_BUNDLE = certifi.where()
except ImportError:  # pragma: no cover - certifi ships with requests
    _CA_BUNDLE = None


def _flatten_rdn(rdn_tuple: Any) -> str:
    parts = []
    for rdn in rdn_tuple or ():
        for k, v in rdn:
            if k in {"commonName", "organizationName"}:
                parts.append(f"{v}")
    return ", ".join(parts) if parts else "Unknown"


def analyze_ssl(url: str, timeout: int = 8, https_fetch_verified: bool = False) -> Tuple[List[Dict[str, Any]], str, Dict[str, Any]]:
    """Check HTTPS usage, TLS protocol version, cipher, and certificate metadata.

    https_fetch_verified: True when the baseline HTTPS fetch (via requests +
    certifi) already completed with successful certificate verification. When
    True, a raw-socket verification failure means OUR trust store is incomplete,
    not that the site's certificate is invalid — so we never report a false
    'Invalid Certificate' finding in that case.
    """
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    findings: List[Dict[str, Any]] = []

    if parsed.scheme != "https":
        findings.append(
            {
                "name": "Unencrypted HTTP Target (HTTPS Not Used)",
                "category": "SSL/TLS",
                "severity": "High",
                "confidence": "Confirmed",
                "affected_endpoint": url,
                "description": "The target URL was accessed over plain HTTP without transport-layer encryption.",
                "evidence": f"Scheme '{parsed.scheme}' used on port {port}.",
                "impact": "Credentials, cookies, and session tokens transmitted over HTTP can be intercepted in transit.",
                "recommendation": "Enable HTTPS with a valid TLS certificate and redirect all HTTP traffic to HTTPS.",
            }
        )
        return findings, "No HTTPS (Plain HTTP)", {
            "enabled": False,
            "protocol": "None (HTTP)",
            "cipher": "None",
            "issuer": "N/A",
            "subject": hostname,
            "expires_at": "N/A",
            "days_remaining": None,
        }

    context = ssl.create_default_context()
    if _CA_BUNDLE:
        context.load_verify_locations(cafile=_CA_BUNDLE)
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                tls_version = tls_sock.version() or "Unknown"
                cipher_info = tls_sock.cipher()
                cipher_name = cipher_info[0] if cipher_info else "Unknown"

                not_after_str = cert.get("notAfter")
                days_remaining = None
                if not_after_str:
                    expires_at = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc
                    )
                    days_remaining = (expires_at - datetime.now(timezone.utc)).days

                if tls_version in {"TLSv1", "TLSv1.1", "SSLv2", "SSLv3"}:
                    findings.append(
                        {
                            "name": f"Deprecated TLS Protocol Negotiated ({tls_version})",
                            "category": "SSL/TLS",
                            "severity": "High",
                            "confidence": "Confirmed",
                            "affected_endpoint": f"https://{hostname}:{port}",
                            "description": f"The server negotiated {tls_version}, which is deprecated due to known cryptographic weaknesses.",
                            "evidence": f"TLS handshake completed with protocol {tls_version}.",
                            "impact": "Weakens confidentiality and exposes traffic to downgrade and padding-oracle attacks.",
                            "recommendation": "Disable TLS 1.0/1.1 and enforce TLS 1.2 and TLS 1.3 only.",
                        }
                    )

                if days_remaining is not None and days_remaining < 0:
                    findings.append(
                        {
                            "name": "Expired SSL/TLS Certificate",
                            "category": "SSL/TLS",
                            "severity": "Critical",
                            "confidence": "Confirmed",
                            "affected_endpoint": f"https://{hostname}:{port}",
                            "description": "The server's SSL/TLS certificate has expired.",
                            "evidence": f"Certificate notAfter={not_after_str} ({abs(days_remaining)} days expired).",
                            "impact": "Browsers block access with security warnings and users cannot verify server identity.",
                            "recommendation": "Renew and install a valid SSL/TLS certificate immediately.",
                        }
                    )
                elif days_remaining is not None and days_remaining <= 30:
                    findings.append(
                        {
                            "name": "SSL/TLS Certificate Expiring Soon",
                            "category": "SSL/TLS",
                            "severity": "Low",
                            "confidence": "Confirmed",
                            "affected_endpoint": f"https://{hostname}:{port}",
                            "description": "The SSL/TLS certificate will expire within 30 days.",
                            "evidence": f"Certificate expires on {not_after_str} ({days_remaining} days remaining).",
                            "impact": "If not renewed before expiration, users will encounter service disruption and trust errors.",
                            "recommendation": "Renew the certificate and configure automated renewal (e.g., ACME / Let's Encrypt).",
                        }
                    )

                status_text = f"Valid ({tls_version}"
                if days_remaining is not None:
                    status_text += f", {days_remaining}d left"
                status_text += ")"

                details = {
                    "enabled": True,
                    "protocol": tls_version,
                    "cipher": cipher_name,
                    "issuer": _flatten_rdn(cert.get("issuer")),
                    "subject": _flatten_rdn(cert.get("subject")),
                    "expires_at": not_after_str or "Unknown",
                    "days_remaining": days_remaining,
                }
                return findings, status_text, details

    except ssl.SSLCertVerificationError as exc:
        if https_fetch_verified:
            # The requests/certifi fetch over HTTPS already verified this
            # certificate chain successfully. A raw-socket failure here is a
            # limitation of the local Python trust store — NOT evidence of an
            # invalid certificate on the target. Reporting "Invalid Certificate"
            # would be a false positive.
            findings.append(
                {
                    "name": "SSL/TLS Deep Inspection Skipped",
                    "category": "SSL/TLS",
                    "severity": "Informational",
                    "confidence": "Potential",
                    "affected_endpoint": f"https://{hostname}:{port}",
                    "description": (
                        "Vulnexis could not complete a direct TLS socket inspection of the certificate, "
                        "although the HTTPS connection itself verified successfully. The site's certificate "
                        "is valid; only the deeper metadata inspection was unavailable."
                    ),
                    "evidence": f"Direct TLS socket verification unavailable: {exc}",
                    "impact": "No vulnerability was found — certificate metadata could not be deep-inspected.",
                    "recommendation": "Optionally verify with an external tool (e.g., SSL Labs) for detailed certificate data.",
                }
            )
            return findings, "Valid (deep inspection unavailable)", {
                "enabled": True,
                "protocol": "HTTPS verified",
                "cipher": "Unknown (not inspected)",
                "issuer": "Verified by connection",
                "subject": hostname,
                "expires_at": "Unknown",
                "days_remaining": None,
            }
        findings.append(
            {
                "name": "Invalid or Untrusted SSL/TLS Certificate",
                "category": "SSL/TLS",
                "severity": "High",
                "confidence": "Confirmed",
                "affected_endpoint": f"https://{hostname}:{port}",
                "description": "SSL/TLS certificate verification failed against the system trust store.",
                "evidence": f"SSL verification error: {exc}",
                "impact": "Allows man-in-the-middle attackers to impersonate the site without browser trust guarantees.",
                "recommendation": "Install a certificate issued by a trusted Certificate Authority matching the target domain.",
            }
        )
        return findings, "Invalid Certificate", {
            "enabled": True,
            "protocol": "Verification Failed",
            "cipher": "Unknown",
            "issuer": "Untrusted / Invalid",
            "subject": hostname,
            "expires_at": "Unknown",
            "days_remaining": None,
        }
    except (socket.timeout, OSError, ssl.SSLError) as exc:
        # A direct-socket TLS inspection failure does NOT mean the site is insecure —
        # firewalls, CDNs, and load balancers often block raw TCP connections to port 443
        # while serving HTTPS fine over HTTP(S). Reporting this as "Medium" creates
        # false positives for every CDN-fronted site.  Downgrade to Informational so
        # the user is aware the deeper inspection was skipped without implying a real risk.
        findings.append(
            {
                "name": "SSL/TLS Deep Inspection Skipped",
                "category": "SSL/TLS",
                "severity": "Informational",
                "confidence": "Potential",
                "affected_endpoint": f"https://{hostname}:{port}",
                "description": (
                    "VULNEXIS could not complete a direct TLS socket handshake to inspect "
                    "certificate metadata. The site may still be serving valid HTTPS — this "
                    "often happens with CDNs or firewalls that block direct port-443 probes."
                ),
                "evidence": f"Socket/TLS error during direct handshake: {exc}",
                "impact": "Deep certificate inspection was skipped; no vulnerability was confirmed.",
                "recommendation": (
                    "Verify HTTPS with an external tool (e.g., SSL Labs) if detailed "
                    "certificate validation is required."
                ),
            }
        )
        return findings, "Inspection Skipped (CDN/Firewall)", {
            "enabled": True,
            "protocol": "Handshake Error",
            "cipher": "Unknown",
            "issuer": "Unavailable",
            "subject": hostname,
            "expires_at": "Unknown",
            "days_remaining": None,
        }

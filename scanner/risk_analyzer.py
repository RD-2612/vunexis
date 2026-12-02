"""Severity classification and security posture scoring module."""

from typing import Any, Dict, List, Tuple

SEVERITY_WEIGHTS = {
    "Critical": 25,
    "High": 15,
    "Medium": 6,
    "Low": 2,
    "Informational": 0,
}

SEVERITY_ORDER = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Informational": 4,
}


def classify_and_score(findings: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], int, str, str]:
    """Sort findings by severity and compute a balanced 0-100 security score, grade, and summary."""
    sorted_findings = sorted(
        findings,
        key=lambda f: (
            SEVERITY_ORDER.get(f.get("severity", "Informational"), 99),
            0 if f.get("confidence") == "Confirmed" else 1,
            f.get("name", ""),
        ),
    )

    penalty = 0
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for item in sorted_findings:
        sev = item.get("severity", "Informational")
        counts[sev] = counts.get(sev, 0) + 1
        weight = SEVERITY_WEIGHTS.get(sev, 0)
        if item.get("confidence") == "Potential" and sev in {"Critical", "High"}:
            weight = max(weight - 3, 1)
        penalty += weight

    if counts["Critical"] == 0 and counts["High"] == 0:
        penalty = min(penalty, 35)

    score = max(0, min(100, 100 - penalty))

    if score >= 90 and counts["Critical"] == 0 and counts["High"] == 0:
        grade = "A"
        assessment = "Strong Security Posture — HTTPS and core protections are solid; no critical or high-risk flaws found."
    elif score >= 75 and counts["Critical"] == 0:
        grade = "B"
        assessment = "Good Security Posture — Core security is healthy with only minor header or configuration hardening left."
    elif score >= 55 or (counts["Critical"] == 0 and counts["High"] == 0):
        grade = "C"
        assessment = "Moderate Hardening Needed — No critical flaws found, though several security headers or settings can be tightened."
    elif score >= 35:
        grade = "D"
        assessment = "High Risk — Serious vulnerabilities detected; prioritize fixing Critical and High issues first."
    else:
        grade = "F"
        assessment = "Critical Exposure — Severe security issues put data and services at immediate risk."

    return sorted_findings, score, grade, assessment

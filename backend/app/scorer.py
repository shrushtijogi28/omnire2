"""Transparent, evidence-based risk scorer combining YARA and heuristic results."""

from __future__ import annotations

from typing import Any

YARA_SEVERITY_POINTS = {
    "critical": 90,
    "high": 40,
    "medium": 22,
    "low": 10,
    "info": 0,
}


def compute_verdict(yara_result: dict[str, Any], heuristics_result: dict[str, Any]) -> dict[str, Any]:
    """Compute an explainable 0-100 risk score and verdict strictly from real findings."""
    evidence: list[dict[str, Any]] = []
    score = 0

    for match in yara_result.get("matches", []):
        sev = match.get("severity", "medium")
        pts = YARA_SEVERITY_POINTS.get(sev, 18)
        score += pts
        evidence.append({
            "source": "YARA",
            "title": match.get("rule", "Unknown rule"),
            "detail": match.get("description", ""),
            "severity": sev,
            "points": pts,
        })

    for finding in heuristics_result.get("findings", []):
        pts = int(finding.get("points", 0))
        score += pts
        evidence.append({
            "source": "Heuristic",
            "title": finding.get("title", "Static finding"),
            "detail": finding.get("detail", ""),
            "severity": finding.get("severity", "low"),
            "points": pts,
        })

    score = max(0, min(100, score))

    has_critical_yara = any(
        m.get("severity") == "critical" for m in yara_result.get("matches", [])
    )

    if has_critical_yara or score >= 65:
        verdict = "malicious"
        label = "High Risk / Malicious Signal"
        summary = (
            "Strong malicious or test-signature indicators were matched by offline static engines. "
            "Do not execute this file outside an isolated sandbox."
        )
    elif score >= 25:
        verdict = "suspicious"
        label = "Suspicious"
        summary = (
            "Multiple static heuristics or YARA rules triggered. Review the itemized evidence below "
            "before trusting or executing this file."
        )
    elif score > 0:
        verdict = "low_risk"
        label = "Low-Signal Indicators"
        summary = (
            "Only minor static anomalies were observed (for example, high entropy or informational rules). "
            "These alone do not confirm malware."
        )
    else:
        verdict = "no_detections"
        label = "No Local Detections"
        summary = (
            "No offline YARA rules or static risk heuristics matched. Note: absence of local matches "
            "does not guarantee a file is safe — cloud reputation and dynamic sandboxing are not connected."
        )

    evidence.sort(key=lambda e: -e["points"])

    return {
        "verdict": verdict,
        "label": label,
        "score": score,
        "summary": summary,
        "evidence": evidence,
        "scope_note": (
            "Offline Option A mode: Local YARA rules + PE/ELF/script static heuristics only. "
            "ClamAV, cloud hash reputation (VirusTotal/MalwareBazaar), and dynamic sandbox are not enabled."
        ),
    }

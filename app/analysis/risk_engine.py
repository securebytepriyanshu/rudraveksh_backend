"""Turns findings from every analyzer into one risk score and verdict.

Every analyzer returns "findings" created with finding(). Each finding carries points.
Points add up, then the total is squashed into 0-100 so that many small findings
cannot push a normal app to 100 on their own, while a few serious ones can.
"""
import math

SEVERITY_POINTS = {"info": 0, "low": 3, "medium": 8, "high": 15, "critical": 25}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CATEGORIES = ["package", "manifest", "permissions", "certificate", "code", "strings", "urls", "yara"]
SCALE = 60  # bigger = harder to reach 100
MALICIOUS_AT = 70
SUSPICIOUS_AT = 35


def finding(category: str, severity: str, title: str, detail: str = "",
            points: int | None = None, evidence: list[str] | None = None) -> dict:
    """One thing an analyzer noticed."""
    return {
        "category": category,
        "severity": severity,
        "title": title,
        "detail": detail,
        "points": SEVERITY_POINTS[severity] if points is None else points,
        "evidence": (evidence or [])[:8],
    }


def _squash(total: float) -> int:
    return round(100 * (1 - math.exp(-total / SCALE)))


def verdict_for(score: int) -> str:
    return "MALICIOUS" if score >= MALICIOUS_AT else "SUSPICIOUS" if score >= SUSPICIOUS_AT else "SAFE"


def calculate_risk(findings: list[dict]) -> dict:
    total = sum(f["points"] for f in findings)
    score = _squash(total)
    # Two or more critical findings together are never "safe", whatever the rest says
    if sum(f["severity"] == "critical" for f in findings) >= 2:
        score = max(score, MALICIOUS_AT)
    elif any(f["severity"] == "critical" for f in findings):
        score = max(score, SUSPICIOUS_AT)

    by_category = {c: _squash(sum(f["points"] for f in findings if f["category"] == c)) for c in CATEGORIES}
    ranked = sorted((f for f in findings if f["points"] > 0), key=lambda f: (-f["points"], SEVERITY_ORDER[f["severity"]]))

    return {
        "score": score,
        "verdict": verdict_for(score),
        "total_points": total,
        "categories": by_category,
        "top_reasons": [{"title": f["title"], "severity": f["severity"], "category": f["category"]} for f in ranked[:6]],
        "finding_counts": {s: sum(f["severity"] == s for f in findings) for s in SEVERITY_POINTS},
    }
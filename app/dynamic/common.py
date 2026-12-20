import re

SEVERITY_POINTS = {"info": 0, "low": 3, "medium": 8, "high": 15, "critical": 25}
_PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")


def valid_package(name: str) -> bool:
    """Package names come from an untrusted APK: validate before they go near a shell."""
    return bool(name) and len(name) < 200 and bool(_PKG_RE.match(name))


def indicator(category: str, severity: str, title: str, detail: str = "",
              evidence=None, mitre: str = "") -> dict:
    return {
        "category": category,
        "severity": severity,
        "title": title,
        "detail": detail,
        "evidence": [str(e)[:200] for e in (evidence or [])][:8],
        "mitre": mitre,
        "points": SEVERITY_POINTS[severity],
    }

"""APK analysis pipeline.

    upload.py              receives and hashes the file
    apk_extractor.py       opens the APK once (manifest, DEX strings, certificates)
    package_analyzer.py    who the app claims to be, hidden payloads
    manifest_analyzer.py   flags and components
    permission_analyzer.py permissions and dangerous combinations
    certificate_analyzer.py signing certificate
    code_analyzer.py       risky behaviour inside the DEX code
    strings_analyzer.py    leaked secrets, tell-tale keywords
    url_analyzer.py        hard-coded addresses
    yara_scanner.py        YARA rule matching
    risk_engine.py         combines all findings into one score
    routes.py              the HTTP endpoints
"""
from app.analysis.apk_extractor import ApkError, extract_apk
from app.analysis.certificate_analyzer import analyze_certificate
from app.analysis.code_analyzer import analyze_code
from app.analysis.manifest_analyzer import analyze_manifest
from app.analysis.package_analyzer import analyze_package
from app.analysis.permission_analyzer import analyze_permissions
from app.analysis.risk_engine import SEVERITY_ORDER, calculate_risk
from app.analysis.strings_analyzer import analyze_strings
from app.analysis.url_analyzer import analyze_urls
from app.analysis.yara_scanner import analyze_yara


__all__ = ["ApkError", "analyze_apk"]


def analyze_apk(path: str, file_info: dict) -> dict:
    """Runs every analyzer. `file_info` = {size, sha256, sha1, md5}. Raises ApkError for bad files."""
    contents = extract_apk(path)

    sections = {
        "package": analyze_package(contents, file_info),
        "manifest": analyze_manifest(contents),
        "permissions": analyze_permissions(contents),
        "certificate": analyze_certificate(contents),
        "code": analyze_code(contents),
        "strings": analyze_strings(contents),
        "urls": analyze_urls(contents),
        "yara": analyze_yara(contents),
    }

    # Every finding in one list (sorted worst first); sections keep only their facts
    findings = [f for section in sections.values() for f in section.pop("findings")]
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], -f["points"]))
    risk = calculate_risk(findings)

    package, manifest, permissions = sections["package"], sections["manifest"], sections["permissions"]
    return {
        # Flat fields: used for lists, stats and the dashboard header
        "app_name": package["app_name"],
        "package_name": package["package_name"],
        "version_name": package["version_name"],
        "version_code": package["version_code"],
        "min_sdk": manifest.get("min_sdk", ""),
        "target_sdk": manifest.get("target_sdk", ""),
        "permissions": permissions["names"],
        "dangerous_permissions": permissions["dangerous"],
        "suspicious_apis": sections["code"]["suspicious_apis"],
        "endpoints": [e["url"] for e in sections["urls"]["endpoints"]],
        "dex_count": package["dex_files"],
        "risk_score": risk["score"],
        "verdict": risk["verdict"],
        # Full details for the dashboard tabs
        "report": {**sections, "risk": risk, "findings": findings, "notes": contents.notes},
    }
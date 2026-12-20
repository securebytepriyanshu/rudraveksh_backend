"""Looks at WHO the app claims to be: package name, app label, and what is packed inside the file."""
import math
import re
from collections import Counter

from app.analysis.apk_extractor import ApkContents
from app.analysis.risk_engine import finding

# Popular apps that scammers imitate: label keyword -> real package name
KNOWN_APPS = {
    "whatsapp": "com.whatsapp", "instagram": "com.instagram.android", "facebook": "com.facebook.katana",
    "telegram": "org.telegram.messenger", "signal": "org.thoughtcrime.securesms", "paytm": "net.one97.paytm",
    "phonepe": "com.phonepe.app", "netflix": "com.netflix.mediaclient", "spotify": "com.spotify.music",
    "youtube": "com.google.android.youtube", "chrome": "com.android.chrome", "gmail": "com.google.android.gm",
    "snapchat": "com.snapchat.android", "truecaller": "com.truecaller", "twitter": "com.twitter.android",
}
DEFAULT_PREFIXES = ("com.example", "com.test", "com.sample", "com.android.app", "com.myapp", "com.app.")


def _edit_distance(a: str, b: str) -> int:
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def _entropy(text: str) -> float:
    counts = Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values())


def analyze_package(contents: ApkContents, file_info: dict) -> dict:
    apk = contents.apk
    package = apk.get_package() or ""
    label = str(apk.get_app_name() or "")
    findings = []

    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+", package):
        findings.append(finding("package", "medium", "Unusual package name format", f"'{package}' is not a normal Android package name."))
    if package.startswith(DEFAULT_PREFIXES):
        findings.append(finding("package", "low", "Placeholder package name", f"'{package}' looks like a template name, not a published app."))

    last_part = package.rsplit(".", 1)[-1]
    if len(last_part) >= 10 and _entropy(last_part) > 3.4 and not any(v in last_part for v in "aeiou"):
        findings.append(finding("package", "low", "Random-looking package name", f"'{package}' looks machine-generated."))

    # Impersonation: the label says "WhatsApp" but the package is not WhatsApp's
    for keyword, official in KNOWN_APPS.items():
        if keyword in label.lower() and package != official:
            findings.append(finding("package", "high", f"Possible {keyword.title()} impersonation",
                                    f"The app calls itself '{label}' but its package is '{package}', not '{official}'."))
            break
        if package != official and 0 < _edit_distance(package, official) <= 2:
            findings.append(finding("package", "high", f"Package name looks like {keyword.title()}",
                                    f"'{package}' is almost identical to the real '{official}'."))
            break

    if contents.embedded_payloads:
        findings.append(finding("package", "high", "Code hidden inside the app's files",
                                "Executable files are packed in assets/raw folders, a common dropper trick.",
                                evidence=contents.embedded_payloads))
    if not label:
        findings.append(finding("package", "low", "App has no visible name"))

    return {
        "package_name": package,
        "app_name": label or package,
        "version_name": str(apk.get_androidversion_name() or ""),
        "version_code": str(apk.get_androidversion_code() or ""),
        "file_size": file_info["size"],
        "hashes": {"sha256": file_info["sha256"], "sha1": file_info["sha1"], "md5": file_info["md5"]},
        "dex_files": len(contents.dex_files),
        "total_files": contents.entry_count,
        "native_abis": sorted({lib.split("/")[1] for lib in contents.native_libs if lib.count("/") >= 2}),
        "native_lib_count": len(contents.native_libs),
        "embedded_payloads": contents.embedded_payloads,
        "findings": findings,
    }
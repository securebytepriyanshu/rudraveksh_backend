"""Searches the app's text constants for leaked secrets and tell-tale keywords."""
import re

from app.analysis.apk_extractor import ApkContents
from app.analysis.risk_engine import finding

# name -> (regex, severity, points, why). Values are redacted in the report.
SECRET_PATTERNS = {
    "Telegram bot token": (re.compile(r"\b\d{8,10}:AA[0-9A-Za-z_-]{33}\b"), "high", 12, "A bot token inside an app is how stolen data is sent to attackers."),
    "Private key": (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "high", 10, "A private key is embedded in the app."),
    "AWS access key": (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high", 8, "Cloud credentials are hard-coded."),
    "Slack token": (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "medium", 6, "A chat token is hard-coded."),
    "Google API key": (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "info", 0, "Very common and usually harmless, but it can be abused if unrestricted."),
}

# group -> (keywords, severity, points, why, distinct hits needed). Whole words only, case-insensitive.
KEYWORD_GROUPS = {
    "Banking and card phishing words": (["cvv", "card number", "net banking", "upi pin", "atm pin", "mpin", "otp"], "medium", 6,
                                        "Words used on fake bank and payment screens.", 3),
    "Ransomware words": (["ransom", "your files have been encrypted", "decrypt your files", "bitcoin address"], "high", 12, "Words used in ransom notes.", 2),
    "Spyware words": (["keylogger", "keystroke", "screen record", "call recording", "spy", "stealth"], "medium", 6, "Words used by monitoring tools.", 3),
    "Crypto miner words": (["stratum+tcp", "xmrig", "coinhive", "cryptonight", "monero"], "high", 10, "Words used by hidden coin miners.", 2),
}


def _redact(value: str) -> str:
    return value[:6] + "…" + f" ({len(value)} chars)"


def analyze_strings(contents: ApkContents) -> dict:
    strings = contents.strings
    findings, secrets = [], []

    for name, (pattern, severity, points, why) in SECRET_PATTERNS.items():
        matches = {m for s in strings if len(s) < 400 for m in pattern.findall(s)}
        if matches:
            secrets.append({"type": name, "count": len(matches), "sample": _redact(next(iter(matches)))})
            findings.append(finding("strings", severity, f"Hard-coded {name}", why, points=points, evidence=[_redact(m) for m in list(matches)[:3]]))

    lowered = "\n".join(strings).lower()
    keyword_hits = {}
    for group, (words, severity, points, why, needed) in KEYWORD_GROUPS.items():
        hits = [w for w in words if re.search(r"(?<![a-z0-9])" + re.escape(w) + r"(?![a-z0-9])", lowered)]
        if len(hits) >= needed:
            keyword_hits[group] = hits
            findings.append(finding("strings", severity, group, why, points=points, evidence=hits))

    blobs = [s for s in strings if len(s) >= 200 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", s)]
    if len(blobs) >= 3:
        findings.append(finding("strings", "low", f"{len(blobs)} long encoded blobs", "Large Base64-like strings often hide payloads or configuration.", points=3))

    return {"total": len(strings), "secrets": secrets, "keyword_groups": keyword_hits, "encoded_blobs": len(blobs), "findings": findings}
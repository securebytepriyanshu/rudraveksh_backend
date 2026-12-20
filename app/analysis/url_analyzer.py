"""Finds every web address and IP hard-coded in the app and tags the risky ones.
This is static only: we never connect to any of these addresses."""
import re
from urllib.parse import urlparse

from app.analysis.apk_extractor import ApkContents
from app.analysis.risk_engine import finding

URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://[^\s\"'<>\\]{4,200}", re.I)
IP_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

BENIGN = (
    "schemas.android.com",
    "w3.org",
    "xmlpull.org",
    "apache.org",
    "developer.android.com",
    "android.com",
    "ns.adobe.com",
    "purl.org",
    "example.com",
    "localhost",
    "googleapis.com",
    "gstatic.com",
    "google.com",
    "googleusercontent.com",
    "firebaseio.com",
    "crashlytics.com",
    "firebase.google.com",
    "github.com",
    "mozilla.org",
    "creativecommons.org",
    "unicode.org",
    "xml.org",
)
SUSPICIOUS_TLDS = (
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".xyz",
    ".top",
    ".click",
    ".work",
    ".zip",
    ".mov",
    ".icu",
    ".buzz",
)
SHORTENERS = (
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
)
DYNAMIC_DNS = (
    "duckdns.org",
    "no-ip.com",
    "no-ip.org",
    "ddns.net",
    "hopto.org",
    "zapto.org",
    "ngrok.io",
    "ngrok-free.app",
    "serveo.net",
)
EXFIL = (
    "api.telegram.org/bot",
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "hooks.slack.com",
)
PASTE = (
    "pastebin.com",
    "paste.ee",
    "hastebin.com",
    "ghostbin.com",
    "raw.githubusercontent.com",
)
MAX_LISTED = 50
MAX_EVIDENCE = 10


def _safe_hostname(url: str) -> str:
    cleaned = (url or "").strip()
    if not cleaned:
        return ""
    try:
        return (urlparse(cleaned).hostname or "").lower()
    except ValueError:
        # Malformed bracket / IPv6 characters often appear in obfuscated APK strings
        if "[" in cleaned or "]" in cleaned:
            sanitized = cleaned.replace("[", "").replace("]", "")
            try:
                return (urlparse(sanitized).hostname or "").lower()
            except ValueError:
                return ""
        return ""


def _is_benign(host: str) -> bool:
    return any(host == b or host.endswith("." + b) for b in BENIGN)


def _tags(target: str, host: str) -> list[str]:
    tags: list[str] = []
    lower_target = target.lower()
    if IP_RE.fullmatch(host) or IP_RE.fullmatch(target):
        tags.append("raw-ip")
    if lower_target.startswith("http://"):
        tags.append("cleartext")
    if host.endswith(SUSPICIOUS_TLDS):
        tags.append("suspicious-tld")
    if host in SHORTENERS:
        tags.append("url-shortener")
    if any(host == d or host.endswith("." + d) for d in DYNAMIC_DNS):
        tags.append("dynamic-dns")
    if any(e in lower_target for e in EXFIL):
        tags.append("exfiltration")
    if any(host == p or host.endswith("." + p) for p in PASTE):
        tags.append("paste-site")
    return tags


def analyze_urls(contents: ApkContents) -> dict:
    found: dict[str, dict] = {}
    ignored = 0

    for s in contents.strings:
        if not isinstance(s, str) or not s:
            continue

        for raw in URL_RE.findall(s):
            url = raw.rstrip(".,;)")
            host = _safe_hostname(url)
            if not host or ("." not in host and host != "localhost"):
                continue
            if _is_benign(host) and not any(e in url.lower() for e in EXFIL):
                ignored += 1
                continue
            found.setdefault(url, {"url": url, "domain": host, "tags": _tags(url, host)})

        for ip in IP_RE.findall(s):
            if ip.startswith(("0.", "127.")):
                continue
            found.setdefault(ip, {"url": ip, "domain": ip, "tags": _tags(ip, ip)})

    entries = sorted(found.values(), key=lambda e: (-len(e["tags"]), e["url"]))
    by_tag = lambda tag: [e["url"] for e in entries if tag in e["tags"]]  # noqa: E731
    findings = []

    if by_tag("exfiltration"):
        findings.append(
            finding(
                "urls",
                "high",
                "Sends data to a chat webhook or bot",
                "Telegram/Discord/Slack endpoints are a favourite way to receive stolen data.",
                points=14,
                evidence=by_tag("exfiltration")[:MAX_EVIDENCE],
            )
        )
    if by_tag("raw-ip"):
        raw_ips = by_tag("raw-ip")
        findings.append(
            finding(
                "urls",
                "medium",
                f"{len(raw_ips)} address(es) use a bare IP",
                "Legitimate services use domain names. Bare IPs are common for command servers.",
                points=7,
                evidence=raw_ips[:MAX_EVIDENCE],
            )
        )
    if by_tag("dynamic-dns"):
        findings.append(
            finding(
                "urls",
                "medium",
                "Uses dynamic DNS or tunnel hosts",
                "These hosts let attackers move their server around.",
                points=7,
                evidence=by_tag("dynamic-dns")[:MAX_EVIDENCE],
            )
        )
    if by_tag("suspicious-tld"):
        findings.append(
            finding(
                "urls",
                "medium",
                "Domains on risky extensions",
                "Free or cheap extensions are heavily used by scammers.",
                points=5,
                evidence=by_tag("suspicious-tld")[:MAX_EVIDENCE],
            )
        )
    if by_tag("url-shortener"):
        findings.append(
            finding(
                "urls",
                "low",
                "Uses link shorteners",
                "Short links hide the real destination.",
                evidence=by_tag("url-shortener")[:MAX_EVIDENCE],
            )
        )
    if by_tag("paste-site"):
        findings.append(
            finding(
                "urls",
                "low",
                "Fetches content from paste sites",
                "Used to deliver changeable instructions.",
                evidence=by_tag("paste-site")[:MAX_EVIDENCE],
            )
        )
    cleartext = by_tag("cleartext")
    if len(cleartext) >= 3:
        findings.append(
            finding(
                "urls",
                "low",
                f"{len(cleartext)} unencrypted http:// addresses",
                "Traffic can be read or changed in transit.",
                points=2,
                evidence=cleartext[:MAX_EVIDENCE],
            )
        )

    return {
        "total": len(entries),
        "ignored_common": ignored,
        "domains": sorted({e["domain"] for e in entries})[:MAX_LISTED],
        "endpoints": entries[:MAX_LISTED],
        "findings": findings,
    }
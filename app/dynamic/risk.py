"""Turns all dynamic findings into one score + verdict (same labels as the static engine)."""
from .common import SEVERITY_POINTS

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
MODULES = ("processes", "filesystem", "permissions", "network", "services", "persistence", "behavior")

# (api substrings, category, severity, title, detail, MITRE)
API_RULES = [
    (("sendTextMessage", "sendMultipartTextMessage", "sendDataMessage"), "sms", "critical",
     "SMS sent by the app", "Premium-SMS fraud / OTP forwarding behaviour.", "T1582"),
    (("DexClassLoader", "InMemoryDexClassLoader"), "dynamic_code", "high",
     "Code loaded dynamically at runtime", "Hidden second-stage code evades static analysis.", "T1407"),
    (("Runtime.exec", "ProcessBuilder.start"), "process", "high",
     "Shell command execution", "The app executes OS commands.", "T1623"),
    (("getDeviceId", "getImei", "getSubscriberId", "getLine1Number", "getSimSerialNumber"), "telephony", "medium",
     "Device / SIM identifiers collected", "IMEI, IMSI or phone number was read.", "T1426"),
    (("ContentResolver.query",), "content", "info", "Content provider queried", "", ""),
    (("getLastKnownLocation", "requestLocationUpdates"), "location", "medium",
     "Location tracking", "", "T1430"),
    (("Camera.open", "AudioRecord.startRecording", "MediaRecorder.start"), "camera", "medium",
     "Camera / microphone recording started", "", "T1512"),
    (("getAccounts",), "accounts", "medium", "Device accounts enumerated", "", "T1417"),
    (("getPrimaryClip", "setPrimaryClip"), "clipboard", "medium", "Clipboard accessed", "", "T1414"),
    (("setComponentEnabledSetting",), "package_mgmt", "high",
     "App changes its own component state", "Used to hide the launcher icon.", "T1628.001"),
    (("lockNow", "wipeData", "resetPassword"), "device_admin", "critical",
     "Device-admin action (lock / wipe / reset)", "", "T1629.002"),
    (("isDebuggerConnected",), "anti_analysis", "medium", "Anti-debugging check", "", "T1633"),
    (("addJavascriptInterface",), "webview", "low", "JavaScript bridge exposed in WebView", "", ""),
    (("getInstalledPackages", "getInstalledApplications"), "package_mgmt", "low", "Installed apps enumerated", "", "T1418"),
]


def _api_indicators(api: dict) -> list[dict]:
    by_api, samples, out = api.get("by_api", {}), api.get("samples", {}), []
    for subs, cat, severity, title, detail, mitre in API_RULES:
        hits = [(name, n) for name, n in by_api.items() if any(s in name for s in subs)]
        if not hits:
            continue
        evidence = [f"{name} x{n}: {samples.get(name, [''])[0]}" if samples.get(name) else f"{name} x{n}" for name, n in hits[:4]]
        sev = severity
        if cat == "content":
            blob = " ".join(" ".join(samples.get(n, [])) for n, _ in hits).lower()
            if any(k in blob for k in ("content://sms", "contacts", "call_log")):
                sev, title, detail = "high", "Personal data queried (SMS / contacts / call log)", "Content providers with private data were read."
                mitre = "T1636"
        if cat == "process":
            blob = " ".join(" ".join(samples.get(n, [])) for n, _ in hits).lower()
            if " su" in blob or "su " in blob or "chmod" in blob or blob.strip().endswith("su"):
                sev, title = "critical", "Root / privilege command executed (su / chmod)"
        if sev != "info":
            out.append({"category": cat, "severity": sev, "title": title, "detail": detail,
                        "evidence": evidence, "mitre": mitre, "points": SEVERITY_POINTS[sev]})
    decode = sum(n for name, n in by_api.items() if "Base64.decode" in name)
    if decode >= 20:
        out.append({"category": "encoding", "severity": "low", "title": "Heavy runtime string decoding",
                    "detail": f"Base64.decode called {decode} times (string obfuscation).", "evidence": [],
                    "mitre": "T1406", "points": SEVERITY_POINTS["low"]})
    weak = [s for name, v in samples.items() if "Cipher.getInstance" in name for s in v
            if "DES" in s.upper() or "ECB" in s.upper()]
    if weak:
        out.append({"category": "crypto", "severity": "low", "title": "Weak cryptography in use",
                    "detail": "DES or ECB mode observed.", "evidence": weak[:3], "mitre": "", "points": SEVERITY_POINTS["low"]})
    return out


def score_dynamic(result: dict) -> dict:
    found = []
    for key in MODULES:
        found += (result.get(key) or {}).get("indicators", [])
    found += _api_indicators(result.get("api_calls") or {})

    unique, seen = [], set()
    for item in sorted(found, key=lambda x: (-x["points"], x["title"])):
        if item["title"] not in seen:
            seen.add(item["title"])
            unique.append(item)
    unique.sort(key=lambda x: SEVERITY_ORDER.index(x["severity"]))

    score = min(100, sum(i["points"] for i in unique))
    verdict = "MALICIOUS" if score >= 60 else "SUSPICIOUS" if score >= 25 else "SAFE"
    counts = {s: sum(1 for i in unique if i["severity"] == s) for s in SEVERITY_ORDER}
    return {"score": score, "verdict": verdict, "findings": unique, "counts": counts}

"""Classifies every requested permission and spots dangerous COMBINATIONS.

Catalog entry: permission -> (level, category, risk points, what it allows)
Levels: dangerous = user must approve at runtime, special = needs a settings screen, normal = auto-granted.
"""
from app.analysis.apk_extractor import ApkContents
from app.analysis.risk_engine import finding

CATALOG = {
    "READ_SMS": ("dangerous", "SMS", 9, "Read all text messages, including OTPs"),
    "RECEIVE_SMS": ("dangerous", "SMS", 5, "Intercept incoming text messages"),
    "SEND_SMS": ("dangerous", "SMS", 6, "Send text messages (can cost money)"),
    "RECEIVE_MMS": ("dangerous", "SMS", 3, "Receive multimedia messages"),
    "READ_CONTACTS": ("dangerous", "Contacts", 4, "Read the address book"),
    "WRITE_CONTACTS": ("dangerous", "Contacts", 3, "Change the address book"),
    "GET_ACCOUNTS": ("dangerous", "Contacts", 2, "List accounts on the device"),
    "READ_CALL_LOG": ("dangerous", "Phone", 6, "Read call history"),
    "WRITE_CALL_LOG": ("dangerous", "Phone", 4, "Change call history"),
    "CALL_PHONE": ("dangerous", "Phone", 4, "Place calls without the dialer"),
    "READ_PHONE_STATE": ("dangerous", "Phone", 3, "Read phone number and device identifiers"),
    "READ_PHONE_NUMBERS": ("dangerous", "Phone", 3, "Read the phone number"),
    "ANSWER_PHONE_CALLS": ("dangerous", "Phone", 3, "Answer calls"),
    "PROCESS_OUTGOING_CALLS": ("dangerous", "Phone", 5, "See and redirect outgoing calls"),
    "RECORD_AUDIO": ("dangerous", "Microphone/Camera", 6, "Record audio"),
    "CAMERA": ("dangerous", "Microphone/Camera", 3, "Use the camera"),
    "ACCESS_FINE_LOCATION": ("dangerous", "Location", 2, "Precise GPS location"),
    "ACCESS_COARSE_LOCATION": ("dangerous", "Location", 1, "Approximate location"),
    "ACCESS_BACKGROUND_LOCATION": ("dangerous", "Location", 4, "Track location while the app is closed"),
    "READ_EXTERNAL_STORAGE": ("dangerous", "Storage", 1, "Read shared files"),
    "WRITE_EXTERNAL_STORAGE": ("dangerous", "Storage", 1, "Write shared files"),
    "READ_CALENDAR": ("dangerous", "Calendar", 2, "Read calendar events"),
    "WRITE_CALENDAR": ("dangerous", "Calendar", 2, "Change calendar events"),
    "BODY_SENSORS": ("dangerous", "Sensors", 2, "Read heart rate and body sensors"),
    "MANAGE_EXTERNAL_STORAGE": ("special", "Storage", 8, "Access ALL files on the device"),
    "SYSTEM_ALERT_WINDOW": ("special", "Overlay", 8, "Draw over other apps (fake login screens)"),
    "REQUEST_INSTALL_PACKAGES": ("special", "Install", 10, "Install other apps"),
    "QUERY_ALL_PACKAGES": ("special", "Apps", 3, "See every app installed"),
    "BIND_ACCESSIBILITY_SERVICE": ("special", "Accessibility", 15, "Read the screen and tap for the user"),
    "BIND_DEVICE_ADMIN": ("special", "Device admin", 14, "Lock or wipe the device"),
    "BIND_NOTIFICATION_LISTENER_SERVICE": ("special", "Notifications", 5, "Read all notifications"),
    "WRITE_SETTINGS": ("special", "System", 3, "Change system settings"),
    "USE_BIOMETRIC": ("normal", "Biometrics", 0, "Use fingerprint or face unlock"),
    "RECEIVE_BOOT_COMPLETED": ("normal", "Persistence", 3, "Start automatically when the phone boots"),
    "FOREGROUND_SERVICE": ("normal", "Persistence", 0, "Run long tasks with a notification"),
    "WAKE_LOCK": ("normal", "Persistence", 0, "Keep the device awake"),
    "DISABLE_KEYGUARD": ("normal", "System", 4, "Disable the lock screen"),
    "KILL_BACKGROUND_PROCESSES": ("normal", "System", 3, "Stop other apps"),
    "REORDER_TASKS": ("normal", "System", 2, "Move windows in front of others"),
    "GET_TASKS": ("normal", "System", 3, "See which apps are running"),
    "INTERNET": ("normal", "Network", 0, "Use the internet"),
    "ACCESS_NETWORK_STATE": ("normal", "Network", 0, "See network status"),
    "VIBRATE": ("normal", "Other", 0, "Vibrate"),
}

# (needed permissions, title, explanation, points)
COMBINATIONS = [
    ({"READ_SMS", "INTERNET"}, "Can read SMS and send them online", "Reads text messages and has internet access to upload them.", 6),
    ({"RECEIVE_SMS", "BIND_ACCESSIBILITY_SERVICE"}, "SMS + Accessibility: banking trojan pattern", "Steals OTPs and can confirm payments by tapping the screen.", 15),
    ({"BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW"}, "Accessibility + overlay", "Can draw fake screens and tap through them.", 10),
    ({"RECORD_AUDIO", "RECEIVE_BOOT_COMPLETED", "INTERNET"}, "Always-on microphone capability", "Can record audio after every reboot and send it out.", 6),
    ({"REQUEST_INSTALL_PACKAGES", "INTERNET"}, "Can download and install apps", "Classic dropper behaviour.", 6),
    ({"READ_CONTACTS", "SEND_SMS"}, "Can message your contacts", "Worm-like spreading via SMS.", 6),
]
POINT_CAP = 40  # permissions alone can never decide a verdict


def analyze_permissions(contents: ApkContents) -> dict:
    requested = sorted({p.rsplit(".", 1)[-1] for p in contents.apk.get_permissions()})
    declared = [str(p) for p in contents.apk.get_declared_permissions()] if hasattr(contents.apk, "get_declared_permissions") else []
    wanted = set(requested)

    items = []
    for name in requested:
        level, category, points, note = CATALOG.get(name, ("other", "Other", 0, ""))
        items.append({"name": name, "level": level, "category": category, "points": points, "note": note})

    findings = []
    for item in items:
        if item["points"] >= 4:
            severity = "high" if item["points"] >= 12 else "medium" if item["points"] >= 6 else "low"
            findings.append(finding("permissions", severity, f"Requests {item['name']}", item["note"] + ".", points=item["points"]))
    for needed, title, detail, points in COMBINATIONS:
        if needed <= wanted:
            findings.append(finding("permissions", "high" if points >= 10 else "medium", title, detail, points=points, evidence=sorted(needed)))

    # Keep permissions from dominating the score on their own
    total = sum(f["points"] for f in findings)
    if total > POINT_CAP:
        scale = POINT_CAP / total
        for f in findings:
            f["points"] = round(f["points"] * scale)

    return {
        "requested": items,
        "names": requested,
        "dangerous": [i["name"] for i in items if i["level"] in ("dangerous", "special")],
        "by_category": {c: sorted(i["name"] for i in items if i["category"] == c) for c in sorted({i["category"] for i in items})},
        "custom_declared": declared[:20],
        "findings": findings,
    }
"""Runtime permission monitoring: what was requested, granted and actually *used* (AppOps)."""
import re

from . import adb, settings
from .common import indicator

SENSITIVE_OPS = {
    "CAMERA": ("Camera", "medium", "T1512"), "RECORD_AUDIO": ("Microphone", "medium", "T1429"),
    "FINE_LOCATION": ("Precise location", "medium", "T1430"), "COARSE_LOCATION": ("Approx. location", "low", "T1430"),
    "READ_SMS": ("Read SMS", "high", "T1636.004"), "SEND_SMS": ("Send SMS", "high", "T1582"),
    "RECEIVE_SMS": ("Receive SMS", "high", "T1636.004"), "READ_CONTACTS": ("Read contacts", "medium", "T1636.003"),
    "READ_CALL_LOG": ("Read call log", "medium", "T1636.002"), "CALL_PHONE": ("Place calls", "medium", ""),
    "READ_PHONE_STATE": ("Phone state / IDs", "low", "T1426"), "READ_PHONE_NUMBERS": ("Phone numbers", "low", "T1426"),
    "SYSTEM_ALERT_WINDOW": ("Draw over other apps", "high", "T1417"),
    "REQUEST_INSTALL_PACKAGES": ("Install other apps", "high", "T1407"),
    "GET_USAGE_STATS": ("Usage stats", "medium", "T1418"), "WRITE_SETTINGS": ("Modify system settings", "medium", ""),
    "MANAGE_EXTERNAL_STORAGE": ("All-files access", "medium", ""), "READ_CLIPBOARD": ("Clipboard", "medium", "T1414"),
}
_PERM = re.compile(r"^\s+([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)(?::\s*granted=(true|false))?")
_SECTIONS = {"requested permissions:": "requested", "install permissions:": "install",
             "runtime permissions:": "runtime"}


def _parse_permissions(text: str) -> dict:
    out = {"requested": [], "install": {}, "runtime": {}}
    section = None
    for line in text.splitlines():
        key = _SECTIONS.get(line.strip().lower())
        if key:
            section = key
            continue
        match = _PERM.match(line) if section else None
        if not match:
            section = None if section and line.strip() and not line.startswith("      ") else section
            continue
        name, granted = match.group(1), match.group(2)
        if section == "requested":
            out["requested"].append(name)
        else:
            out[section][name] = granted == "true"
    return out


def special_access(package: str) -> dict:
    """Powerful 'special' privileges that bypass the normal permission dialogs."""
    a11y = adb.shell("settings get secure enabled_accessibility_services")
    listeners = adb.shell("settings get secure enabled_notification_listeners")
    admins = adb.shell("dumpsys device_policy", timeout=45)
    return {
        "accessibility_service": f"{package}/" in a11y,
        "notification_listener": f"{package}/" in listeners,
        "device_admin": f"{package}/" in admins,
        "default_sms_app": package in adb.shell("settings get secure sms_default_application"),
    }


class PermissionMonitor:
    def __init__(self, package: str):
        self.package = package
        self.before: dict = {}
        self.grant_log: list[str] = []

    def setup(self) -> None:
        self.before = _parse_permissions(adb.shell(f"dumpsys package {self.package}", timeout=45))
        if not settings.GRANT_PERMISSIONS:
            return
        for perm in self.before["runtime"]:
            if "granted=true" not in adb.shell(f"pm grant {self.package} {perm} 2>&1"):
                self.grant_log.append(perm)
        for op in ("SYSTEM_ALERT_WINDOW", "MANAGE_EXTERNAL_STORAGE"):
            adb.shell(f"appops set {self.package} {op} allow")

    def _appops(self) -> list[dict]:
        text = adb.shell(f"cmd appops get {self.package}", timeout=30)
        used, seen = [], set()
        for line in text.splitlines():
            m = re.match(r"^\s*([A-Z_]+):\s*(\w+)(?:;\s*time=\+?(.*?) ago)?", line)
            if m and m.group(3) and m.group(1) in SENSITIVE_OPS and m.group(1) not in seen:
                seen.add(m.group(1))
                used.append({"op": m.group(1), "mode": m.group(2), "last_access": m.group(3).strip()})
        return used

    def collect(self) -> dict:
        after = _parse_permissions(adb.shell(f"dumpsys package {self.package}", timeout=45))
        requested = sorted(set(self.before.get("requested", [])) | set(after["requested"]))
        granted = sorted(p for p, ok in {**after["install"], **after["runtime"]}.items() if ok)
        dangerous = sorted(after["runtime"].keys() or self.before.get("runtime", {}).keys())
        ops = self._appops()
        for item in ops:
            item["label"] = SENSITIVE_OPS[item["op"]][0]
        special = special_access(self.package)

        indicators = []
        for item in ops:
            label, severity, mitre = SENSITIVE_OPS[item["op"]]
            if severity in {"high", "medium"}:
                indicators.append(indicator("permission", severity, f"Sensitive capability used at runtime: {label}",
                                            f'AppOps shows "{item["op"]}" was exercised (last access {item["last_access"]} ago).',
                                            [item["op"]], mitre))
        if special["accessibility_service"]:
            indicators.append(indicator("permission", "high", "Accessibility service enabled for the app",
                                        "Accessibility abuse allows screen reading, input injection and overlay attacks.",
                                        [], "T1453"))
        if special["device_admin"]:
            indicators.append(indicator("permission", "high", "App holds device-administrator rights",
                                        "Device admin makes uninstall harder and allows lock / wipe.", [], "T1626.001"))
        if special["notification_listener"]:
            indicators.append(indicator("permission", "medium", "Notification listener enabled",
                                        "Can read all notifications (OTP / message interception).", [], "T1517"))
        if special["default_sms_app"]:
            indicators.append(indicator("permission", "high", "App became the default SMS handler", "", [], "T1582"))
        return {"requested": requested, "granted": granted, "dangerous": dangerous,
                "not_granted": self.grant_log, "ops_used": ops, "special_access": special,
                "indicators": indicators}

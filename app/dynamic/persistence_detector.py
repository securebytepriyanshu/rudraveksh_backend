"""Persistence mechanism detection: boot receivers, alarms, jobs, hidden icon, respawn after kill."""
import re
import time

from . import adb
from .common import indicator
from .process_monitor import read_ps

TRIGGER_ACTIONS = {
    "android.intent.action.BOOT_COMPLETED": ("Starts after device boot", "medium"),
    "android.intent.action.QUICKBOOT_POWERON": ("Starts after quick boot", "medium"),
    "android.intent.action.USER_PRESENT": ("Starts when the user unlocks the phone", "low"),
    "android.net.conn.CONNECTIVITY_CHANGE": ("Wakes on network change", "low"),
    "android.intent.action.ACTION_POWER_CONNECTED": ("Wakes when charger is plugged in", "low"),
    "android.provider.Telephony.SMS_RECEIVED": ("Intercepts incoming SMS", "high"),
    "android.intent.action.NEW_OUTGOING_CALL": ("Monitors outgoing calls", "medium"),
}
_COMPONENT = re.compile(r"([\w.]+/[\w.$]+)")


def _live_pids(package: str) -> list[int]:
    return [r["pid"] for r in read_ps() if r["name"].split(":")[0] == package]


def _boot_receivers(package: str) -> list[dict]:
    found = []
    for action, (meaning, severity) in TRIGGER_ACTIONS.items():
        out = adb.shell(f"cmd package query-receivers --brief -a {action}", timeout=30)
        for line in out.splitlines():
            if f"{package}/" in line:
                m = _COMPONENT.search(line)
                found.append({"action": action, "component": m.group(1) if m else package,
                              "meaning": meaning, "severity": severity})
    return found


def _alarms(package: str) -> dict:
    lines = adb.shell("dumpsys alarm", timeout=45).splitlines()
    intervals = []
    for i, line in enumerate(lines):
        if "Alarm{" in line and package in line:
            window = " ".join(lines[i:i + 8])
            m = re.search(r"repeatInterval=(\d+)", window)
            intervals.append(int(m.group(1)) if m else 0)
    repeating = [x for x in intervals if x > 0]
    return {"count": len(intervals), "repeating": len(repeating),
            "min_interval_ms": min(repeating) if repeating else 0}


def collect(package: str, launcher_count: int | None, special: dict) -> dict:
    receivers = _boot_receivers(package)
    alarms = _alarms(package)
    jobs = sum(1 for l in adb.shell("dumpsys jobscheduler", timeout=45).splitlines()
               if "JOB #" in l and f"{package}/" in l)
    icon_visible = f"{package}/" in adb.shell(
        f"cmd package resolve-activity --brief -c android.intent.category.LAUNCHER {package}")
    icon_hidden = bool(launcher_count) and not icon_visible
    battery_exempt = package in adb.shell("dumpsys deviceidle whitelist")

    pids = _live_pids(package)
    respawned = None
    if pids:
        adb.shell("kill -9 " + " ".join(str(p) for p in pids))
        time.sleep(15)
        respawned = bool(_live_pids(package))

    ind = []
    for r in receivers:
        if r["severity"] in {"medium", "high"}:
            ind.append(indicator("persistence", r["severity"], f'Receiver registered: {r["meaning"]}',
                                 r["action"], [r["component"]], "T1624.001"))
    if alarms["repeating"]:
        ind.append(indicator("persistence", "medium", "Repeating alarms scheduled",
                             f'{alarms["repeating"]} repeating alarm(s), shortest every {alarms["min_interval_ms"] // 1000}s.',
                             [], "T1603"))
    if jobs:
        ind.append(indicator("persistence", "low", "JobScheduler jobs registered", f"{jobs} scheduled job(s).", [], "T1603"))
    if icon_hidden:
        ind.append(indicator("persistence", "high", "Launcher icon hidden after start",
                             "The app removed its launcher entry to hide from the user.", [], "T1628.001"))
    if respawned:
        ind.append(indicator("persistence", "high", "Process came back after being killed",
                             "Sticky service / alarm / watchdog restarted the app within 15 seconds.", [], "T1603"))
    if battery_exempt:
        ind.append(indicator("persistence", "low", "Exempt from battery optimisation", "", [], "T1624"))
    if special.get("device_admin"):
        ind.append(indicator("persistence", "high", "Device admin blocks easy uninstall", "", [], "T1626.001"))

    return {"boot_receivers": receivers, "alarms": alarms, "jobs": jobs, "icon_hidden": icon_hidden,
            "battery_exempt": battery_exempt, "respawned_after_kill": respawned,
            "special_access": special, "indicators": ind}

"""Runtime behaviour tracking: timeline, logcat capture, UI stimulation and system-event simulation."""
import re
import subprocess
import time
from pathlib import Path

from . import adb, settings
from .common import indicator

_LOG = re.compile(r"^(\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\s+(\d+)\s+(\d+)\s+([VDIWEFA])\s+(.*?)\s*:\s(.*)$")
_URL = re.compile(r"https?://[^\s\"'<>]+")
KEYWORDS = ("payload", "decrypt", "inject", "overlay", "keylog", "exfil", "upload", "root", "su ",
            "sms", "imei", "install", "accessibility", "admin", "ransom", "c2", "command")


class Timeline:
    def __init__(self, t0: float):
        self.t0 = t0
        self.events: list[dict] = []

    def add(self, source: str, title: str, detail: str = "", severity: str = "info") -> None:
        self.events.append({"t": round(time.time() - self.t0, 1), "source": source, "severity": severity,
                            "title": title[:160], "detail": detail[:300]})


class LogcatCapture:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._file = None
        self._proc: subprocess.Popen | None = None

    def start(self) -> None:
        adb.adb("logcat", "-c")
        self._file = open(self.path, "wb")
        self._proc = adb.popen("logcat", "-v", "threadtime", stdout=self._file)

    def stop(self) -> None:
        if self._proc:
            self._proc.terminate()
        if self._file:
            self._file.close()

    def analyze(self, package: str, pids: set[int]) -> dict:
        total, notable, crashes, urls = 0, [], [], set()
        try:
            lines = self.path.read_text(errors="replace").splitlines()
        except OSError:
            lines = []
        for line in lines:
            m = _LOG.match(line)
            if not m:
                continue
            total += 1
            _, pid, _, level, tag, msg = m.groups()
            mine = int(pid) in pids or package in msg
            if tag == "AndroidRuntime" and "FATAL EXCEPTION" in msg:
                crashes.append(msg[:200])
            if not mine:
                continue
            urls.update(u.rstrip(".,);") for u in _URL.findall(msg))
            if level in "WEF" or any(k in msg.lower() for k in KEYWORDS):
                if len(notable) < 80:
                    notable.append({"time": m.group(1), "level": level, "tag": tag[:40], "message": msg[:220]})
        return {"log_lines": total, "notable_logs": notable, "crashes": crashes[:5], "urls_in_logs": sorted(urls)[:40]}


def launch(package: str) -> None:
    adb.shell(f"monkey -p {package} -c android.intent.category.LAUNCHER 1")


def ui_stimulate(package: str, events: int = 150) -> subprocess.Popen:
    """Random but reproducible UI events (non-blocking). System keys are off so HOME is not pressed."""
    return adb.popen("shell", f"monkey -p {package} --throttle 250 --pct-syskeys 0 --ignore-crashes "
                              f"--ignore-timeouts --ignore-security-exceptions -s 42 {events}")


def press_home() -> None:
    adb.shell("input keyevent KEYCODE_HOME")


def simulate_system_events(package: str) -> list[str]:
    """Wake persistence triggers that malware commonly waits for."""
    sent = []
    for action in ("android.intent.action.BOOT_COMPLETED", "android.intent.action.USER_PRESENT",
                   "android.intent.action.ACTION_POWER_CONNECTED"):
        adb.shell(f"am broadcast -a {action} -p {package}")
        sent.append(action.rsplit(".", 1)[-1])
    adb.shell("input keyevent KEYCODE_SLEEP")
    time.sleep(2)
    adb.shell("input keyevent KEYCODE_WAKEUP")
    adb.shell("input keyevent 82")
    return sent


def evasion_indicators(alive_at_end: bool, crashed: bool, quiet: bool, duration: int) -> list[dict]:
    ind = []
    if not alive_at_end and not crashed:
        ind.append(indicator("behavior", "medium", "App exited on its own without crashing",
                             "May have detected the emulator / analysis environment and quit (evasion).",
                             [], "T1633"))
    if quiet and alive_at_end:
        ind.append(indicator("behavior", "info", "No notable runtime behaviour observed",
                             f"Nothing happened in {duration}s. The sample may be dormant, time-bombed or "
                             "waiting for a trigger; consider a longer run."))
    return ind

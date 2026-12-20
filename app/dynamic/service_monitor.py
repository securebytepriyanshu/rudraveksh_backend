"""Background service monitoring (what keeps running, foreground vs hidden)."""
import re

from . import adb
from .common import indicator

_SVC = re.compile(r"ServiceRecord\{\w+ u\d+ ([\w.]+/[\w.$]+)\}")


class ServiceMonitor:
    def __init__(self, package: str):
        self.package = package
        self.services: dict[str, dict] = {}

    def sample(self, t: float) -> list[str]:
        text = adb.shell(f"dumpsys activity services {self.package}", timeout=30)
        fresh, current = [], None
        for line in text.splitlines():
            m = _SVC.search(line)
            if m:
                current = m.group(1)
                rec = self.services.get(current)
                if rec is None:
                    rec = self.services[current] = {"name": current, "foreground": False, "first_seen": round(t, 1)}
                    fresh.append(current)
                rec["last_seen"] = round(t, 1)
            elif current and "isForeground=true" in line:
                self.services[current]["foreground"] = True
        return fresh

    def collect(self, background_phase_names: set[str]) -> dict:
        items = sorted(self.services.values(), key=lambda s: s["first_seen"])
        for item in items:
            item["survived_background"] = item["name"] in background_phase_names
        hidden_bg = [s["name"] for s in items if s["survived_background"] and not s["foreground"]]
        fg = [s["name"] for s in items if s["foreground"]]
        indicators = []
        if hidden_bg:
            indicators.append(indicator("service", "medium", "Hidden background service kept running",
                                        "Service stayed alive after the app was sent to the background, without a notification.",
                                        hidden_bg, "T1624"))
        if fg:
            indicators.append(indicator("service", "low", "Foreground service used", "Uses a persistent notification to stay alive.", fg))
        return {"services": items, "background_services": hidden_bg, "foreground_services": fg,
                "indicators": indicators}

"""Real-time process monitoring: app processes, memory and child processes it spawns."""
from . import adb
from .common import indicator

# Things a normal app almost never needs to spawn
SUSPECT_CHILDREN = {"su", "sh", "bash", "busybox", "toybox", "toolbox", "nc", "netcat", "curl", "wget",
                    "chmod", "chown", "mount", "iptables", "setenforce", "pm", "am", "screencap",
                    "screenrecord", "input", "logcat", "dumpsys", "settings", "getprop"}


def read_ps() -> list[dict]:
    rows = []
    for line in adb.shell("ps -A -o PID,PPID,USER,RSS,NAME").splitlines()[1:]:
        parts = line.split(None, 4)
        if len(parts) == 5 and parts[0].isdigit() and parts[1].isdigit():
            rows.append({"pid": int(parts[0]), "ppid": int(parts[1]), "user": parts[2],
                         "rss": int(parts[3]) if parts[3].isdigit() else 0, "name": parts[4].strip()})
    return rows


class ProcessMonitor:
    def __init__(self, package: str, uid: int):
        self.package = package
        self.user = adb.app_user(uid)
        self.procs: dict[int, dict] = {}
        self.children: dict[int, dict] = {}
        self.known_pids: set[int] = set()
        self.peak_count = 0
        self.last_alive = 0.0

    def sample(self, t: float) -> tuple[set[int], list[dict]]:
        """Returns (live app pids, newly seen child processes)."""
        rows = read_ps()
        mine = [r for r in rows if r["user"] == self.user or r["name"].split(":")[0] == self.package]
        live = {r["pid"] for r in mine}
        self.known_pids |= live
        self.peak_count = max(self.peak_count, len(live))
        if live:
            self.last_alive = t
        for r in mine:
            rec = self.procs.setdefault(r["pid"], {"pid": r["pid"], "name": r["name"],
                                                   "first_seen": round(t, 1), "peak_rss_kb": 0})
            rec["last_seen"] = round(t, 1)
            rec["peak_rss_kb"] = max(rec["peak_rss_kb"], r["rss"])
        fresh = []
        for r in rows:
            if r["ppid"] in self.known_pids and r["pid"] not in self.known_pids and r["pid"] not in self.children:
                child = {"pid": r["pid"], "name": r["name"], "user": r["user"], "first_seen": round(t, 1)}
                self.children[r["pid"]] = child
                fresh.append(child)
        return live, fresh

    def collect(self) -> dict:
        children = list(self.children.values())
        names = {c["name"].split("/")[-1] for c in children}
        indicators = []
        if "su" in names:
            indicators.append(indicator("process", "critical", "App tried to execute 'su' (root access)",
                                        "A child process named 'su' was spawned by the app.",
                                        [c["name"] for c in children if c["name"].endswith("su")], "T1404"))
        suspect = sorted(names & SUSPECT_CHILDREN - {"su"})
        if suspect:
            indicators.append(indicator("process", "high", "App spawned shell / system utilities",
                                        "Child processes: " + ", ".join(suspect), suspect, "T1623"))
        if self.peak_count >= 4:
            indicators.append(indicator("process", "low", "Many concurrent app processes",
                                        f"Peak of {self.peak_count} processes."))
        return {"processes": sorted(self.procs.values(), key=lambda p: p["first_seen"]),
                "children": children, "peak_process_count": self.peak_count,
                "indicators": indicators}

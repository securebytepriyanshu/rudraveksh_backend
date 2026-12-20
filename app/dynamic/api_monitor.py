"""API call monitoring with Frida: hooks sensitive Android / Java APIs inside the app process."""
import subprocess
import threading
import time
from collections import Counter
from pathlib import Path

from . import adb, settings

HOOKS_JS = (Path(__file__).parent / "frida_hooks.js").read_text(encoding="utf-8")
HIGH_SIGNAL = {"sms", "dynamic_code", "process", "device_admin", "accessibility", "telephony",
               "package_mgmt", "clipboard", "camera", "microphone"}
REMOTE_PATH = "/data/local/tmp/frida-server"
MAX_EVENTS = 600
MAX_PER_API = 25


class ApiMonitor:
    def __init__(self, package: str, on_event=None):
        self.package = package
        self.on_event = on_event
        self.active = False
        self.note = ""
        self.hooks_installed = 0
        self.t0 = time.time()
        self.events: list[dict] = []
        self.by_api: Counter = Counter()
        self.by_cat: Counter = Counter()
        self.samples: dict[str, list[str]] = {}
        self.errors: list[str] = []
        self._lock = threading.Lock()
        self._device = self._pid = self._session = self._script = None

    # ---- setup ----
    def _start_server(self) -> bool:
        path = Path(settings.FRIDA_SERVER_PATH or "")
        if "frida-server" in adb.shell("ps -A -o NAME"):
            return True
        if not path.is_file():
            self.note = "FRIDA_SERVER_PATH not set or file missing: API monitoring skipped."
            return False
        adb.adb("push", str(path), REMOTE_PATH, timeout=120)
        adb.shell(f"chmod 755 {REMOTE_PATH}")
        subprocess.Popen([settings.ADB_PATH, "-s", settings.SERIAL, "shell", f"{REMOTE_PATH} -D"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(10):
            time.sleep(1)
            if "frida-server" in adb.shell("ps -A -o NAME"):
                return True
        self.note = "frida-server did not start (needs a rooted 'Google APIs' emulator image)."
        return False

    def start(self) -> bool:
        """Spawn the app suspended with hooks installed. Returns False -> caller launches normally."""
        if not settings.FRIDA_ENABLED:
            self.note = "Frida disabled (DYNAMIC_FRIDA=false)."
            return False
        try:
            import frida
        except ImportError:
            self.note = "python 'frida' package not installed: API monitoring skipped."
            return False
        if not self._start_server():
            return False
        try:
            self._device = frida.get_device(settings.SERIAL, timeout=10)
            self._pid = self._device.spawn([self.package])
            self._session = self._device.attach(self._pid)
            self._script = self._session.create_script(HOOKS_JS)
            self._script.on("message", self._on_message)
            self._script.load()
            self.t0 = time.time()
            self.active = True
            return True
        except Exception as exc:  # frida raises many exception types
            self.note = f"Frida attach failed: {str(exc)[:160]}"
            self._cleanup(kill=True)
            return False

    def resume(self) -> None:
        if self._device and self._pid:
            self._device.resume(self._pid)

    # ---- events ----
    def _on_message(self, message: dict, _data) -> None:
        kind = message.get("type")
        if kind == "error":
            self.errors.append(str(message.get("description", ""))[:200])
            return
        payload = message.get("payload")
        if kind != "send" or not isinstance(payload, dict):
            return
        if payload.get("meta") == "hooks_installed":
            self.hooks_installed = int(payload.get("count", 0))
            return
        if "api" not in payload:
            return
        cat, api = payload.get("cat", "other"), payload["api"]
        args = ", ".join(str(a) for a in payload.get("args", []))[:300]
        event = {"t": round(time.time() - self.t0, 1), "cat": cat, "api": api, "args": args}
        with self._lock:
            self.by_api[api] += 1
            self.by_cat[cat] += 1
            seen = self.samples.setdefault(api, [])
            if args and args not in seen and len(seen) < 3:
                seen.append(args)
            if len(self.events) < MAX_EVENTS and self.by_api[api] <= MAX_PER_API:
                self.events.append(event)
        if self.on_event and cat in HIGH_SIGNAL:
            self.on_event(event)

    def _cleanup(self, kill: bool = False) -> None:
        for step in (lambda: self._script and self._script.unload(),
                     lambda: self._session and self._session.detach(),
                     lambda: kill and self._device and self._pid and self._device.kill(self._pid)):
            try:
                step()
            except Exception:
                pass

    def stop(self) -> None:
        self._cleanup()

    def summary(self) -> dict:
        with self._lock:
            return {"active": self.active, "note": self.note, "hooks_installed": self.hooks_installed,
                    "total": sum(self.by_api.values()), "by_category": dict(self.by_cat.most_common()),
                    "by_api": dict(self.by_api.most_common(80)), "samples": dict(self.samples),
                    "events": list(self.events), "errors": self.errors[:5]}

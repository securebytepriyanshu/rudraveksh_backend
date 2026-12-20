"""Starts / stops the Android emulator that acts as the malware sandbox."""
import shutil
import subprocess
import time
from pathlib import Path

from . import adb, settings


class SandboxError(RuntimeError):
    pass


class EmulatorSandbox:
    def __init__(self, workdir: Path):
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.pcap = self.workdir / "traffic.pcap"
        self.log_path = self.workdir / "emulator.log"
        self.reused = False
        self.rooted = False
        self._proc: subprocess.Popen | None = None
        self._log = None

    # ---- lifecycle ----
    def start(self) -> "EmulatorSandbox":
        if adb.is_online():
            self.reused = True  # someone already runs this emulator: use it (no pcap in this mode)
        else:
            self._launch()
        self._wait_boot()
        self._prepare()
        return self

    def _launch(self) -> None:
        cmd = [settings.EMULATOR_PATH, "-avd", settings.AVD_NAME, "-port", str(settings.EMULATOR_PORT),
               "-no-audio", "-no-boot-anim", "-no-snapshot-save", "-read-only",
               "-tcpdump", str(self.pcap)]
        if settings.HEADLESS:
            cmd += ["-no-window", "-gpu", "swiftshader_indirect"]
        if settings.SNAPSHOT:
            cmd += ["-snapshot", settings.SNAPSHOT]
        self._log = open(self.log_path, "wb")
        try:
            self._proc = subprocess.Popen(cmd, stdout=self._log, stderr=subprocess.STDOUT)
        except FileNotFoundError as exc:
            raise SandboxError(f"Emulator binary not found ({settings.EMULATOR_PATH}).") from exc

    def _tail(self) -> str:
        try:
            return self.log_path.read_text(errors="replace")[-400:]
        except OSError:
            return ""

    def _wait_boot(self) -> None:
        deadline = time.time() + settings.BOOT_TIMEOUT
        adb.adb("wait-for-device", timeout=settings.BOOT_TIMEOUT)
        while time.time() < deadline:
            if self._proc and self._proc.poll() is not None:
                raise SandboxError("Emulator exited early: " + self._tail())
            if adb.shell("getprop sys.boot_completed").strip() == "1":
                return
            time.sleep(3)
        raise SandboxError("Emulator boot timed out.")

    def _prepare(self) -> None:
        adb.adb("root")
        time.sleep(2)
        adb.adb("wait-for-device", timeout=60)
        self.rooted = "uid=0" in adb.shell("id")
        for command in (
            "settings put global package_verifier_enable 0",
            "settings put global verifier_verify_adb_installs 0",
            "settings put global stay_on_while_plugged_in 7",
            "settings put system screen_off_timeout 1800000",
            "input keyevent KEYCODE_WAKEUP",
            "input keyevent 82",
        ):
            adb.shell(command)

    def info(self) -> dict:
        return {
            "android_version": adb.shell("getprop ro.build.version.release").strip(),
            "api_level": adb.shell("getprop ro.build.version.sdk").strip(),
            "abi": adb.shell("getprop ro.product.cpu.abi").strip(),
            "avd": settings.AVD_NAME,
            "rooted": self.rooted,
            "reused_running_emulator": self.reused,
        }

    def stop(self) -> None:
        if self.reused:
            return
        adb.adb("emu", "kill", timeout=15)
        if self._proc:
            try:
                self._proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        if self._log:
            self._log.close()


def environment_check() -> dict:
    """Used by GET /dynamic/environment so you can see what is missing."""
    problems = []
    adb_ok = shutil.which(settings.ADB_PATH) is not None
    emu_ok = shutil.which(settings.EMULATOR_PATH) is not None
    avd_ok = False
    if not adb_ok:
        problems.append("adb not found (set ADB_PATH or ANDROID_SDK_ROOT)")
    if not emu_ok:
        problems.append("emulator binary not found (set EMULATOR_PATH)")
    else:
        try:
            out = subprocess.run([settings.EMULATOR_PATH, "-list-avds"], capture_output=True,
                                 text=True, timeout=20).stdout
            avd_ok = settings.AVD_NAME in out.split()
        except (OSError, subprocess.TimeoutExpired):
            pass
        if not avd_ok:
            problems.append(f"AVD '{settings.AVD_NAME}' not found (see README)")
    try:
        import frida  # noqa: F401
        frida_ok = True
    except ImportError:
        frida_ok = False
        problems.append("python package 'frida' missing: API monitoring disabled")
    frida_server = bool(settings.FRIDA_SERVER_PATH) and Path(settings.FRIDA_SERVER_PATH).exists()
    if not frida_server:
        problems.append("FRIDA_SERVER_PATH not set / file missing: API monitoring disabled")
    try:
        import scapy  # noqa: F401
        scapy_ok = True
    except ImportError:
        scapy_ok = False
        problems.append("python package 'scapy' missing: pcap parsing disabled")
    return {
        "enabled": settings.ENABLED, "adb": adb_ok, "emulator": emu_ok, "avd": avd_ok,
        "frida_python": frida_ok, "frida_server_binary": frida_server, "scapy": scapy_ok,
        "analysis_seconds": settings.ANALYSIS_SECONDS, "problems": problems,
        "ready": settings.ENABLED and adb_ok and emu_ok and avd_ok,
    }

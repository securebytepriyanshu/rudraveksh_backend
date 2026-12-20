"""Thin wrapper around the adb command line tool."""
import re
import subprocess

from . import settings


class AdbError(RuntimeError):
    pass


def _exec(cmd: list[str], timeout: int) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "timeout")
    except FileNotFoundError as exc:
        raise AdbError(f"adb not found ({settings.ADB_PATH}). Set ADB_PATH or ANDROID_SDK_ROOT.") from exc


def adb(*args, timeout: int = 30, device: bool = True) -> subprocess.CompletedProcess:
    cmd = [settings.ADB_PATH]
    if device:
        cmd += ["-s", settings.SERIAL]
    return _exec(cmd + [str(a) for a in args], timeout)


def shell(command: str, timeout: int = 30) -> str:
    return adb("shell", command, timeout=timeout).stdout or ""


def popen(*args, stdout=subprocess.DEVNULL) -> subprocess.Popen:
    cmd = [settings.ADB_PATH, "-s", settings.SERIAL, *[str(a) for a in args]]
    return subprocess.Popen(cmd, stdout=stdout, stderr=subprocess.DEVNULL)


def devices() -> dict[str, str]:
    out = adb("devices", device=False).stdout or ""
    found = {}
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            found[parts[0]] = parts[1]
    return found


def is_online() -> bool:
    return devices().get(settings.SERIAL) == "device"


def install(apk_path: str) -> None:
    result = adb("install", "-r", "-t", apk_path, timeout=240)
    text = (result.stdout or "") + (result.stderr or "")
    if "Success" not in text:
        raise AdbError(f"APK install failed: {text.strip()[-300:]}")


def third_party_packages() -> set[str]:
    out = shell("pm list packages -3")
    return {line.split(":", 1)[1].strip() for line in out.splitlines() if line.startswith("package:")}


def uid_of(package: str) -> int | None:
    match = re.search(r"userId=(\d+)", shell(f"dumpsys package {package}", timeout=45))
    return int(match.group(1)) if match else None


def app_user(uid: int) -> str:
    """10123 -> u0_a123 (the user name `ps` prints for app processes)."""
    return f"u{uid // 100000}_a{uid % 100000 - 10000}"

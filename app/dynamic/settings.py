"""Dynamic-analysis settings. Override any of them from your .env / environment variables."""
import os
from pathlib import Path


def _flag(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _tool(env_name: str, sub_dir: str, binary: str) -> str:
    """Find an Android SDK tool: explicit env var -> $ANDROID_SDK_ROOT/<sub_dir> -> PATH."""
    explicit = os.getenv(env_name)
    if explicit:
        return explicit
    sdk = os.getenv("ANDROID_SDK_ROOT") or os.getenv("ANDROID_HOME")
    if sdk:
        for name in (binary, binary + ".exe"):
            candidate = Path(sdk) / sub_dir / name
            if candidate.exists():
                return str(candidate)
    return binary


ENABLED = _flag("DYNAMIC_ENABLED", True)
ADB_PATH = _tool("ADB_PATH", "platform-tools", "adb")
EMULATOR_PATH = _tool("EMULATOR_PATH", "emulator", "emulator")
AVD_NAME = os.getenv("DYNAMIC_AVD_NAME", "rudraveksh_sandbox")
EMULATOR_PORT = int(os.getenv("DYNAMIC_EMULATOR_PORT", "5554"))
SERIAL = f"emulator-{EMULATOR_PORT}"
HEADLESS = _flag("DYNAMIC_HEADLESS", True)
SNAPSHOT = os.getenv("DYNAMIC_SNAPSHOT", "")            # optional clean snapshot name
BOOT_TIMEOUT = int(os.getenv("DYNAMIC_BOOT_TIMEOUT", "300"))
ANALYSIS_SECONDS = int(os.getenv("DYNAMIC_ANALYSIS_SECONDS", "90"))
SAMPLE_INTERVAL = int(os.getenv("DYNAMIC_SAMPLE_INTERVAL", "3"))
GRANT_PERMISSIONS = _flag("DYNAMIC_GRANT_PERMISSIONS", True)
FRIDA_ENABLED = _flag("DYNAMIC_FRIDA", True)
FRIDA_SERVER_PATH = os.getenv("FRIDA_SERVER_PATH", "")  # frida-server-<ver>-android-x86_64 binary
STORAGE_DIR = Path(os.getenv("DYNAMIC_STORAGE_DIR", "storage")).resolve()
APK_DIR = STORAGE_DIR / "apks"
RUNS_DIR = STORAGE_DIR / "dynamic_runs"
for _d in (APK_DIR, RUNS_DIR):
    _d.mkdir(parents=True, exist_ok=True)

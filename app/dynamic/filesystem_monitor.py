"""File-system monitoring: snapshot diff of app data + shared storage, dropped payload detection."""
import hashlib
import shlex
from pathlib import Path

from . import adb
from .common import indicator

MAGIC = (("6465780a", "dex"), ("504b0304", "zip/apk/jar"), ("7f454c46", "elf"), ("2321", "script"))
CODE_EXT = (".dex", ".jar", ".apk", ".odex", ".vdex")


class FilesystemMonitor:
    def __init__(self, package: str, dropped_dir: Path, rooted: bool):
        self.package = package
        self.dropped_dir = Path(dropped_dir)
        self.app_dir = f"/data/data/{package}"
        self.dirs = ["/sdcard", "/data/local/tmp"] + ([self.app_dir] if rooted else [])
        self.base: dict = {}

    def _snapshot(self) -> dict:
        files = {}
        for d in self.dirs:
            out = adb.shell(f"find {shlex.quote(d)} -type f -exec stat -c '%n|%s|%Y|%a' {{}} + 2>/dev/null",
                            timeout=90)
            for line in out.splitlines():
                parts = line.rsplit("|", 3)
                if len(parts) == 4 and parts[1].isdigit() and parts[2].isdigit():
                    files[parts[0]] = (int(parts[1]), int(parts[2]), parts[3])
        return files

    def baseline(self) -> None:
        self.base = self._snapshot()

    @staticmethod
    def _magic(path: str) -> str:
        out = adb.shell(f"od -An -tx1 -N4 {shlex.quote(path)}").replace(" ", "").replace("\n", "")
        for key, name in MAGIC:
            if out.startswith(key):
                return name
        return ""

    def collect(self) -> dict:
        after = self._snapshot()
        created = sorted(set(after) - set(self.base))
        deleted = sorted(set(self.base) - set(after))
        modified = sorted(p for p in set(after) & set(self.base) if after[p][:2] != self.base[p][:2])

        payloads = []
        for path in created[:80]:
            size, _, mode = after[path]
            kind = self._magic(path)
            try:
                executable = bool(int(mode, 8) & 0o111)
            except ValueError:
                executable = False
            if kind in {"dex", "elf", "zip/apk/jar", "script"} or executable:
                payloads.append({"path": path, "size": size, "type": kind or "executable", "mode": mode})

        dropped = self._pull(payloads[:10])
        indicators = []
        dex_like = [p for p in payloads if p["type"] in {"dex", "elf"}]
        if dex_like:
            indicators.append(indicator("filesystem", "high", "Executable payload written to disk at runtime",
                                        "The app created DEX / ELF files while running (typical for droppers and packers).",
                                        [f'{p["path"]} ({p["type"]})' for p in dex_like], "T1407"))
        archives = [p for p in payloads if p["type"] == "zip/apk/jar"]
        if archives:
            indicators.append(indicator("filesystem", "medium", "Archive / APK-like file created at runtime",
                                        "May be a second-stage payload or downloaded module.",
                                        [p["path"] for p in archives], "T1407"))
        code_cache = [p for p in created if "/code_cache/" in p or p.lower().endswith(CODE_EXT)]
        if code_cache and not dex_like:
            indicators.append(indicator("filesystem", "high", "Dynamic code-loading artefacts found",
                                        "Files in code_cache / with .dex .jar .apk extension appeared during the run.",
                                        code_cache[:6], "T1407"))
        hidden = [p for p in created if p.startswith("/sdcard/") and p.rsplit("/", 1)[-1].startswith(".")]
        if hidden:
            indicators.append(indicator("filesystem", "medium", "Hidden files created on shared storage",
                                        "Hidden files on /sdcard are often used to stash payloads or stolen data.",
                                        hidden[:6], "T1628"))
        outside = [p for p in modified + deleted if not p.startswith(self.app_dir) and p.startswith("/sdcard")]
        if len(outside) >= 20:
            indicators.append(indicator("filesystem", "critical", "Mass modification of user files (ransomware-like)",
                                        f"{len(outside)} files on shared storage were changed or deleted.",
                                        outside[:6], "T1471"))

        def fmt(paths, limit=150):
            return [{"path": p, "size": (after.get(p) or self.base.get(p) or (0,))[0]} for p in paths[:limit]]

        return {"counts": {"created": len(created), "modified": len(modified), "deleted": len(deleted)},
                "created": fmt(created), "modified": fmt(modified), "deleted": fmt(deleted),
                "payloads": payloads, "dropped_files": dropped, "indicators": indicators,
                "root_access": any(d == self.app_dir for d in self.dirs)}

    def _pull(self, payloads: list[dict]) -> list[dict]:
        out = []
        self.dropped_dir.mkdir(parents=True, exist_ok=True)
        for item in payloads:
            if item["size"] > 8 * 1024 * 1024:
                continue
            dest = self.dropped_dir / f"{len(out):02d}_{Path(item['path']).name}"
            adb.adb("pull", item["path"], str(dest), timeout=60)
            if dest.exists():
                out.append({"path": item["path"], "type": item["type"], "size": item["size"],
                            "sha256": hashlib.sha256(dest.read_bytes()).hexdigest()})
        return out

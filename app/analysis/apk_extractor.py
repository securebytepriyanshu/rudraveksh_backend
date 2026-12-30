"""Opens an APK once and gives every analyzer the same parsed contents.

The APK is treated as hostile input. It is never installed, executed, modified,
uploaded or unpacked to disk. Size limits below protect against zip bombs.
For protection against parser hangs and crashes, run analysis via run_isolated().
"""
import io
import multiprocessing
import os
import stat
import struct
import zipfile
import zlib
from dataclasses import dataclass, field
from typing import Any

from pyaxmlparser import APK

MB = 1024 * 1024
MAX_APK_BYTES = 200 * MB
MAX_ENTRIES = 30_000
MAX_TOTAL_UNCOMPRESSED = 2 * 1024 * MB
MAX_RATIO = 400
RATIO_CHECK_ABOVE = 10 * MB
MAX_DEX_BYTES = 80 * MB
MAX_TOTAL_DEX_BYTES = 250 * MB
MAX_MANIFEST_BYTES = 8 * MB
MAX_RESOURCES_BYTES = 50 * MB
MAX_CERT_BYTES = 1 * MB
MAX_CERTS = 20
MAX_STRINGS = 400_000          # across all DEX files together
MAX_STRING_LEN = 600
MAX_NAME_LEN = 512
SIG_MAGIC = b"APK Sig Block 42"


class ApkError(ValueError):
    """The file is not a usable APK (message is safe to show to the user)."""


@dataclass
class ApkContents:
    path: str
    entry_count: int
    dex_files: list[str]
    strings: list[str]
    certificates: dict[str, bytes]
    native_libs: list[str]
    embedded_payloads: list[str]
    has_signing_block: bool     # presence only, NOT a verified signature
    apk: Any = None
    manifest: Any = None
    notes: list[str] = field(default_factory=list)


def _load(path: str) -> bytes:
    """Reads the file once, so every later step sees exactly the same bytes."""
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ApkError("This is not a regular file.")
            data = handle.read(MAX_APK_BYTES + 1)
    except OSError:
        raise ApkError("The file could not be opened.") from None
    if len(data) > MAX_APK_BYTES:
        raise ApkError("This APK is too large.")
    return data


def _read(archive: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    """Decompresses one entry, never producing more than limit bytes."""
    if info.file_size > limit:
        raise ApkError("This APK has an oversized internal file and was rejected.")
    with archive.open(info) as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ApkError("This APK has an oversized internal file and was rejected.")
    return data


def _check_entries(infos: list[zipfile.ZipInfo]) -> None:
    if len(infos) > MAX_ENTRIES:
        raise ApkError("This APK has too many files and was rejected.")
    if sum(i.file_size for i in infos) > MAX_TOTAL_UNCOMPRESSED:
        raise ApkError("This APK expands to an unsafe size and was rejected.")
    seen = set()
    for i in infos:
        name = i.filename
        if name in seen:
            raise ApkError("This APK has duplicate file names and was rejected.")
        seen.add(name)
        if (len(name) > MAX_NAME_LEN or name.startswith("/") or "\\" in name
                or ".." in name.split("/") or not name.isprintable()):
            raise ApkError("This APK has unsafe file names and was rejected.")
        if i.flag_bits & 0x1:
            raise ApkError("This APK has entries marked encrypted. Treat it as suspicious.")
        if i.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise ApkError("This APK uses unusual compression. Treat it as suspicious.")
        if i.file_size > RATIO_CHECK_ABOVE and i.file_size > MAX_RATIO * max(i.compress_size, 1):
            raise ApkError("This APK looks like a zip bomb and was rejected.")


def read_dex_strings(blob: bytes, limit: int = MAX_STRINGS) -> list[str]:
    """Reads the string table of a DEX file. Skips bad entries."""
    if len(blob) < 0x70 or blob[:4] != b"dex\n":
        return []
    count, table = struct.unpack_from("<II", blob, 0x38)
    if table >= len(blob):
        return []
    count = min(count, limit, (len(blob) - table) // 4)
    strings = []
    for i in range(count):
        (offset,) = struct.unpack_from("<I", blob, table + 4 * i)
        for _ in range(5):                      # LEB128 prefix is at most 5 bytes
            if offset >= len(blob):
                break
            offset += 1
            if not blob[offset - 1] & 0x80:
                # bounded search: no scanning the whole file for each string
                end = blob.find(b"\x00", offset, offset + MAX_STRING_LEN + 1)
                if end != -1:
                    strings.append(blob[offset:end].decode("utf-8", "ignore"))
                break
    return strings


def _has_signing_block(data: bytes) -> bool:
    """Looks for the magic exactly where it belongs: just before the central directory."""
    eocd = data.rfind(b"PK\x05\x06", max(0, len(data) - 65_557))
    if eocd < 0 or eocd + 22 > len(data):
        return False
    (cd_offset,) = struct.unpack_from("<I", data, eocd + 16)
    return 16 <= cd_offset <= eocd and data[cd_offset - 16:cd_offset] == SIG_MAGIC


def extract_apk(path: str) -> ApkContents:
    """Returns the parsed contents. Raises ApkError for a bad or unsafe APK."""
    data = _load(path)
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            _check_entries(infos)
            by_name = {i.filename: i for i in infos}
            if "AndroidManifest.xml" not in by_name:
                raise ApkError("This file is not a valid APK (no AndroidManifest.xml).")

            # The manifest library decompresses these itself, so cap them first.
            _read(archive, by_name["AndroidManifest.xml"], MAX_MANIFEST_BYTES)
            if "resources.arsc" in by_name:
                _read(archive, by_name["resources.arsc"], MAX_RESOURCES_BYTES)

            dex_files = sorted(n for n in by_name
                               if n.startswith("classes") and n.endswith(".dex") and "/" not in n)
            strings: set[str] = set()
            notes: list[str] = []
            dex_bytes, string_budget = 0, MAX_STRINGS
            for name in dex_files:
                size = by_name[name].file_size
                if size > MAX_DEX_BYTES or dex_bytes + size > MAX_TOTAL_DEX_BYTES or string_budget <= 0:
                    notes.append(f"{name} was NOT scanned (size or string limit).")
                    continue
                dex_bytes += size
                found = read_dex_strings(_read(archive, by_name[name], MAX_DEX_BYTES), string_budget)
                string_budget -= len(found)
                strings.update(found)
            if string_budget <= 0:
                notes.append("String limit reached; results are incomplete.")

            cert_names = sorted(n for n in by_name if n.startswith("META-INF/")
                                and n.upper().endswith((".RSA", ".DSA", ".EC")))
            if len(cert_names) > MAX_CERTS:
                raise ApkError("This APK has too many certificate files.")
            certificates = {n: _read(archive, by_name[n], MAX_CERT_BYTES) for n in cert_names}
            native_libs = sorted(n for n in by_name if n.startswith("lib/") and n.endswith(".so"))

            # Check every entry: stopping early lets malware hide behind filler files.
            embedded = []
            for info in infos:
                name = info.filename
                if info.is_dir() or name in dex_files or (name.startswith("lib/") and name.endswith(".so")):
                    continue
                with archive.open(info) as handle:
                    magic = handle.read(4)
                if magic == b"dex\n":
                    embedded.append(f"{name} (DEX code)")
                elif magic == b"\x7fELF":
                    embedded.append(f"{name} (native executable)")
                elif magic == b"PK\x03\x04" and name.lower().endswith((".apk", ".jar", ".zip")):
                    embedded.append(f"{name} (nested archive, contents not scanned)")
    except ApkError:
        raise
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError, RuntimeError,
            NotImplementedError, ValueError, struct.error):
        raise ApkError("This APK is damaged or not a valid APK.") from None

    try:
        apk = APK(data, raw=True)
        manifest = apk.get_android_manifest_xml()
    except Exception:
        raise ApkError("Could not read the APK manifest. It may be damaged or obfuscated.") from None
    if manifest is None:
        raise ApkError("Could not read the APK manifest.")

    return ApkContents(
        path=path, entry_count=len(infos), dex_files=dex_files, strings=sorted(strings),
        certificates=certificates, native_libs=native_libs, embedded_payloads=embedded,
        has_signing_block=_has_signing_block(data), apk=apk, manifest=manifest, notes=notes,
    )


def _child(conn, func, path, memory_bytes, cpu_seconds):
    try:
        try:
            import resource          # Linux/macOS only
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
            resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
        except (ImportError, ValueError, OSError):
            pass
        conn.send((True, func(path)))
    except ApkError as error:
        conn.send((False, str(error)))
    except BaseException:
        conn.send((False, "Analysis failed."))


def run_isolated(func, path: str, timeout: int = 60, memory_bytes: int = 2048 * MB):
    """Runs func(path) in a limited child process.

    func must be a top-level function that calls extract_apk() and returns plain
    data (dict, list, str), because ApkContents cannot cross processes.
    """
    parent, child = multiprocessing.Pipe(duplex=False)
    process = multiprocessing.Process(target=_child, args=(child, func, path, memory_bytes, timeout))
    process.start()
    child.close()
    try:
        if not parent.poll(timeout):
            raise ApkError("Analysis took too long.")
        ok, value = parent.recv()
    except EOFError:
        raise ApkError("Analysis crashed or ran out of resources.") from None
    finally:
        if process.is_alive():
            process.join(1)
        if process.is_alive():
            process.kill()
        process.join()
    if not ok:
        raise ApkError(value)
    return value
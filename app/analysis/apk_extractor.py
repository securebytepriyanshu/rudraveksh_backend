"""Opens the APK once and hands every analyzer what it needs.

Safety: an APK is a zip, and zips can be bombs. We cap entry count, total size and the
compression ratio, and only ever read the few files we need (never extract to disk).
"""
import struct
import zipfile
from dataclasses import dataclass, field
from typing import Any

from pyaxmlparser import APK

MAX_ENTRIES = 30_000
MAX_TOTAL_UNCOMPRESSED = 2 * 1024**3  # 2 GB
MAX_DEX_BYTES = 80 * 1024 * 1024
MAX_RATIO = 400  # uncompressed / compressed
MAX_STRINGS = 400_000
MAX_STRING_LEN = 600


class ApkError(ValueError):
    """The file is not a usable APK (message is safe to show to the user)."""


@dataclass
class ApkContents:
    path: str
    entry_count: int
    dex_files: list[str]
    strings: list[str]  # every string found inside the DEX files
    certificates: dict[str, bytes]  # META-INF/*.RSA|DSA|EC
    native_libs: list[str]
    embedded_payloads: list[str]  # DEX/ELF/APK hidden inside assets (dropper sign)
    has_signing_block: bool  # APK Signature Scheme v2+
    apk: Any = None  # pyaxmlparser object
    manifest: Any = None  # lxml root element of AndroidManifest.xml
    notes: list[str] = field(default_factory=list)


def read_dex_strings(blob: bytes) -> list[str]:
    """Reads the string table of a DEX file (class names, method names, text constants)."""
    if blob[:4] != b"dex\n" or len(blob) < 0x70:
        return []
    count, table_offset = struct.unpack_from("<II", blob, 0x38)
    strings: list[str] = []
    try:
        for i in range(min(count, MAX_STRINGS)):
            (offset,) = struct.unpack_from("<I", blob, table_offset + 4 * i)
            while blob[offset] & 0x80:  # skip the LEB128 length prefix
                offset += 1
            offset += 1
            end = blob.index(b"\x00", offset)
            if end - offset <= MAX_STRING_LEN:
                strings.append(blob[offset:end].decode("utf-8", "ignore"))
    except (IndexError, ValueError, struct.error):
        pass  # damaged or tricked DEX: keep what we have
    return strings


def extract_apk(path: str) -> ApkContents:
    """Returns the parsed contents. Raises ApkError if this is not a real, safe APK."""
    if not zipfile.is_zipfile(path):
        raise ApkError("This file is not a valid APK.")

    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ENTRIES:
                raise ApkError("This APK has too many files and was rejected.")
            if sum(i.file_size for i in infos) > MAX_TOTAL_UNCOMPRESSED:
                raise ApkError("This APK expands to an unsafe size and was rejected.")
            if any(i.file_size > 50_000_000 and i.file_size / max(i.compress_size, 1) > MAX_RATIO for i in infos):
                raise ApkError("This APK looks like a zip bomb and was rejected.")

            names = {i.filename for i in infos}
            if "AndroidManifest.xml" not in names:
                raise ApkError("This file is not a valid APK (no AndroidManifest.xml).")

            dex_files = sorted(n for n in names if n.startswith("classes") and n.endswith(".dex") and "/" not in n)
            strings: set[str] = set()
            notes: list[str] = []
            for name in dex_files:
                if archive.getinfo(name).file_size > MAX_DEX_BYTES:
                    notes.append(f"{name} is very large and was skipped.")
                    continue
                strings.update(read_dex_strings(archive.read(name)))

            certificates = {
                n: archive.read(n)
                for n in names
                if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))
            }
            native_libs = sorted(n for n in names if n.startswith("lib/") and n.endswith(".so"))

            embedded = []
            hidden_candidates = [i for i in infos if i.filename.startswith(("assets/", "res/raw/")) and not i.is_dir()]
            for info in hidden_candidates[:400]:
                with archive.open(info) as handle:
                    magic = handle.read(4)
                lower = info.filename.lower()
                if magic == b"dex\n":
                    embedded.append(f"{info.filename} (DEX code)")
                elif magic == b"\x7fELF":
                    embedded.append(f"{info.filename} (native executable)")
                elif magic == b"PK\x03\x04" and lower.endswith((".apk", ".jar")):
                    embedded.append(f"{info.filename} (nested APK/JAR)")
    except zipfile.BadZipFile as error:
        raise ApkError("This APK is damaged.") from error

    with open(path, "rb") as handle:  # the v2+ signing block sits just before the zip directory
        handle.seek(0, 2)
        handle.seek(max(0, handle.tell() - 2 * 1024 * 1024))
        has_signing_block = b"APK Sig Block 42" in handle.read()

    try:
        apk = APK(path)
        manifest = apk.get_android_manifest_xml()
    except Exception as error:
        raise ApkError("Could not read the APK manifest. The file may be damaged or obfuscated.") from error

    return ApkContents(
        path=path, entry_count=len(infos), dex_files=dex_files, strings=sorted(strings),
        certificates=certificates, native_libs=native_libs, embedded_payloads=embedded,
        has_signing_block=has_signing_block, apk=apk, manifest=manifest, notes=notes,
    )
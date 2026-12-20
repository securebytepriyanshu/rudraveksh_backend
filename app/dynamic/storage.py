"""APK storage inside MongoDB (survives redeploys, and the VM worker can download it over HTTPS)."""
import re
from pathlib import Path

from bson import Binary
from pymongo.errors import DuplicateKeyError

from app.database import get_db

_HEX64 = re.compile(r"^[a-f0-9]{64}$")
CHUNK = 8 * 1024 * 1024  # stays far below MongoDB's 16 MB document limit
_indexed = False


def _check(sha256: str) -> str:
    sha256 = sha256.lower()
    if not _HEX64.match(sha256):
        raise ValueError("invalid sha256")
    return sha256


async def apk_exists(sha256: str) -> bool:
    doc = await get_db()["apk_chunks"].find_one({"sha256": _check(sha256), "n": 0}, projection={"_id": 1})
    return doc is not None


async def store_apk(path: str | Path, sha256: str) -> None:
    global _indexed
    sha256 = _check(sha256)
    col = get_db()["apk_chunks"]
    if not _indexed:
        await col.create_index([("sha256", 1), ("n", 1)], unique=True)
        _indexed = True
    if await apk_exists(sha256):
        return
    try:
        with open(path, "rb") as handle:
            n = 0
            while chunk := handle.read(CHUNK):
                await col.insert_one({"sha256": sha256, "n": n, "data": Binary(chunk)})
                n += 1
    except DuplicateKeyError:
        pass  # two uploads of the same file at once: first one wins


async def stream_apk(sha256: str):
    cursor = get_db()["apk_chunks"].find({"sha256": _check(sha256)}).sort("n", 1)
    async for doc in cursor:
        yield bytes(doc["data"])

"""Receives the uploaded APK safely: streams it to a temp file, checks size and type, computes hashes."""
import hashlib
import os
import tempfile
from dataclasses import dataclass

from fastapi import HTTPException, UploadFile

from app.config import MAX_APK_BYTES


@dataclass
class SavedUpload:
    path: str
    file_name: str
    size: int
    sha256: str
    sha1: str
    md5: str


async def save_upload(file: UploadFile) -> SavedUpload:
    """Writes the upload to a temp file. The caller MUST call delete_upload() when done."""
    file_name = (file.filename or "upload.apk")[:200]
    if not file_name.lower().endswith(".apk"):
        raise HTTPException(400, "Please upload a .apk file.")

    sha256, sha1, md5 = hashlib.sha256(), hashlib.sha1(), hashlib.md5()  # noqa: S324 (fingerprints, not security)
    size = 0
    tmp = tempfile.NamedTemporaryFile(suffix=".apk", delete=False)
    try:
        with tmp:
            while chunk := await file.read(1024 * 1024):
                if size == 0 and not chunk.startswith(b"PK"):  # every APK is a zip, and zips start with "PK"
                    raise HTTPException(400, "This file is not a valid APK.")
                size += len(chunk)
                if size > MAX_APK_BYTES:
                    raise HTTPException(413, "File is larger than 100 MB.")
                for digest in (sha256, sha1, md5):
                    digest.update(chunk)
                tmp.write(chunk)
        if size == 0:
            raise HTTPException(400, "The file is empty.")
    except BaseException:
        delete_upload(tmp.name)
        raise

    return SavedUpload(tmp.name, file_name, size, sha256.hexdigest(), sha1.hexdigest(), md5.hexdigest())


def delete_upload(path: str) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
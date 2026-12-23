"""Ek hi password hash (scrypt). Purane bcrypt hash bhi chalte hain."""
import hashlib, hmac, os
import bcrypt


def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    return f"scrypt${salt.hex()}${_scrypt(password, salt).hex()}"


def verify_password(password: str, stored: str | None) -> bool:
    if not stored:
        return False
    try:
        if stored.startswith("scrypt$"):
            _, salt, digest = stored.split("$")
            return hmac.compare_digest(_scrypt(password, bytes.fromhex(salt)), bytes.fromhex(digest))
        return bcrypt.checkpw(password.encode(), stored.encode())
    except ValueError:
        return False
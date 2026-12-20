import hashlib
import hmac
import secrets

from app.config import OTP_LENGTH, SECRET_KEY


def generate_otp() -> str:
    """Random numeric OTP code, e.g. '042913'."""
    return str(secrets.randbelow(10**OTP_LENGTH)).zfill(OTP_LENGTH)


def hash_otp(otp: str) -> str:
    return hmac.new(SECRET_KEY.encode(), otp.encode(), hashlib.sha256).hexdigest()


def otp_matches(otp: str, otp_hash: str) -> bool:
    return hmac.compare_digest(hash_otp(otp), otp_hash)
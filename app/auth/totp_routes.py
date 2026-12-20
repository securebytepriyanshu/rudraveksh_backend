"""Login with an authenticator app (Google Authenticator, Authy, Microsoft Authenticator...). No emails needed.
  POST /auth/totp/signup    username + email + password  -> returns the QR / secret to add to the app
  POST /auth/totp/confirm   email + first 6-digit code   -> account active, returns session + 8 recovery codes
  POST /auth/totp/login     username/email + password + 6-digit code (or a recovery code)
"""
import base64
import hashlib
import hmac
import os
import re
import secrets
import time
from datetime import timedelta

import pyotp
from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, HTTPException
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field

from app.config import SECRET_KEY
from app.database import utcnow

from .session_utils import auth_response, users

router = APIRouter(prefix="/auth/totp", tags=["auth-totp"])

ISSUER = "RUDRAVEKSH"
MAX_FAILS = 5
LOCK_FOR = timedelta(minutes=15)
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_USERNAME = re.compile(r"^[A-Za-z0-9_]{3,30}$")
_key = SECRET_KEY if isinstance(SECRET_KEY, bytes) else str(SECRET_KEY).encode()
_fernet = Fernet(base64.urlsafe_b64encode(hashlib.sha256(_key).digest()))   # encrypts TOTP secrets in MongoDB


# ───────── password hashing (stdlib scrypt, no extra dependency) ─────────
def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str | None) -> bool:
    try:
        scheme, salt_hex, digest_hex = (stored or "").split("$")
        if scheme != "scrypt":
            return False
        digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=2 ** 14, r=8, p=1, dklen=32)
        return hmac.compare_digest(digest.hex(), digest_hex)
    except ValueError:
        return False


# ───────── TOTP helpers ─────────
def _encrypt(secret: str) -> str:
    return _fernet.encrypt(secret.encode()).decode()


def _decrypt(token: str | None) -> str | None:
    try:
        return _fernet.decrypt(token.encode()).decode() if token else None
    except InvalidToken:
        return None


def _match_step(secret: str, code: str) -> int | None:
    """Returns the 30-second step the code belongs to (accepts +-1 step for clock drift)."""
    totp, now = pyotp.TOTP(secret), int(time.time())
    for offset in (0, -1, 1):
        moment = now + offset * 30
        if hmac.compare_digest(totp.at(moment), code):
            return moment // 30
    return None


def _new_recovery_codes(count: int = 8) -> list[str]:
    return [f"{secrets.token_hex(3)}-{secrets.token_hex(3)}" for _ in range(count)]


def _hash_recovery(code: str) -> str:
    return hashlib.sha256(code.strip().lower().encode()).hexdigest()


async def _register_failure(doc: dict) -> None:
    fails = int(doc.get("failed_logins") or 0) + 1
    fields = {"failed_logins": fails}
    if fails >= MAX_FAILS:
        fields = {"failed_logins": 0, "locked_until": utcnow() + LOCK_FOR}
    await users().update_one({"_id": doc["_id"]}, {"$set": fields})


def _check_lock(doc: dict) -> None:
    until = doc.get("locked_until")
    if until and until > utcnow():
        minutes = int((until - utcnow()).total_seconds() // 60) + 1
        raise HTTPException(429, f"Too many wrong attempts. Try again in {minutes} minute(s).")


# ───────── request bodies ─────────
class SignupIn(BaseModel):
    username: str
    email: str
    password: str = Field(min_length=8, max_length=128)


class ConfirmIn(BaseModel):
    email: str
    code: str


class LoginIn(BaseModel):
    identifier: str
    password: str
    code: str


# ───────── endpoints ─────────
@router.post("/signup", status_code=201)
async def signup(body: SignupIn):
    email, username = body.email.strip().lower(), body.username.strip()
    if not _EMAIL.match(email):
        raise HTTPException(400, "Enter a valid email address.")
    if not _USERNAME.match(username):
        raise HTTPException(400, "Username must be 3-30 characters: letters, numbers or underscore.")

    col = users()
    matches = {}
    for found in (await col.find_one({"email": email}), await col.find_one({"username_lower": username.lower()})):
        if found:
            matches[str(found["_id"])] = found
    if any(d.get("totp_confirmed") is not False for d in matches.values()):
        raise HTTPException(409, "This email or username is already registered.")
    for d in matches.values():                         # earlier unfinished sign-ups can simply be replaced
        await col.delete_one({"_id": d["_id"]})

    secret = pyotp.random_base32()
    await col.insert_one({
        "username": username, "username_lower": username.lower(), "email": email,
        "password_hash": await run_in_threadpool(hash_password, body.password),
        "auth_provider": "password", "email_verified": False, "is_verified": False,
        "totp_secret_enc": _encrypt(secret), "totp_confirmed": False, "totp_last_step": 0,
        "recovery_codes": [], "failed_logins": 0, "locked_until": None, "created_at": utcnow(),
    })
    return {"email": email, "secret": secret,
            "otpauth_uri": pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=ISSUER)}


@router.post("/confirm")
async def confirm(body: ConfirmIn):
    col = users()
    doc = await col.find_one({"email": body.email.strip().lower(), "totp_confirmed": False})
    if not doc:
        raise HTTPException(400, "Sign-up not found or already completed. Start again.")
    _check_lock(doc)
    secret = _decrypt(doc.get("totp_secret_enc"))
    step = _match_step(secret, body.code.strip().replace(" ", "")) if secret else None
    if step is None:
        await _register_failure(doc)
        raise HTTPException(400, "That code is wrong. Check the code shown in your authenticator app.")

    codes = _new_recovery_codes()
    await col.update_one({"_id": doc["_id"]}, {"$set": {
        "totp_confirmed": True, "is_verified": True, "totp_last_step": step, "failed_logins": 0,
        "recovery_codes": [_hash_recovery(c) for c in codes]}})
    response = auth_response(doc)
    response["recovery_codes"] = codes      # shown only once
    return response


@router.post("/login")
async def login(body: LoginIn):
    generic = HTTPException(401, "Invalid username, password or code.")
    ident = body.identifier.strip().lower()
    col = users()
    doc = await col.find_one({"email": ident}) or await col.find_one({"username_lower": ident})
    if not doc or doc.get("totp_confirmed") is not True:
        raise generic
    _check_lock(doc)

    secret = _decrypt(doc.get("totp_secret_enc"))
    if not await run_in_threadpool(verify_password, body.password, doc.get("password_hash")) or not secret:
        await _register_failure(doc)
        raise generic

    code = body.code.strip().replace(" ", "")
    update: dict = {"$set": {"failed_logins": 0, "locked_until": None}}
    if re.fullmatch(r"\d{6}", code):
        step = _match_step(secret, code)
        if step is None or step <= int(doc.get("totp_last_step") or 0):   # wrong, or the same code used twice
            await _register_failure(doc)
            raise generic
        update["$set"]["totp_last_step"] = step
    else:                                               # one-time recovery code
        hashed = _hash_recovery(code)
        if hashed not in (doc.get("recovery_codes") or []):
            await _register_failure(doc)
            raise generic
        update["$pull"] = {"recovery_codes": hashed}
    await col.update_one({"_id": doc["_id"]}, update)
    return auth_response(doc)

import base64
import hashlib
import hmac
import re
import secrets
import time

import pyotp
from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, HTTPException
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field

from app.auth.auth import check_lock, register_failure
from app.auth.password import hash_password, verify_password
from app.config import SECRET_KEY
from app.database import utcnow

from .session_utils import auth_response, users

router = APIRouter(prefix="/auth/totp", tags=["auth-totp"])

ISSUER = "RUDRAVEKSH"
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_USERNAME = re.compile(r"^[A-Za-z0-9_]{3,30}$")
_key = SECRET_KEY if isinstance(SECRET_KEY, bytes) else str(SECRET_KEY).encode()
_fernet = Fernet(base64.urlsafe_b64encode(hashlib.sha256(_key).digest()))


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


def _decrypt(token: str | None) -> str | None:
    try:
        return _fernet.decrypt(token.encode()).decode() if token else None
    except InvalidToken:
        return None


def _match_step(secret: str, code: str) -> int | None:
    totp, now = pyotp.TOTP(secret), int(time.time())
    for offset in (0, -1, 1):
        moment = now + offset * 30
        if hmac.compare_digest(totp.at(moment).encode(), code.encode()):
            return moment // 30
    return None


def _hash_recovery(code: str) -> str:
    return hashlib.sha256(code.strip().lower().encode()).hexdigest()


@router.post("/signup", status_code=201)
async def signup(body: SignupIn):
    email, username = body.email.strip().lower(), body.username.strip()
    if not _EMAIL.match(email):
        raise HTTPException(400, "Enter a valid email address.")
    if not _USERNAME.match(username):
        raise HTTPException(400, "Username must be 3-30 characters: letters, numbers or underscore.")
    col = users()
    found = [await col.find_one({"email": email}), await col.find_one({"username_lower": username.lower()})]
    found = [d for d in found if d]
    if any(d.get("totp_confirmed") is not False for d in found):
        raise HTTPException(409, "This email or username is already registered.")
    for d in found:
        await col.delete_one({"_id": d["_id"]})

    secret = pyotp.random_base32()
    await col.insert_one({
        "username": username, "username_lower": username.lower(), "email": email,
        "password_hash": await run_in_threadpool(hash_password, body.password),
        "auth_provider": "password", "email_verified": False, "is_verified": False,
        "totp_secret_enc": _fernet.encrypt(secret.encode()).decode(), "totp_confirmed": False,
        "totp_last_step": 0, "recovery_codes": [], "failed_logins": 0, "locked_until": None,
        "created_at": utcnow()})
    return {"email": email, "secret": secret,
            "otpauth_uri": pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=ISSUER)}


@router.post("/confirm")
async def confirm(body: ConfirmIn):
    col = users()
    doc = await col.find_one({"email": body.email.strip().lower(), "totp_confirmed": False})
    if not doc:
        raise HTTPException(400, "Sign-up not found or already completed. Start again.")
    check_lock(doc)
    secret = _decrypt(doc.get("totp_secret_enc"))
    step = _match_step(secret, body.code.replace(" ", "")) if secret else None
    if step is None:
        await register_failure(col, doc)
        raise HTTPException(400, "That code is wrong.")
    codes = [f"{secrets.token_hex(3)}-{secrets.token_hex(3)}" for _ in range(8)]
    await col.update_one({"_id": doc["_id"]}, {"$set": {
        "totp_confirmed": True, "is_verified": True, "totp_last_step": step, "failed_logins": 0,
        "recovery_codes": [_hash_recovery(c) for c in codes]}})
    return {**auth_response(doc), "recovery_codes": codes}


@router.post("/login")
async def login(body: LoginIn):
    generic = HTTPException(401, "Invalid username, password or code.")
    ident = body.identifier.strip().lower()
    col = users()
    doc = await col.find_one({"$or": [{"email": ident}, {"username_lower": ident}]})
    if not doc or doc.get("totp_confirmed") is not True:
        raise generic
    check_lock(doc)
    secret = _decrypt(doc.get("totp_secret_enc"))
    if not secret or not await run_in_threadpool(verify_password, body.password, doc.get("password_hash")):
        await register_failure(col, doc)
        raise generic

    code = body.code.strip().replace(" ", "")
    match, change = {"_id": doc["_id"]}, {"$set": {"failed_logins": 0, "locked_until": None}}
    if re.fullmatch(r"\d{6}", code):
        step = _match_step(secret, code)
        if step is None:
            await register_failure(col, doc)
            raise generic
        match["totp_last_step"] = {"$lt": step}      # same code dobara nahi
        change["$set"]["totp_last_step"] = step
    else:
        match["recovery_codes"] = _hash_recovery(code)
        change["$pull"] = {"recovery_codes": _hash_recovery(code)}
    if (await col.update_one(match, change)).matched_count == 0:
        await register_failure(col, doc)
        raise generic
    return auth_response(doc)
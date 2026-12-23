from datetime import timedelta

from bson import ObjectId
from fastapi import BackgroundTasks, Depends, HTTPException
from fastapi.concurrency import run_in_threadpool
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pymongo import ReturnDocument
from pymongo.asynchronous.collection import AsyncCollection

from app.auth.jwt_handler import create_access_token, read_access_token
from app.auth.otp import generate_otp, hash_otp
from app.auth.password import hash_password, verify_password
from app.auth.register import AuthOut, UserOut
from app.config import OTP_RESEND_SECONDS, OTP_VALID_MINUTES
from app.database import get_users, utcnow

bearer = HTTPBearer()
MAX_FAILS = 5
LOCK_FOR = timedelta(minutes=15)
_DUMMY = hash_password("dummy-password")   # user na ho tab bhi utna hi time lage


def user_out(user: dict) -> UserOut:
    return UserOut(id=str(user["_id"]), username=user["username"], email=user["email"])


def auth_response(user: dict) -> AuthOut:
    return AuthOut(access_token=create_access_token(str(user["_id"])), user=user_out(user))


def check_lock(user: dict) -> None:
    until = user.get("locked_until")
    if until and until > utcnow():
        minutes = int((until - utcnow()).total_seconds() // 60) + 1
        raise HTTPException(429, f"Too many wrong attempts. Try again in {minutes} minute(s).")


async def register_failure(users: AsyncCollection, user: dict) -> None:
    new = await users.find_one_and_update(
        {"_id": user["_id"]}, {"$inc": {"failed_logins": 1}}, return_document=ReturnDocument.AFTER)
    if new and new["failed_logins"] >= MAX_FAILS:
        await users.update_one({"_id": user["_id"]},
                               {"$set": {"failed_logins": 0, "locked_until": utcnow() + LOCK_FOR}})


async def password_login(users: AsyncCollection, identifier: str, password: str) -> dict:
    """/auth/login aur /qr/login dono yahi use karte hain."""
    ident = identifier.strip().lower()
    # 1. user dhundo   2. lock dekho   3. password   4. 2FA wale ko yahan se mat aane do
    user = await users.find_one({"$or": [{"email": ident}, {"username_lower": ident}]})
    if user:
        check_lock(user)
    stored = (user or {}).get("password_hash")
    ok = await run_in_threadpool(verify_password, password, stored or _DUMMY)
    if not user or not stored or not ok:
        if user:
            await register_failure(users, user)
        raise HTTPException(401, "Invalid email/username or password.")
    if user.get("totp_secret_enc") and user.get("totp_confirmed"):
        raise HTTPException(403, detail={"code": "TOTP_REQUIRED", "message": "Use your authenticator code."})
    await users.update_one({"_id": user["_id"]}, {"$set": {"failed_logins": 0, "locked_until": None}})
    return user


async def issue_otp(users: AsyncCollection, user: dict, tasks: BackgroundTasks) -> None:
    now = utcnow()
    last = user.get("otp_sent_at")
    if last:
        wait = OTP_RESEND_SECONDS - int((now - last).total_seconds())
        if wait > 0:
            raise HTTPException(429, f"Please wait {wait}s before requesting a new code.")
    otp = generate_otp()
    await users.update_one({"_id": user["_id"]}, {"$set": {
        "otp_hash": hash_otp(otp), "otp_expires_at": now + timedelta(minutes=OTP_VALID_MINUTES),
        "otp_sent_at": now, "otp_attempts": 0}})
    # NOTE: aapke paste kiye code mein email bhejne wali line nahi thi, yahan tasks.add_task(...) lagayein


async def get_current_user(creds: HTTPAuthorizationCredentials = Depends(bearer),
                           users: AsyncCollection = Depends(get_users)) -> dict:
    uid = read_access_token(creds.credentials)
    user = await users.find_one({"_id": ObjectId(uid)}) if uid and ObjectId.is_valid(uid) else None
    if not user or not user.get("is_verified"):
        raise HTTPException(401, "Invalid or expired session. Please log in again.")
    return user
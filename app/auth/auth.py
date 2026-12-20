from datetime import timedelta

from bson import ObjectId
from fastapi import BackgroundTasks, Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pymongo.asynchronous.collection import AsyncCollection

from app.auth.email_service import send_otp_email
from app.auth.jwt_handler import create_access_token, read_access_token
from app.auth.otp import generate_otp, hash_otp
from app.auth.register import AuthOut, UserOut
from app.config import OTP_RESEND_SECONDS, OTP_VALID_MINUTES
from app.database import get_users, utcnow

bearer = HTTPBearer()


def user_out(user: dict) -> UserOut:
    return UserOut(
        id=str(user["_id"]),
        username=user["username"],
        email=user["email"],
    )


def auth_response(user: dict) -> AuthOut:
    return AuthOut(
        access_token=create_access_token(str(user["_id"])),
        user=user_out(user),
    )


async def issue_otp(users: AsyncCollection, user: dict, tasks: BackgroundTasks) -> None:
    """Generate a new OTP, store its hash with expiry/rate-limit fields, and queue email."""
    now = utcnow()
    last_sent = user.get("otp_sent_at")
    if last_sent:
        wait = OTP_RESEND_SECONDS - int((now - last_sent).total_seconds())
        if wait > 0:
            raise HTTPException(
                status_code=429,
                detail=f"Please wait {wait}s before requesting a new code.",
            )

    otp = generate_otp()
    await users.update_one(
        {"_id": user["_id"]},
        {
            "$set": {
                "otp_hash": hash_otp(otp),
                "otp_expires_at": now + timedelta(minutes=OTP_VALID_MINUTES),
                "otp_sent_at": now,
                "otp_attempts": 0,
            }
        },
    )
    tasks.add_task(send_otp_email, user["email"], otp)


async def get_current_user(
    creds: HTTPAuthorizationCredentials = Depends(bearer),
    users: AsyncCollection = Depends(get_users),
) -> dict:
    """Validate Bearer JWT token and return the verified user record."""
    user_id = read_access_token(creds.credentials)
    user = (
        await users.find_one({"_id": ObjectId(user_id)})
        if user_id and ObjectId.is_valid(user_id)
        else None
    )
    if not user or not user.get("is_verified"):
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session. Please log in again.",
        )
    return user
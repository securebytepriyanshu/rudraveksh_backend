from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from fastapi.concurrency import run_in_threadpool
from pymongo.asynchronous.collection import AsyncCollection
from pymongo.errors import DuplicateKeyError

from app.auth.auth import auth_response, get_current_user, issue_otp, password_login, user_out
from app.auth.otp import otp_matches
from app.auth.password import hash_password
from app.auth.register import AuthOut, LoginIn, RegisterIn, ResendOtpIn, UserOut, VerifyOtpIn
from app.config import OTP_MAX_ATTEMPTS
from app.database import get_users, utcnow

router = APIRouter(prefix="/auth", tags=["auth"])


async def pending_account(users: AsyncCollection, body: RegisterIn):
    """Email/username free hai? Adhura account ho to wahi return."""
    by_email = await users.find_one({"email": body.email.lower()})
    by_name = await users.find_one({"username_lower": body.username.lower()})
    if by_email and by_email.get("is_verified"):
        raise HTTPException(409, "An account with this email already exists. Please log in.")
    if by_name and (not by_email or by_name["_id"] != by_email["_id"]):
        raise HTTPException(409, "That username is taken.")
    return by_email


def new_account(body: RegisterIn, password_hash: str | None) -> dict:
    return {"username": body.username, "username_lower": body.username.lower(),
            "email": body.email.lower(), "password_hash": password_hash, "is_verified": False,
            "otp_hash": None, "otp_expires_at": None, "otp_sent_at": None, "otp_attempts": 0,
            "created_at": utcnow()}


@router.post("/register", status_code=201)
async def register(body: RegisterIn, tasks: BackgroundTasks, users: AsyncCollection = Depends(get_users)):
    user = await pending_account(users, body)
    hashed = await run_in_threadpool(hash_password, body.password)
    try:
        if user:
            await issue_otp(users, user, tasks)
            await users.update_one({"_id": user["_id"]}, {
                "$set": {"username": body.username, "username_lower": body.username.lower(),
                         "password_hash": hashed},
                "$unset": {"totp_secret_enc": "", "totp_confirmed": ""}})
        else:
            user = new_account(body, hashed)
            user["_id"] = (await users.insert_one(user)).inserted_id
            await issue_otp(users, user, tasks)
    except DuplicateKeyError:
        raise HTTPException(409, "Email or username is already taken.")
    return {"message": "Verification code sent.", "email": body.email.lower()}


@router.post("/verify-otp", response_model=AuthOut)
async def verify_otp(body: VerifyOtpIn, users: AsyncCollection = Depends(get_users)):
    email = body.email.lower()
    # pehle attempt gino (atomic), phir code check karo
    user = await users.find_one_and_update(
        {"email": email, "otp_hash": {"$ne": None}, "otp_attempts": {"$lt": OTP_MAX_ATTEMPTS}},
        {"$inc": {"otp_attempts": 1}})
    if not user or not user.get("otp_hash"):
        raise HTTPException(400, "No valid code. Please request a new one.")
    if user["otp_expires_at"] < utcnow() or not otp_matches(body.otp, user["otp_hash"]):
        raise HTTPException(400, "Incorrect or expired code.")
    await users.update_one({"_id": user["_id"]}, {"$set": {
        "is_verified": True, "otp_hash": None, "otp_expires_at": None, "otp_sent_at": None, "otp_attempts": 0}})
    return auth_response(user)


@router.post("/resend-otp")
async def resend_otp(body: ResendOtpIn, tasks: BackgroundTasks, users: AsyncCollection = Depends(get_users)):
    user = await users.find_one({"email": body.email.lower()})
    if user and not user.get("is_verified"):
        try:
            await issue_otp(users, user, tasks)
        except HTTPException:
            pass
    return {"message": "If this email is waiting for verification, a new code has been sent."}


@router.post("/login", response_model=AuthOut)
async def login(body: LoginIn, tasks: BackgroundTasks, users: AsyncCollection = Depends(get_users)):
    user = await password_login(users, body.identifier, body.password)
    if not user.get("is_verified"):
        try:
            await issue_otp(users, user, tasks)
        except HTTPException:
            pass
        raise HTTPException(403, detail={"code": "EMAIL_NOT_VERIFIED", "email": user["email"],
                                         "message": "Please verify your email first."})
    return auth_response(user)


@router.get("/me", response_model=UserOut)
async def me(user: dict = Depends(get_current_user)):
    return user_out(user)
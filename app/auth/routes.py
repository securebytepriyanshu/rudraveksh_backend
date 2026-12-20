"""Auth routes:
  POST /auth/register     create account and email an OTP
  POST /auth/verify-otp   confirm the OTP and log in
  POST /auth/resend-otp   send a fresh OTP
  POST /auth/login        email-or-username + password
  GET  /auth/me           current user (needs Bearer token)
"""
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pymongo.asynchronous.collection import AsyncCollection
from pymongo.errors import DuplicateKeyError

from app.auth.auth import auth_response, get_current_user, issue_otp, user_out
from app.auth.otp import otp_matches
from app.auth.password import hash_password, verify_password
from app.auth.register import AuthOut, LoginIn, RegisterIn, ResendOtpIn, UserOut, VerifyOtpIn
from app.config import OTP_MAX_ATTEMPTS
from app.database import get_users, utcnow

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", status_code=201)
async def register(
    body: RegisterIn,
    tasks: BackgroundTasks,
    users: AsyncCollection = Depends(get_users),
):
    email = body.email.lower()
    username_lower = body.username.lower()

    by_email = await users.find_one({"email": email})
    by_username = await users.find_one({"username_lower": username_lower})

    if by_email and by_email["is_verified"]:
        raise HTTPException(409, "An account with this email already exists. Please log in.")
    if by_username and (not by_email or by_username["_id"] != by_email["_id"]):
        raise HTTPException(409, "That username is taken.")

    try:
        if by_email:
            await issue_otp(users, by_email, tasks)
            await users.update_one(
                {"_id": by_email["_id"]},
                {
                    "$set": {
                        "username": body.username,
                        "username_lower": username_lower,
                        "password_hash": hash_password(body.password),
                    }
                },
            )
        else:
            new_user = {
                "username": body.username,
                "username_lower": username_lower,
                "email": email,
                "password_hash": hash_password(body.password),
                "is_verified": False,
                "otp_hash": None,
                "otp_expires_at": None,
                "otp_sent_at": None,
                "otp_attempts": 0,
                "created_at": utcnow(),
            }
            new_user["_id"] = (await users.insert_one(new_user)).inserted_id
            await issue_otp(users, new_user, tasks)
    except DuplicateKeyError:
        raise HTTPException(409, "Email or username is already taken.")

    return {"message": "Verification code sent.", "email": email}


@router.post("/verify-otp", response_model=AuthOut)
async def verify_otp(body: VerifyOtpIn, users: AsyncCollection = Depends(get_users)):
    user = await users.find_one({"email": body.email.lower()})
    if not user or not user.get("otp_hash") or not user.get("otp_expires_at"):
        raise HTTPException(400, "No pending verification. Please register again.")
    if user["otp_attempts"] >= OTP_MAX_ATTEMPTS:
        raise HTTPException(429, "Too many wrong attempts. Please request a new code.")
    if user["otp_expires_at"] < utcnow():
        raise HTTPException(400, "This code has expired. Please request a new one.")

    if not otp_matches(body.otp, user["otp_hash"]):
        await users.update_one({"_id": user["_id"]}, {"$inc": {"otp_attempts": 1}})
        left = OTP_MAX_ATTEMPTS - user["otp_attempts"] - 1
        raise HTTPException(400, f"Incorrect code. {left} attempt(s) left.")

    await users.update_one(
        {"_id": user["_id"]},
        {"$set": {"is_verified": True, "otp_hash": None, "otp_expires_at": None, "otp_sent_at": None, "otp_attempts": 0}},
    )
    return auth_response(user)


@router.post("/resend-otp")
async def resend_otp(
    body: ResendOtpIn,
    tasks: BackgroundTasks,
    users: AsyncCollection = Depends(get_users),
):
    user = await users.find_one({"email": body.email.lower()})
    if user and not user["is_verified"]:
        await issue_otp(users, user, tasks)
    return {"message": "If this email is waiting for verification, a new code has been sent."}


@router.post("/login", response_model=AuthOut)
async def login(
    body: LoginIn,
    tasks: BackgroundTasks,
    users: AsyncCollection = Depends(get_users),
):
    ident = body.identifier.strip().lower()
    user = await users.find_one({"$or": [{"email": ident}, {"username_lower": ident}]})

    if not user or not verify_password(body.password, user["password_hash"]):
        raise HTTPException(401, "Invalid email/username or password.")

    if not user["is_verified"]:
        try:
            await issue_otp(users, user, tasks)
        except HTTPException:
            pass
        raise HTTPException(
            403,
            detail={
                "code": "EMAIL_NOT_VERIFIED",
                "email": user["email"],
                "message": "Please verify your email first. We sent you a code.",
            },
        )
    return auth_response(user)


@router.get("/me", response_model=UserOut)
async def me(user: dict = Depends(get_current_user)):
    return user_out(user)



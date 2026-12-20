import os

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException
from google.auth.transport import requests as g_requests
from google.oauth2 import id_token as google_id_token
from pydantic import BaseModel
from pymongo.asynchronous.collection import AsyncCollection
from pymongo.errors import DuplicateKeyError
from starlette.concurrency import run_in_threadpool

from app.auth import qr_service as svc
from app.auth.auth import auth_response
from app.auth.password import hash_password, verify_password
from app.auth.register import AuthOut, LoginIn, RegisterIn
from app.database import get_users, utcnow

router = APIRouter(prefix="/qr", tags=["qr-auth"])
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "")


class ScanReq(BaseModel):
    token: str
    id_token: str


class ConfirmReq(BaseModel):
    session_id: str
    otp: str


@router.post("/register", status_code=201)
async def qr_register(body: RegisterIn, users: AsyncCollection = Depends(get_users)):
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
            await users.update_one(
                {"_id": by_email["_id"]},
                {"$set": {
                    "username": body.username,
                    "username_lower": username_lower,
                    "password_hash": hash_password(body.password),
                }},
            )
            user_id = by_email["_id"]
        else:
            doc = {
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
            user_id = (await users.insert_one(doc)).inserted_id
    except DuplicateKeyError:
        raise HTTPException(409, "Email or username is already taken.")

    return svc.create_session(email, "register", str(user_id))


@router.post("/login")
async def qr_login(body: LoginIn, users: AsyncCollection = Depends(get_users)):
    ident = body.identifier.strip().lower()
    user = await users.find_one({"$or": [{"email": ident}, {"username_lower": ident}]})
    if not user or not verify_password(body.password, user["password_hash"]):
        raise HTTPException(401, "Invalid email/username or password.")
    return svc.create_session(user["email"], "login", str(user["_id"]))


@router.post("/scan")  # phone yeh call karta hai
async def scan(req: ScanReq):
    s = svc.get_by_token(req.token)
    if not s or s["status"] != "pending":
        raise HTTPException(400, "QR invalid ya expire ho gaya")
    try:
        info = await run_in_threadpool(
            google_id_token.verify_oauth2_token,
            req.id_token, g_requests.Request(), GOOGLE_CLIENT_ID,
        )
    except Exception:
        raise HTTPException(401, "Google verification fail")

    if not info.get("email_verified") or info["email"].lower() != s["email"]:
        svc.mark_rejected(s)
        raise HTTPException(403, "Ye wo Google account nahi hai")
    svc.mark_verified(s)
    return {"ok": True}  # OTP phone ko nahi jaata


@router.get("/status/{session_id}")  # laptop poll karta hai
async def status(session_id: str):
    s = svc.get_by_session(session_id)
    if not s:
        return {"status": "expired"}
    if s["status"] == "verified":
        return {"status": "verified", "otp": s["otp"]}
    return {"status": s["status"]}


@router.post("/confirm", response_model=AuthOut)
async def confirm(req: ConfirmReq, users: AsyncCollection = Depends(get_users)):
    s = svc.get_by_session(req.session_id)
    if not s or not svc.check_otp(s, req.otp):
        raise HTTPException(400, "OTP galat ya expire")

    user = await users.find_one({"_id": ObjectId(s["user_id"])})
    if not user:
        raise HTTPException(400, "User nahi mila")
    if not user.get("is_verified"):  # Google ne email prove kar diya
        await users.update_one({"_id": user["_id"]}, {"$set": {"is_verified": True}})
    return auth_response(user)
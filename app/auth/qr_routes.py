import os

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException
from fastapi.concurrency import run_in_threadpool
from google.auth.transport import requests as g_requests
from google.oauth2 import id_token as google_id_token
from pydantic import BaseModel
from pymongo.asynchronous.collection import AsyncCollection
from pymongo.errors import DuplicateKeyError

from app.auth import qr_service as svc
from app.auth.auth import auth_response, password_login
from app.auth.password import hash_password
from app.auth.register import AuthOut, LoginIn, RegisterIn
from app.auth.routes import new_account, pending_account
from app.database import get_users

router = APIRouter(prefix="/qr", tags=["qr-auth"])


class ScanReq(BaseModel):
    token: str
    id_token: str


class ConfirmReq(BaseModel):
    session_id: str
    otp: str


@router.post("/register", status_code=201)
async def qr_register(body: RegisterIn, users: AsyncCollection = Depends(get_users)):
    user = await pending_account(users, body)
    hashed = await run_in_threadpool(hash_password, body.password)
    try:
        uid = user["_id"] if user else (await users.insert_one(new_account(body, None))).inserted_id
    except DuplicateKeyError:
        raise HTTPException(409, "Email or username is already taken.")
    # password session mein rahega, Google verify hone ke baad hi account par lagega
    return svc.create_session(body.email, "register", str(uid), hashed)


@router.post("/login")
async def qr_login(body: LoginIn, users: AsyncCollection = Depends(get_users)):
    user = await password_login(users, body.identifier, body.password)
    if user.get("is_verified"):
        return auth_response(user)          # FIX: verified user se dobara Google nahi
    return svc.create_session(user["email"], "login", str(user["_id"]))


@router.post("/scan")
async def scan(req: ScanReq):
    s = svc.get_by_token(req.token)
    if not s or s["status"] != "pending":
        raise HTTPException(400, "QR invalid ya expire ho gaya")
    try:
        info = await run_in_threadpool(google_id_token.verify_oauth2_token,
                                       req.id_token, g_requests.Request(), os.environ["GOOGLE_CLIENT_ID"])
    except (ValueError, KeyError):
        raise HTTPException(401, "Google verification fail")
    if not info.get("email_verified") or info.get("email", "").lower() != s["email"]:
        svc.mark_rejected(s)
        raise HTTPException(403, "Ye wo Google account nahi hai")
    svc.mark_verified(s)
    return {"ok": True}


@router.get("/status/{session_id}")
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
    if not user.get("is_verified"):
        change = {"is_verified": True}
        if s["password_hash"]:
            change["password_hash"] = s["password_hash"]
        await users.update_one({"_id": user["_id"]}, {"$set": change})
    return auth_response(user)
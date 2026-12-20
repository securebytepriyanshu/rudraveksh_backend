import os

try:                      
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass
from fastapi import APIRouter, HTTPException
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel

from app.database import utcnow

from .session_utils import auth_response, unique_username, users

router = APIRouter(prefix="/auth", tags=["auth-google"])


def _client_id() -> str:
    return os.getenv("GOOGLE_CLIENT_ID", "").strip()


class GoogleIn(BaseModel):
    credential: str


def _verify(credential: str) -> dict:
    from google.auth.transport import requests as google_requests
    from google.oauth2 import id_token
    return id_token.verify_oauth2_token(credential, google_requests.Request(), _client_id())


@router.post("/google")
async def google_login(body: GoogleIn):
    if not _client_id():
        raise HTTPException(503, "Google sign-in is not configured on the server (GOOGLE_CLIENT_ID).")
    try:
        info = await run_in_threadpool(_verify, body.credential)
    except ValueError:
        raise HTTPException(401, "Google sign-in could not be verified.")
    if not info.get("email") or not info.get("email_verified"):
        raise HTTPException(401, "Your Google email is not verified.")

    email, col = info["email"].lower(), users()
    doc = await col.find_one({"email": email})
    if doc and doc.get("auth_provider") == "password":
        # That email was registered with the authenticator flow, which never proves email ownership.
        # Google just proved it, so the real owner wins: drop the unverified password/authenticator login.
        await col.update_one({"_id": doc["_id"]}, {"$set": {
            "auth_provider": "google", "email_verified": True, "is_verified": True, "password_hash": None,
            "totp_secret_enc": None, "totp_confirmed": True, "recovery_codes": []}})
    elif not doc:
        doc = {"username": await unique_username(info.get("name") or email.split("@")[0]), "email": email,
               "password_hash": None, "auth_provider": "google", "email_verified": True, "is_verified": True,
               "totp_confirmed": True, "created_at": utcnow()}
        doc["username_lower"] = doc["username"].lower()
        doc["_id"] = (await col.insert_one(doc)).inserted_id
    return auth_response(doc)
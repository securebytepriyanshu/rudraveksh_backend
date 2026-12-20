"""Small helpers shared by the TOTP and Google login routes."""
import re

from app.auth.jwt_handler import create_access_token
from app.database import get_db


def users():
    return get_db()["users"]


def auth_response(user: dict) -> dict:
    """Same shape the frontend already expects from /auth/login: {access_token, user}."""
    return {
        "access_token": create_access_token(str(user["_id"])),
        "user": {"id": str(user["_id"]), "username": user.get("username", ""), "email": user.get("email", "")},
    }


async def unique_username(base: str) -> str:
    base = re.sub(r"[^A-Za-z0-9_]", "", base)[:24] or "user"
    if len(base) < 3:
        base += "user"
    candidate, n = base, 0
    while await users().find_one({"username_lower": candidate.lower()}, projection={"_id": 1}):
        n += 1
        candidate = f"{base}{n}"
    return candidate

import re
import secrets

from app.auth.jwt_handler import create_access_token
from app.database import get_db


def users():
    return get_db()["users"]


def auth_response(user: dict) -> dict:
    return {"access_token": create_access_token(str(user["_id"])),
            "user": {"id": str(user["_id"]), "username": user.get("username", ""), "email": user.get("email", "")}}


async def unique_username(base: str) -> str:
    base = re.sub(r"[^A-Za-z0-9_]", "", base)[:20] or "user"
    if len(base) < 3:
        base += "user"
    taken = await users().find_one({"username_lower": base.lower()}, projection={"_id": 1})
    return f"{base}_{secrets.token_hex(3)}" if taken else base
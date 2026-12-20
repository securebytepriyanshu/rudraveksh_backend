from datetime import datetime, timedelta, timezone

import jwt

from app.config import ACCESS_TOKEN_MINUTES, SECRET_KEY


def create_access_token(user_id: str) -> str:
    expires = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_MINUTES)
    return jwt.encode({"sub": user_id, "exp": expires}, SECRET_KEY, algorithm="HS256")


def read_access_token(token: str) -> str | None:
    """Returns the user id inside the token, or None if it is invalid or expired."""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        return payload["sub"]
    except (jwt.PyJWTError, KeyError):
        return None

    
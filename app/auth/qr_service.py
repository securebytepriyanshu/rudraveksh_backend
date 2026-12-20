import secrets, time
from typing import Optional

TTL = 180  # seconds
_sessions: dict[str, dict] = {}   # session_id -> data
_token_index: dict[str, str] = {} # qr_token -> session_id


def _cleanup():
    now = time.time()
    for sid in [s for s, d in _sessions.items() if d["expires"] < now]:
        _token_index.pop(_sessions[sid]["qr_token"], None)
        _sessions.pop(sid, None)


def create_session(email: str, purpose: str, user_id: str) -> dict:
    _cleanup()
    session_id = secrets.token_urlsafe(32)
    qr_token = secrets.token_urlsafe(24)
    _sessions[session_id] = {
        "email": email.strip().lower(),
        "user_id": user_id,          # <-- naya
        "purpose": purpose,          # "register" | "login"
        "qr_token": qr_token,
        "status": "pending",         # pending | verified | rejected | used
        "otp": None,
        "expires": time.time() + TTL,
        "attempts": 0,
    }
    _token_index[qr_token] = session_id
    return {"session_id": session_id, "qr_token": qr_token, "expires_in": TTL}


def get_by_token(qr_token: str) -> Optional[dict]:
    sid = _token_index.get(qr_token)
    s = _sessions.get(sid) if sid else None
    if not s or s["expires"] < time.time():
        return None
    return s


def get_by_session(session_id: str) -> Optional[dict]:
    s = _sessions.get(session_id)
    if not s or s["expires"] < time.time():
        return None
    return s


def mark_verified(s: dict):
    s["status"] = "verified"
    s["otp"] = f"{secrets.randbelow(1_000_000):06d}"


def mark_rejected(s: dict):
    s["status"] = "rejected"


def check_otp(s: dict, otp: str) -> bool:
    s["attempts"] += 1
    if s["attempts"] > 5 or s["status"] != "verified":
        return False
    if secrets.compare_digest(s["otp"], otp):
        s["status"] = "used"
        return True
    return False


import secrets, time
from collections import OrderedDict

TTL = 180
MAX_SESSIONS = 10_000
_sessions: "OrderedDict[str, dict]" = OrderedDict()  
_tokens: dict[str, str] = {}                          


def _cleanup():
    now = time.time()
    while _sessions:
        if next(iter(_sessions.values()))["expires"] > now and len(_sessions) < MAX_SESSIONS:
            break
        _, old = _sessions.popitem(last=False)
        _tokens.pop(old["qr_token"], None)


def create_session(email: str, purpose: str, user_id: str, password_hash: str | None = None) -> dict:
    _cleanup()
    sid, token = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
    _sessions[sid] = {"email": email.strip().lower(), "user_id": user_id, "purpose": purpose,
                      "password_hash": password_hash, "qr_token": token, "status": "pending",
                      "otp": None, "expires": time.time() + TTL, "attempts": 0}
    _tokens[token] = sid
    return {"session_id": sid, "qr_token": token, "expires_in": TTL}


def get_by_session(session_id: str) -> dict | None:
    s = _sessions.get(session_id)
    return s if s and s["expires"] > time.time() else None


def get_by_token(qr_token: str) -> dict | None:
    return get_by_session(_tokens.get(qr_token, ""))


def mark_verified(s: dict):
    if s["status"] == "pending":
        s["status"], s["otp"] = "verified", f"{secrets.randbelow(1_000_000):06d}"


def mark_rejected(s: dict):
    s["status"] = "rejected"


def check_otp(s: dict, otp: str) -> bool:
    s["attempts"] += 1
    if s["attempts"] > 5 or s["status"] != "verified":
        return False
    if not secrets.compare_digest(s["otp"].encode(), otp.encode()):
        return False
    s["status"] = "used"
    return True
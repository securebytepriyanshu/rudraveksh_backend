from __future__ import annotations

import bisect
import logging
import re
import threading
from pathlib import Path

from app.analysis.apk_extractor import ApkContents
from app.analysis.risk_engine import finding

try:
    import yara
except ImportError:  # optional dependency
    yara = None

log = logging.getLogger(__name__)

RULES_DIR = Path(__file__).parent / "rules"
SCAN_TIMEOUT = 30        # seconds
POINT_CAP = 40           # max points this whole section can add
CATEGORY_CAP = 25        # max points from a single category
MIN_CONFIDENCE = 40      # matches below this are counted but not scored
MAX_EVIDENCE = 5
MAX_SNIPPET = 120
SEVERITIES = ("low", "medium", "high", "critical")

BUILTIN_FILE = Path(__file__).parent / "builtin_rules.yar"

# Rule-name combinations that are worse together than apart:
# (rule names, severity, title, detail, extra points)
COMBOS = (
    ({"sms_interceptor", "telegram_exfiltration"}, "critical",
     "SMS capture wired to Telegram exfiltration",
     "The app reads incoming SMS and has a Telegram channel to ship them out. Classic OTP stealer.", 10),
    ({"accessibility_abuse", "overlay_phishing"}, "critical",
     "Banking-trojan toolkit: screen control + phishing overlay",
     "Can see other apps, tap for the user and show fake login pages on top.", 10),
    ({"notification_listener_abuse", "accessibility_abuse"}, "high",
     "Can read codes and approve prompts on its own",
     "Notification access plus screen control lets it complete two-factor prompts without the user.", 6),
    ({"dex_loader_dropper", "accessibility_abuse"}, "high",
     "Dropper that also controls the screen",
     "Downloads hidden code and can act on the screen, a common trojan stage-two layout.", 6),
    ({"file_encryptor_ransom", "device_admin_lock"}, "critical",
     "Ransomware with device lock",
     "Encrypts files and can lock the phone, which makes the damage hard to undo.", 10),
    ({"call_recorder_spyware", "data_harvesting"}, "high",
     "Stalkerware layout: call recording + contact/SMS harvesting",
     "Collects calls, messages and contacts and has the network code to send them.", 6),
)

_lock = threading.Lock()
_cache: dict = {"sig": None, "rules": None, "count": 0, "errors": []}


# ---------------------------------------------------------------- rule loading
def _user_rule_files() -> list[Path]:
    if not RULES_DIR.is_dir():
        return []
    return sorted(p for p in RULES_DIR.rglob("*") if p.is_file() and p.suffix.lower() in (".yar", ".yara"))


def _load_rules() -> dict:
    """Compile built-in + user rules. Cached until a rule file changes."""
    files = _user_rule_files()
    sig = tuple((str(p), p.stat().st_mtime_ns) for p in [BUILTIN_FILE, *files])
    with _lock:
        if _cache["rules"] is not None and _cache["sig"] == sig:
            return _cache
        sources, errors = {"builtin": BUILTIN_FILE.read_text(encoding="utf-8")}, []
        for p in files:
            ns = "user_" + re.sub(r"\W", "_", p.relative_to(RULES_DIR).with_suffix("").as_posix())
            while ns in sources:
                ns += "_"
            try:
                text = p.read_text(encoding="utf-8")
                yara.compile(source=text)  # validate on its own so one bad file can't break the rest
            except (yara.Error, OSError, UnicodeDecodeError) as exc:
                errors.append({"file": str(p.relative_to(RULES_DIR)), "error": str(exc)})
                log.warning("Skipping YARA rule file %s: %s", p, exc)
                continue
            sources[ns] = text
        rules = yara.compile(sources=sources)
        _cache.update(sig=sig, rules=rules, count=sum(1 for _ in rules), errors=errors)
        return _cache


# scan data
def _build_blob(strings) -> tuple[bytes, list[int], list[bytes]]:
    """Join unique strings into one buffer and remember where each one starts,
    so a match offset can be mapped back to the real app string."""
    seen: set[str] = set()
    parts: list[bytes] = []
    starts: list[int] = []
    pos = 0
    for s in strings or []:
        if isinstance(s, bytes):
            s = s.decode("utf-8", "ignore")
        if not isinstance(s, str):
            continue
        s = s.strip()
        if not s or s in seen:
            continue
        seen.add(s)
        b = s.encode("utf-8", "ignore")
        starts.append(pos)
        parts.append(b)
        pos += len(b) + 1
    return b"\n".join(parts), starts, parts


def _iter_hits(match):
    """Yield (identifier, offset, data) for old and new yara-python versions."""
    for s in match.strings:
        if hasattr(s, "instances"):  # yara-python >= 4.3
            for inst in s.instances:
                yield s.identifier, inst.offset, inst.matched_data
        else:  # older tuple format
            offset, ident, data = s
            yield ident, offset, data


def _mask(text: str) -> str:
    return f"{text[:4]}…[{len(text)} chars hidden]"


def _evidence(match, starts, parts, secret: bool) -> list[str]:
    out, done = [], set()
    for ident, offset, data in _iter_hits(match):
        if ident in done:
            continue
        done.add(ident)
        if secret:
            text = _mask(data.decode("utf-8", "ignore"))
        else:
            i = max(bisect.bisect_right(starts, offset) - 1, 0)
            text = parts[i].decode("utf-8", "ignore") if parts else ""
            if len(text) > MAX_SNIPPET:
                text = text[:MAX_SNIPPET] + "…"
        out.append(f"{ident}: {text}")
        if len(out) >= MAX_EVIDENCE:
            break
    return out


# --------------------------------------------------------------------- scoring
def _meta_int(meta: dict, key: str, default: int) -> int:
    try:
        return int(meta.get(key, default))
    except (TypeError, ValueError):
        return default


def _scale(findings: list[dict], cap: int) -> None:
    total = sum(f["points"] for f in findings)
    if total > cap:
        for f in findings:
            if f["points"]:
                f["points"] = max(1, round(f["points"] * cap / total))


def _unavailable(note: str, **extra) -> dict:
    return {"available": False, "matches": [], "findings": [], "note": note, **extra}


def analyze_yara(contents: ApkContents) -> dict:
    if yara is None:
        return _unavailable("yara-python is not installed (pip install yara-python).")

    blob, starts, parts = _build_blob(getattr(contents, "strings", None))
    base = {"available": True, "strings_scanned": len(parts), "scanned_bytes": len(blob)}
    try:
        cache = _load_rules()
    except (yara.Error, OSError) as exc:
        return _unavailable(f"Built-in YARA rules could not be loaded ({BUILTIN_FILE.name}): {exc}")
    base.update(rules_checked=cache["count"], rule_errors=cache["errors"])
    if not blob:
        return {**base, "matches": [], "findings": [], "suppressed": 0}

    try:
        raw_matches = cache["rules"].match(data=blob, timeout=SCAN_TIMEOUT)
    except yara.TimeoutError:
        return {**base, "matches": [], "findings": [], "suppressed": 0, "error": f"YARA scan timed out after {SCAN_TIMEOUT}s."}
    except yara.Error as exc:
        return {**base, "matches": [], "findings": [], "suppressed": 0, "error": f"YARA scan failed: {exc}"}

    records, suppressed = [], 0
    for m in raw_matches:
        meta = m.meta
        confidence = max(0, min(100, _meta_int(meta, "confidence", 100)))
        if confidence < MIN_CONFIDENCE:
            suppressed += 1
            continue
        severity = str(meta.get("severity", "medium")).lower()
        if severity not in SEVERITIES:
            severity = "medium"
        category = str(meta.get("category", "general"))
        secret = str(meta.get("secret", "")).lower() in ("1", "true", "yes")
        points = max(1, round(_meta_int(meta, "points", 8) * confidence / 100))
        evidence = _evidence(m, starts, parts, secret)
        f = finding("yara", severity, f"YARA: {m.rule}", meta.get("description", ""), points=points, evidence=evidence)
        records.append({
            "category": category, "finding": f,
            "match": {"rule": m.rule, "namespace": m.namespace, "description": meta.get("description", ""),
                      "severity": severity, "category": category, "tactic": meta.get("tactic", ""),
                      "confidence": confidence, "evidence": evidence},
        })

    # 1) cap each category so one noisy family can't dominate
    by_cat: dict[str, list[dict]] = {}
    for r in records:
        by_cat.setdefault(r["category"], []).append(r["finding"])
    for group in by_cat.values():
        _scale(group, CATEGORY_CAP)

    findings = [r["finding"] for r in records]

    # 2) correlation bonuses
    names = {r["match"]["rule"] for r in records}
    for needed, severity, title, detail, pts in COMBOS:
        if needed <= names:
            findings.append(finding("yara", severity, title, detail, points=pts, evidence=sorted(needed)))
    serious = {r["category"] for r in records if r["match"]["severity"] in ("high", "critical")}
    if len(serious) >= 3:
        findings.append(finding("yara", "high", "Several unrelated malicious behaviours in one app",
                                "High-risk traits from different families appear together, which is rare in honest apps.",
                                points=8, evidence=sorted(serious)))

    # 3) global cap
    raw_total = sum(f["points"] for f in findings)
    _scale(findings, POINT_CAP)

    return {
        **base,
        "matches": [r["match"] for r in records],
        "suppressed": suppressed,
        "categories": {c: len(g) for c, g in sorted(by_cat.items())},
        "points_before_cap": raw_total,
        "findings": findings,
    }


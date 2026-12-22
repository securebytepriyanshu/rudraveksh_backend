import time
from datetime import datetime, timedelta, timezone

from bson import ObjectId
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel
from pymongo.asynchronous.collection import AsyncCollection

from app.analysis import ApkError, analyze_apk
from app.analysis.upload import delete_upload, save_upload
from app.auth import get_current_user
from app.database import get_scans, utcnow
from app.dynamic.storage import store_apk


router = APIRouter(tags=["scans"])


class ScanSummaryOut(BaseModel):
    id: str
    file_name: str
    sha256: str
    file_size: int
    app_name: str
    package_name: str
    version_name: str
    version_code: str
    min_sdk: str
    target_sdk: str
    permissions: list[str]
    dangerous_permissions: list[str]
    suspicious_apis: list[dict]
    endpoints: list[str]
    dex_count: int
    risk_score: int
    verdict: str
    scan_seconds: float
    created_at: datetime


class ScanOut(ScanSummaryOut):
    report: dict


class SummaryOut(BaseModel):
    total_scans: int
    threats_detected: int
    safe_apps: int
    avg_scan_seconds: float
    deltas: dict[str, int | None]


def _normalize_analysis(result: dict) -> dict:
    return {
        "app_name": str(result.get("app_name") or "Unknown App"),
        "package_name": str(result.get("package_name") or "unknown.package"),
        "version_name": str(result.get("version_name") or "N/A"),
        "version_code": str(result.get("version_code") or "N/A"),
        "min_sdk": str(result.get("min_sdk") or "N/A"),
        "target_sdk": str(result.get("target_sdk") or "N/A"),
        "permissions": list(result.get("permissions") or []),
        "dangerous_permissions": list(result.get("dangerous_permissions") or []),
        "suspicious_apis": list(result.get("suspicious_apis") or []),
        "endpoints": list(result.get("endpoints") or []),
        "dex_count": int(result.get("dex_count") or 0),
        "risk_score": int(result.get("risk_score") or 0),
        "verdict": str(result.get("verdict") or "SAFE"),
        "report": dict(result.get("report") or result),
    }


def _fields(doc: dict, with_report: bool) -> dict:
    skip = {"_id", "user_id", "created_at", "md5", "sha1"} | (set() if with_report else {"report"})
    data = {k: v for k, v in doc.items() if k not in skip}
    created_at = doc.get("created_at") or utcnow()
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    return {
        "id": str(doc["_id"]),
        "created_at": created_at,
        **data,
    }


@router.post("/scans", response_model=ScanOut, status_code=201)
async def create_scan(
    file: UploadFile = File(...),
    user: dict = Depends(get_current_user),
    scans: AsyncCollection = Depends(get_scans),
):
    started = time.perf_counter()
    upload = await save_upload(file)
    try:
        info = {
            "size": upload.size,
            "sha256": upload.sha256,
            "sha1": upload.sha1,
            "md5": upload.md5,
        }
        raw_result = await run_in_threadpool(analyze_apk, upload.path, info)
        store_apk(upload.path, upload.sha256)
        normalized = _normalize_analysis(raw_result if isinstance(raw_result, dict) else {})
    except ApkError as error:
        raise HTTPException(400, str(error))
    finally:
        delete_upload(upload.path)

    doc = {
        "user_id": str(user["_id"]),
        "file_name": upload.file_name,
        "sha256": upload.sha256,
        "sha1": upload.sha1,
        "md5": upload.md5,
        "file_size": upload.size,
        **normalized,
        "scan_seconds": round(time.perf_counter() - started, 1),
        "created_at": utcnow(),
    }
    doc["_id"] = (await scans.insert_one(doc)).inserted_id
    return ScanOut(**_fields(doc, with_report=True))


@router.get("/scans", response_model=list[ScanSummaryOut])
async def list_scans(
    limit: int = 20,
    user: dict = Depends(get_current_user),
    scans: AsyncCollection = Depends(get_scans),
):
    safe_limit = min(max(limit, 1), 100)
    cursor = scans.find({"user_id": str(user["_id"])}, projection={"report": 0}).sort("created_at", -1).limit(safe_limit)
    docs = await cursor.to_list(length=safe_limit)
    return [ScanSummaryOut(**_fields(doc, with_report=False)) for doc in docs]


@router.get("/scans/{scan_id}", response_model=ScanOut)
async def get_scan(
    scan_id: str,
    user: dict = Depends(get_current_user),
    scans: AsyncCollection = Depends(get_scans),
):
    doc = (
        await scans.find_one({"_id": ObjectId(scan_id), "user_id": str(user["_id"])})
        if ObjectId.is_valid(scan_id)
        else None
    )
    if not doc:
        raise HTTPException(404, "Scan not found.")
    return ScanOut(**_fields(doc, with_report=True))


async def _totals(
    scans: AsyncCollection,
    user_id: str,
    since: datetime | None = None,
    until: datetime | None = None,
):
    match: dict = {"user_id": user_id}
    if since or until:
        match["created_at"] = {k: v for k, v in (("$gte", since), ("$lt", until)) if v}
    pipeline = [
        {"$match": match},
        {
            "$group": {
                "_id": None,
                "total": {"$sum": 1},
                "threats": {"$sum": {"$cond": [{"$ne": ["$verdict", "SAFE"]}, 1, 0]}},
                "safe": {"$sum": {"$cond": [{"$eq": ["$verdict", "SAFE"]}, 1, 0]}},
                "avg": {"$avg": "$scan_seconds"},
            }
        },
    ]
    cursor = await scans.aggregate(pipeline)
    rows = await cursor.to_list(length=1)
    if not rows:
        return 0, 0, 0, 0.0
    row = rows[0]
    return (
        int(row.get("total") or 0),
        int(row.get("threats") or 0),
        int(row.get("safe") or 0),
        float(row.get("avg") or 0.0),
    )


def _percent_change(now: float, before: float) -> int | None:
    return None if not before else round((now - before) / before * 100)


@router.get("/dashboard/summary", response_model=SummaryOut)
async def dashboard_summary(
    user: dict = Depends(get_current_user),
    scans: AsyncCollection = Depends(get_scans),
):
    uid, now = str(user["_id"]), utcnow()
    week_ago, two_weeks_ago = now - timedelta(days=7), now - timedelta(days=14)

    total, threats, safe, avg = await _totals(scans, uid)
    this_week = await _totals(scans, uid, since=week_ago)
    last_week = await _totals(scans, uid, since=two_weeks_ago, until=week_ago)
    names = ["total_scans", "threats_detected", "safe_apps", "avg_scan_seconds"]

    return SummaryOut(
        total_scans=total,
        threats_detected=threats,
        safe_apps=safe,
        avg_scan_seconds=round(avg, 1),
        deltas={name: _percent_change(this_week[i], last_week[i]) for i, name in enumerate(names)},
    )

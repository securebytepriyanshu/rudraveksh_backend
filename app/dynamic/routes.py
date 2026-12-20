import os
from datetime import datetime, timedelta, timezone

from bson import ObjectId
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pymongo.asynchronous.collection import AsyncCollection

from app.analysis.upload import delete_upload, save_upload
from app.auth import get_current_user
from app.database import get_db, get_scans, utcnow

from .common import valid_package
from .storage import apk_exists, store_apk

router = APIRouter(tags=["dynamic"])
ENABLED = os.getenv("DYNAMIC_ENABLED", "true").lower() in {"1", "true", "yes"}
WORKER_ONLINE_SECONDS = 45
RUNNING_STALE = timedelta(minutes=5)
QUEUE_EXPIRES = timedelta(days=int(os.getenv("DYNAMIC_QUEUE_DAYS", "7")))  # jobs wait this long for the VM to come online
MAX_ATTEMPTS = 2  # a run interrupted by laptop sleep / VM shutdown is retried this many times


async def get_runs() -> AsyncCollection:
    return get_db()["dynamic_runs"]


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).isoformat()


def _out(doc: dict, with_report: bool) -> dict:
    data = {"id": str(doc["_id"]), "scan_id": doc["scan_id"], "status": doc["status"],
            "stage": doc.get("stage", ""), "progress": doc.get("progress", 0), "error": doc.get("error"),
            "created_at": _iso(doc.get("created_at")), "started_at": _iso(doc.get("started_at")),
            "finished_at": _iso(doc.get("finished_at"))}
    if with_report and doc.get("status") == "completed":
        data["report"] = doc.get("report")
    return data


async def _owned_scan(scan_id: str, user: dict, scans: AsyncCollection) -> dict:
    scan = await scans.find_one({"_id": ObjectId(scan_id), "user_id": str(user["_id"])}) if ObjectId.is_valid(scan_id) else None
    if not scan:
        raise HTTPException(404, "Scan not found.")
    return scan


async def _queue(scan: dict, user: dict, runs: AsyncCollection) -> dict:
    if not ENABLED:
        raise HTTPException(503, "Dynamic analysis is disabled on this server.")
    package = scan.get("package_name", "")
    if not valid_package(package):
        raise HTTPException(400, "This scan has no valid package name.")
    active = await runs.find_one({"scan_id": str(scan["_id"]), "status": {"$in": ["queued", "running"]}})
    if active:
        return _out(active, False)
    launchers = ((scan.get("report") or {}).get("manifest") or {}).get("launcher_activities")
    doc = {"scan_id": str(scan["_id"]), "user_id": str(user["_id"]), "status": "queued",
           "stage": "Waiting for sandbox worker", "progress": 0, "created_at": utcnow(),
           "package": package, "sha256": scan["sha256"].lower(), "attempts": 0,
           "launcher_count": len(launchers) if isinstance(launchers, list) else None}
    doc["_id"] = (await runs.insert_one(doc)).inserted_id
    return _out(doc, False)


@router.get("/dynamic/environment")
async def environment(user: dict = Depends(get_current_user)):
    worker = await get_db()["dynamic_worker"].find_one({"_id": "worker"})
    last = worker.get("last_seen") if worker else None
    online = bool(last) and (utcnow() - last).total_seconds() < WORKER_ONLINE_SECONDS
    env = (worker or {}).get("environment") or {}
    problems = [] if online else ["Sandbox is offline right now. You can still queue a run: it starts automatically when the sandbox VM is turned on."]
    if online:
        problems += env.get("problems", [])
    return {"ready": ENABLED and online and env.get("ready", True), "worker_online": online,
            "problems": problems, "analysis_seconds": env.get("analysis_seconds", 90)}


@router.post("/scans/{scan_id}/dynamic", status_code=202)
async def start_dynamic(scan_id: str, user: dict = Depends(get_current_user),
                        scans: AsyncCollection = Depends(get_scans), runs: AsyncCollection = Depends(get_runs)):
    scan = await _owned_scan(scan_id, user, scans)
    if not await apk_exists(scan["sha256"]):
        raise HTTPException(409, "The APK of this scan was not stored. Re-upload it to run dynamic analysis.")
    return await _queue(scan, user, runs)


@router.post("/scans/{scan_id}/dynamic/upload", status_code=202)
async def start_dynamic_upload(scan_id: str, file: UploadFile = File(...), user: dict = Depends(get_current_user),
                               scans: AsyncCollection = Depends(get_scans), runs: AsyncCollection = Depends(get_runs)):
    scan = await _owned_scan(scan_id, user, scans)
    upload = await save_upload(file)
    try:
        if upload.sha256.lower() != scan["sha256"].lower():
            raise HTTPException(400, "This file does not match the scanned APK (SHA-256 differs).")
        await store_apk(upload.path, upload.sha256)
    finally:
        delete_upload(upload.path)
    return await _queue(scan, user, runs)


@router.get("/scans/{scan_id}/dynamic")
async def latest_dynamic(scan_id: str, user: dict = Depends(get_current_user),
                         scans: AsyncCollection = Depends(get_scans), runs: AsyncCollection = Depends(get_runs)):
    await _owned_scan(scan_id, user, scans)
    doc = await runs.find_one({"scan_id": scan_id}, sort=[("created_at", -1)])
    if not doc:
        return None
    now = utcnow()
    if doc["status"] == "running" and (doc.get("heartbeat_at") or doc.get("started_at") or doc["created_at"]) < now - RUNNING_STALE:
        if doc.get("attempts", 0) < MAX_ATTEMPTS:   # sandbox went away mid-run: put it back in the queue
            fields = {"status": "queued", "stage": "Sandbox went offline, waiting to retry", "progress": 0}
            await runs.update_one({"_id": doc["_id"], "status": "running"}, {"$set": fields, "$inc": {"attempts": 1}})
        else:
            fields = {"status": "failed", "error": "Sandbox stopped responding during the run.", "finished_at": now}
            await runs.update_one({"_id": doc["_id"], "status": "running"}, {"$set": fields})
        doc.update(fields)
    elif doc["status"] == "queued" and doc["created_at"] < now - QUEUE_EXPIRES:
        fields = {"status": "failed", "error": "The sandbox stayed offline too long. Run again when it is online.", "finished_at": now}
        await runs.update_one({"_id": doc["_id"], "status": "queued"}, {"$set": fields})
        doc.update(fields)
    return _out(doc, True)


@router.delete("/scans/{scan_id}/dynamic")
async def cancel_dynamic(scan_id: str, user: dict = Depends(get_current_user),
                         scans: AsyncCollection = Depends(get_scans), runs: AsyncCollection = Depends(get_runs)):
    """Cancel a job that is still waiting for the sandbox (a run already in progress cannot be cancelled)."""
    await _owned_scan(scan_id, user, scans)
    result = await runs.update_one({"scan_id": scan_id, "status": "queued"},
                                   {"$set": {"status": "failed", "error": "Cancelled.", "finished_at": utcnow()}})
    return {"cancelled": result.modified_count > 0}

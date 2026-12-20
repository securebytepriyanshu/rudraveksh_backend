"""Endpoints used ONLY by the sandbox worker (your VM). Protected by WORKER_TOKEN.
  POST /worker/claim                    take the oldest queued job (also acts as 'I am online')
  GET  /worker/runs/{id}/apk            download the APK of that job
  POST /worker/runs/{id}/progress       stage + percent
  POST /worker/runs/{id}/heartbeat      still alive
  POST /worker/runs/{id}/result         final report
  POST /worker/runs/{id}/fail           error message
"""
import os
import secrets

from bson import ObjectId
from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from pymongo import ReturnDocument
from pymongo.asynchronous.collection import AsyncCollection

from app.database import get_db, utcnow

from .routes import MAX_ATTEMPTS, RUNNING_STALE, get_runs
from .storage import stream_apk

WORKER_TOKEN = os.getenv("WORKER_TOKEN", "")


def require_worker(authorization: str = Header(default="")) -> None:
    if len(WORKER_TOKEN) < 24:
        raise HTTPException(503, "Worker API disabled: set WORKER_TOKEN (24+ characters).")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not secrets.compare_digest(token, WORKER_TOKEN):
        raise HTTPException(401, "Invalid worker token.")


router = APIRouter(prefix="/worker", tags=["worker"], dependencies=[Depends(require_worker)])


class ClaimIn(BaseModel):
    environment: dict | None = None


class ProgressIn(BaseModel):
    stage: str
    progress: int


class ResultIn(BaseModel):
    report: dict


class FailIn(BaseModel):
    error: str


async def _touch_worker(environment: dict | None = None) -> None:
    fields: dict = {"last_seen": utcnow()}
    if environment is not None:
        fields["environment"] = environment
    await get_db()["dynamic_worker"].update_one({"_id": "worker"}, {"$set": fields}, upsert=True)


async def _running(run_id: str, runs: AsyncCollection) -> dict:
    doc = await runs.find_one({"_id": ObjectId(run_id), "status": "running"}) if ObjectId.is_valid(run_id) else None
    if not doc:
        raise HTTPException(409, "Run is not in the running state.")
    return doc


@router.post("/claim")
async def claim(body: ClaimIn, runs: AsyncCollection = Depends(get_runs)):
    now = utcnow()
    await _touch_worker(body.environment)
    cutoff = now - RUNNING_STALE
    # a run interrupted by laptop sleep / VM shutdown goes back to the queue (limited retries), then fails
    await runs.update_many({"status": "running", "heartbeat_at": {"$lt": cutoff}, "attempts": {"$lt": MAX_ATTEMPTS}},
                           {"$set": {"status": "queued", "stage": "Sandbox went offline, waiting to retry", "progress": 0},
                            "$inc": {"attempts": 1}})
    await runs.update_many({"status": "running", "heartbeat_at": {"$lt": cutoff}},
                           {"$set": {"status": "failed", "error": "Sandbox stopped responding during the run.", "finished_at": now}})
    doc = await runs.find_one_and_update(
        {"status": "queued"},
        {"$set": {"status": "running", "started_at": now, "heartbeat_at": now, "stage": "Worker picked up the job", "progress": 1}},
        sort=[("created_at", 1)], return_document=ReturnDocument.AFTER)
    if not doc:
        return None
    return {"run_id": str(doc["_id"]), "scan_id": doc["scan_id"], "package": doc["package"],
            "sha256": doc["sha256"], "launcher_count": doc.get("launcher_count")}


@router.get("/runs/{run_id}/apk")
async def download_apk(run_id: str, runs: AsyncCollection = Depends(get_runs)):
    doc = await _running(run_id, runs)
    return StreamingResponse(stream_apk(doc["sha256"]), media_type="application/vnd.android.package-archive")


@router.post("/runs/{run_id}/progress")
async def progress(run_id: str, body: ProgressIn, runs: AsyncCollection = Depends(get_runs)):
    await _running(run_id, runs)
    await _touch_worker()
    await runs.update_one({"_id": ObjectId(run_id)}, {"$set": {"stage": body.stage[:120], "progress": max(0, min(99, body.progress)),
                                                              "heartbeat_at": utcnow()}})
    return {"ok": True}


@router.post("/runs/{run_id}/heartbeat")
async def heartbeat(run_id: str, runs: AsyncCollection = Depends(get_runs)):
    await _running(run_id, runs)
    await _touch_worker()
    await runs.update_one({"_id": ObjectId(run_id)}, {"$set": {"heartbeat_at": utcnow()}})
    return {"ok": True}


@router.post("/runs/{run_id}/result")
async def result(run_id: str, body: ResultIn, runs: AsyncCollection = Depends(get_runs)):
    await _running(run_id, runs)
    await runs.update_one({"_id": ObjectId(run_id)}, {"$set": {"status": "completed", "report": body.report, "progress": 100,
                                                              "stage": "Completed", "finished_at": utcnow()}})
    return {"ok": True}


@router.post("/runs/{run_id}/fail")
async def fail(run_id: str, body: FailIn, runs: AsyncCollection = Depends(get_runs)):
    await _running(run_id, runs)
    await runs.update_one({"_id": ObjectId(run_id)}, {"$set": {"status": "failed", "error": body.error[:500], "finished_at": utcnow()}})
    return {"ok": True}
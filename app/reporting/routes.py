"""Report endpoints:
  GET /scans/{id}/report.pdf   professional PDF (static + latest dynamic run, if any)
  GET /reports                 report history: one row per scan, with dynamic status
"""
import re

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response
from pymongo.asynchronous.collection import AsyncCollection

from app.auth import get_current_user
from app.database import get_db, get_scans

from .pdf_report import build_pdf

router = APIRouter(tags=["reports"])


async def get_runs() -> AsyncCollection:
    return get_db()["dynamic_runs"]


@router.get("/scans/{scan_id}/report.pdf")
async def download_report(scan_id: str, user: dict = Depends(get_current_user),
                          scans: AsyncCollection = Depends(get_scans), runs: AsyncCollection = Depends(get_runs)):
    scan = await scans.find_one({"_id": ObjectId(scan_id), "user_id": str(user["_id"])}) if ObjectId.is_valid(scan_id) else None
    if not scan:
        raise HTTPException(404, "Scan not found.")
    run = await runs.find_one({"scan_id": scan_id, "status": "completed"}, sort=[("created_at", -1)])
    pdf = await run_in_threadpool(build_pdf, scan, run.get("report") if run else None, user)
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", scan.get("app_name") or "report")[:40]
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="RudraVeksh_{name}_{scan["sha256"][:8]}.pdf"'})


@router.get("/reports")
async def report_history(limit: int = 50, user: dict = Depends(get_current_user),
                         scans: AsyncCollection = Depends(get_scans), runs: AsyncCollection = Depends(get_runs)):
    limit = min(max(limit, 1), 100)
    uid = str(user["_id"])
    docs = await (scans.find({"user_id": uid}, projection={"report": 0}).sort("created_at", -1).limit(limit)).to_list(length=limit)
    ids = [str(d["_id"]) for d in docs]
    done = {}
    cursor = runs.find({"scan_id": {"$in": ids}, "status": "completed"},
                       projection={"scan_id": 1, "report.risk.score": 1, "report.risk.verdict": 1, "finished_at": 1}).sort("created_at", 1)
    for r in await cursor.to_list(length=500):
        done[r["scan_id"]] = r
    out = []
    for d in docs:
        dyn = done.get(str(d["_id"]))
        created = d.get("created_at")
        out.append({"scan_id": str(d["_id"]), "file_name": d.get("file_name"), "app_name": d.get("app_name"),
                    "package_name": d.get("package_name"), "verdict": d.get("verdict"), "risk_score": d.get("risk_score"),
                    "created_at": created.isoformat() + ("Z" if created and not created.tzinfo else "") if created else None,
                    "has_dynamic": bool(dyn),
                    "dynamic_score": ((dyn or {}).get("report", {}).get("risk", {}) or {}).get("score"),
                    "dynamic_verdict": ((dyn or {}).get("report", {}).get("risk", {}) or {}).get("verdict")})
    return out

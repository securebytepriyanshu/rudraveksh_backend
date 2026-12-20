"""RUDRAVEKSH API. Run with: uvicorn app.main:app --reload --port 8000"""
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.auth.routes import router as auth_router
from app.config import FRONTEND_ORIGIN
from app.database import close_db, connect_db
from app.analysis.routes import router as scans_router
from app.dynamic.routes import router as dynamic_router
from app.reporting.routes import router as reports_router
from app.dynamic.worker_routes import router as worker_router
from app.auth.google_routes import router as google_router
from app.auth.totp_routes import router as totp_router
from app.auth.qr_routes import router as qr_router


async def lifespan(_: FastAPI):
    await connect_db()
    try:
        yield
    finally:
        await close_db()


app = FastAPI(title="RUDRAVEKSH API", lifespan=lifespan)

origins = [
    "https://rudraveksh.vercel.app",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]
if FRONTEND_ORIGIN:
    env_origins = (
        [FRONTEND_ORIGIN] if isinstance(FRONTEND_ORIGIN, str) else list(FRONTEND_ORIGIN)
    )
    for o in env_origins:
        clean = o.rstrip("/")
        if clean and clean not in origins:
            origins.append(clean)

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(scans_router)
app.include_router(dynamic_router)
app.include_router(reports_router)
app.include_router(worker_router)
app.include_router(totp_router)
app.include_router(google_router)
app.include_router(qr_router)


@app.get("/health")
def health():
    return {"status": "ok"}

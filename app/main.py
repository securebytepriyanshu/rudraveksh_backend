from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.auth.routes import router as auth_router
from app.auth.google_routes import router as google_router
from app.auth.totp_routes import router as totp_router
from app.auth.qr_routes import router as qr_router
from app.analysis.routes import router as scans_router
from app.dynamic.routes import router as dynamic_router
from app.dynamic.worker_routes import router as worker_router
from app.reporting.routes import router as reports_router
from app.config import FRONTEND_ORIGIN
from app.database import close_db, connect_db


@asynccontextmanager
async def lifespan(_: FastAPI):
    await connect_db()
    try:
        yield
    finally:
        await close_db()


app = FastAPI(title="RUDRAVEKSH API", lifespan=lifespan)

# Allowed origins (bina trailing slash ke)
origins = [
    "https://rudraveksh.vercel.app",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]

if FRONTEND_ORIGIN:
    raw = [FRONTEND_ORIGIN] if isinstance(FRONTEND_ORIGIN, str) else list(FRONTEND_ORIGIN)
    for item in raw:
        for o in str(item).split(","):
            clean = o.strip().rstrip("/")
            if clean and clean not in origins:
                origins.append(clean)


def _cors_headers(request: Request) -> dict[str, str]:
    origin = (request.headers.get("origin") or "").rstrip("/")
    if origin and origin in origins:
        return {
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Credentials": "true",
            "Access-Control-Allow-Methods": "*",
            "Access-Control-Allow-Headers": "*",
        }
    return {}


app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["*"],
)


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    headers = dict(exc.headers or {})
    headers.update(_cors_headers(request))
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail},
        headers=headers,
    )


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    return JSONResponse(
        status_code=500,
        content={"detail": f"Internal Server Error: {exc}"},
        headers=_cors_headers(request),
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

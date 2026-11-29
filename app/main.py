import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

import app.models.models  # noqa: F401 (ensure models are registered with Base.metadata)
from app.core.config import settings
from app.core.csrf import DoubleSubmitCSRFMiddleware
from app.core.init_db import init_db_and_seed
from app.routers.auth import router as auth_router
from app.routers.consent import router as consent_router
from app.routers.health import router as health_router
from app.routers.offers import router as offers_router
from app.routers.reports_blacklist import router as reports_blacklist_router
from app.routers.verification import router as verification_router

logger = logging.getLogger("offertrust")

STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    if settings.ENVIRONMENT.lower() == "production":
        missing = []
        if not settings.JWT_SECRET:
            missing.append("JWT_SECRET")
        if not settings.ENCRYPTION_KEY:
            missing.append("ENCRYPTION_KEY")
        if not settings.VERIFICATION_SECRET or settings.VERIFICATION_SECRET == "offertrust-dev-verification-secret-key-32chars":
            missing.append("VERIFICATION_SECRET")
        if missing:
            raise RuntimeError(f"FATAL: Missing required production secrets in ENVIRONMENT='production': {', '.join(missing)}")
    # Initialize database tables and run idempotent seed on startup
    init_db_and_seed()
    yield


app = FastAPI(
    title=settings.PROJECT_NAME,
    description="Secure Recruitment Offer Verification & Fraud Prevention Platform",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# GZip compression for responses ≥ 1 KB
app.add_middleware(GZipMiddleware, minimum_size=1024)

# CSRF Double Submit Cookie Middleware
app.add_middleware(DoubleSubmitCSRFMiddleware)

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    """Generic error handler suppressing internal stack traces to clients."""
    if isinstance(exc, HTTPException):
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})

    logger.error(f"Unhandled server error on {request.method} {request.url.path}: {exc}", exc_info=exc)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An internal server error occurred. Please try again later."},
    )


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Inject industry-standard defensive security headers into all responses."""
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "0"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    if settings.ENVIRONMENT.lower() == "production":
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "frame-ancestors 'none';"
    )
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


# Mount static assets
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")


def serve_page(page_name: str) -> Response:
    page_file = STATIC_DIR / page_name
    if page_file.exists():
        return FileResponse(page_file)
    return Response(content="Page not found", status_code=404)


@app.get("/", include_in_schema=False)
@app.get("/index.html", include_in_schema=False)
async def serve_index():
    return serve_page("index.html")


@app.get("/login", include_in_schema=False)
@app.get("/login.html", include_in_schema=False)
async def serve_login():
    return serve_page("login.html")


@app.get("/register", include_in_schema=False)
@app.get("/register.html", include_in_schema=False)
async def serve_register():
    return serve_page("register.html")


@app.get("/candidate", include_in_schema=False)
@app.get("/candidate.html", include_in_schema=False)
async def serve_candidate():
    return serve_page("candidate.html")


@app.get("/hr", include_in_schema=False)
@app.get("/hr.html", include_in_schema=False)
async def serve_hr():
    return serve_page("hr.html")


@app.get("/admin", include_in_schema=False)
@app.get("/admin.html", include_in_schema=False)
async def serve_admin():
    return serve_page("admin.html")


@app.get("/blacklist", include_in_schema=False)
@app.get("/blacklist.html", include_in_schema=False)
async def serve_blacklist_page():
    return serve_page("blacklist.html")


@app.get("/report", include_in_schema=False)
@app.get("/report.html", include_in_schema=False)
async def serve_report_page():
    return serve_page("report.html")


@app.get("/shared", include_in_schema=False)
@app.get("/shared.html", include_in_schema=False)
async def serve_shared_page():
    return serve_page("shared.html")


# Register Routers
app.include_router(health_router)
app.include_router(auth_router)
app.include_router(offers_router)
app.include_router(verification_router)
app.include_router(consent_router)
app.include_router(reports_blacklist_router)

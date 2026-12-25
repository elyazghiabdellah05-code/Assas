import hmac
import secrets
from urllib.parse import urlparse

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.config import CSRF_COOKIE, CSRF_HEADER, DEMO_MODE, SESSION_TTL_HOURS
from app.routers import auth, dashboard, internal, sim, site

app = FastAPI(title="Assas SIEM API")

_MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_CSRF_EXEMPT_LOGIN_PATHS = {
    "/api/site/auth/login",
    "/api/dashboard/auth/login",
}


def _set_csrf_cookie(response, token: str) -> None:
    response.set_cookie(
        CSRF_COOKIE,
        token,
        httponly=False,
        samesite="lax",
        path="/",
        max_age=SESSION_TTL_HOURS * 3600,
    )


def _response_has_csrf_cookie(response) -> bool:
    prefix = f"{CSRF_COOKIE}="
    for k, v in response.raw_headers:
        if k.lower() == b"set-cookie" and v.decode("latin-1").startswith(prefix):
            return True
    return False


def _origin_matches_host(origin: str, host_header: str) -> bool:
    if not origin or origin.lower() == "null":
        return False
    origin_host = (urlparse(origin).hostname or "").lower()
    req_host = (urlparse(f"http://{host_header}").hostname or "").lower()
    return bool(origin_host and req_host and origin_host == req_host)


@app.middleware("http")
async def csrf_and_security_headers(request: Request, call_next):
    path = request.url.path

    if path.startswith("/api/") and request.method in _MUTATING_METHODS:
        origin = request.headers.get("origin")
        if origin is not None:
            host_hdr = request.headers.get("host", "")
            if not _origin_matches_host(origin, host_hdr):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Origine de la requête non autorisée."},
                )

        if path not in _CSRF_EXEMPT_LOGIN_PATHS:
            cookie_tok = request.cookies.get(CSRF_COOKIE) or ""
            header_tok = request.headers.get(CSRF_HEADER) or ""
            if not cookie_tok or not header_tok or not hmac.compare_digest(cookie_tok, header_tok):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Jeton CSRF manquant ou invalide."},
                )

    response = await call_next(request)

    if path.startswith("/api/") and not request.cookies.get(CSRF_COOKIE) and not _response_has_csrf_cookie(response):
        _set_csrf_cookie(response, secrets.token_urlsafe(32))

    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    return response


@app.exception_handler(psycopg.OperationalError)
@app.exception_handler(psycopg.errors.ReadOnlySqlTransaction)
async def postgres_unavailable(request: Request, exc: Exception):
    return JSONResponse(
        status_code=503,
        content={"detail": "Service momentanément indisponible. Réessayez dans un instant."},
    )


@app.get("/api/health")
def health():
    return {"ok": True}


@app.get("/api/mode")
def mode():
    return {"demo_mode": DEMO_MODE}


@app.get("/api/auth/csrf")
def csrf_token():
    token = secrets.token_urlsafe(32)
    resp = JSONResponse(content={"csrf_token": token})
    _set_csrf_cookie(resp, token)
    return resp


app.include_router(internal.router)
app.include_router(auth.router)
app.include_router(site.router)
app.include_router(dashboard.router)
app.include_router(sim.router)

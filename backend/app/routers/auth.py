import secrets

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.config import (
    CONSOLE_SESSION_COOKIE,
    CSRF_COOKIE,
    SESSION_TTL_HOURS,
    SITE_SESSION_COOKIE,
)
from app.security import get_console_user, get_site_user, resolve_client_ip
from app.services.siem import evaluate_login
from app.services.site_auth import revoke_session_token

router = APIRouter(tags=["auth"])


class LoginBody(BaseModel):
    username: str
    password: str
    demo_ip: str | None = None


def _set_cookie(resp: JSONResponse, name: str, token: str) -> None:
    resp.set_cookie(
        name,
        token,
        httponly=True,
        samesite="lax",
        path="/",
        max_age=SESSION_TTL_HOURS * 3600,
    )


def _rotate_csrf_cookie(resp: JSONResponse) -> None:
    resp.set_cookie(
        CSRF_COOKIE,
        secrets.token_urlsafe(32),
        httponly=False,
        samesite="lax",
        path="/",
        max_age=SESSION_TTL_HOURS * 3600,
    )


@router.get("/api/site/auth/me")
def site_me(request: Request):
    user = get_site_user(request)
    if not user:
        return JSONResponse(status_code=401, content={"authenticated": False})
    return {"authenticated": True, "user": user}


@router.post("/api/site/auth/login")
async def site_login(body: LoginBody, request: Request):
    ip = resolve_client_ip(request, body.demo_ip)
    res = await evaluate_login(body.username.strip(), body.password, ip, create_session=True)
    if not res["ok"]:
        return JSONResponse(status_code=res["status_code"], content=res)
    resp = JSONResponse(content={"ok": True, "user": res["user"]})
    _set_cookie(resp, SITE_SESSION_COOKIE, res["token"])
    _rotate_csrf_cookie(resp)
    return resp


@router.post("/api/site/auth/logout")
def site_logout(request: Request):
    revoke_session_token(request.cookies.get(SITE_SESSION_COOKIE))
    resp = JSONResponse(content={"ok": True})
    resp.delete_cookie(SITE_SESSION_COOKIE, path="/")
    return resp


@router.get("/api/dashboard/auth/me")
def console_me(request: Request):
    user = get_console_user(request)
    if not user or user["role"] not in ("admin", "analyste"):
        return JSONResponse(status_code=401, content={"authenticated": False})
    return {"authenticated": True, "user": user}


@router.post("/api/dashboard/auth/login")
async def console_login(body: LoginBody, request: Request):
    ip = resolve_client_ip(request, body.demo_ip)
    res = await evaluate_login(
        body.username.strip(),
        body.password,
        ip,
        create_session=True,
        require_roles=("admin", "analyste"),
    )
    if not res["ok"]:
        return JSONResponse(status_code=res["status_code"], content=res)
    resp = JSONResponse(content={"ok": True, "user": res["user"]})
    _set_cookie(resp, CONSOLE_SESSION_COOKIE, res["token"])
    _rotate_csrf_cookie(resp)
    return resp


@router.post("/api/dashboard/auth/logout")
def console_logout(request: Request):
    revoke_session_token(request.cookies.get(CONSOLE_SESSION_COOKIE))
    resp = JSONResponse(content={"ok": True})
    resp.delete_cookie(CONSOLE_SESSION_COOKIE, path="/")
    return resp

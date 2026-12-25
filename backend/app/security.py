import ipaddress

from fastapi import HTTPException, Request

from app.config import (
    CONSOLE_SESSION_COOKIE,
    DEMO_MODE,
    SITE_SESSION_COOKIE,
    TRUST_REAL_IP,
)
from app.services.site_auth import get_session_user, hash_token, verify_password

__all__ = [
    "hash_token",
    "verify_password",
    "resolve_client_ip",
    "get_site_user",
    "get_console_user",
    "require_user",
    "require_analyst",
]


def _parse_ip(raw: str | None) -> str | None:
    if not raw:
        return None
    candidate = raw.strip()
    if not candidate:
        return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def resolve_client_ip(
    request: Request,
    override: str | None = None,
    demo_mode: bool | None = None,
) -> str:
    is_demo = DEMO_MODE if demo_mode is None else demo_mode
    if is_demo:
        parsed_override = _parse_ip(override)
        if parsed_override:
            return parsed_override
        xff = request.headers.get("x-forwarded-for")
        if xff:
            parsed_xff = _parse_ip(xff.split(",", 1)[0])
            if parsed_xff:
                return parsed_xff

    if TRUST_REAL_IP:
        parsed_real = _parse_ip(request.headers.get("x-real-ip"))
        if parsed_real:
            return parsed_real

    return _parse_ip(request.client.host if request.client else None) or "127.0.0.1"


def get_site_user(request: Request) -> dict | None:
    return get_session_user(request.cookies.get(SITE_SESSION_COOKIE))


def get_console_user(request: Request) -> dict | None:
    return get_session_user(request.cookies.get(CONSOLE_SESSION_COOKIE))


def require_user(request: Request) -> dict:
    user = get_site_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Authentification requise.")
    return user


def require_analyst(request: Request) -> dict:
    user = get_console_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Authentification requise.")
    if user["role"] not in ("admin", "analyste"):
        raise HTTPException(status_code=403, detail="Accès réservé aux analystes et administrateurs.")
    return user

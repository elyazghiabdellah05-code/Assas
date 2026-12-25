from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.services.siem import AUTH_ERROR_MSG
from app.services.site_auth import verify_credentials

router = APIRouter(prefix="/internal/site", tags=["internal-site"])


class VerifyBody(BaseModel):
    username: str
    password: str
    require_roles: list[str] | None = None


@router.post("/verify")
def internal_verify(body: VerifyBody, request: Request):
    # Defense en profondeur : refuse toute requete passee par le reverse proxy externe
    if request.headers.get("x-forwarded-for") or request.headers.get("x-real-ip"):
        raise HTTPException(status_code=403, detail="Route strictement interne.")

    res = verify_credentials(body.username.strip(), body.password)
    if not res["valid"]:
        return JSONResponse(status_code=401, content={"ok": False, "detail": AUTH_ERROR_MSG})

    user = res["user"]
    if user["statut"] == "suspendu":
        return JSONResponse(status_code=403, content={"ok": False, "detail": "Ce compte est actuellement suspendu."})

    if body.require_roles and user["role"] not in body.require_roles:
        return JSONResponse(
            status_code=403,
            content={"ok": False, "detail": "Accès réservé aux analystes et administrateurs."},
        )

    return {"ok": True, "user": user}

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from app.security import require_user, resolve_client_ip
from app.services.documents import build_pdf
from app.services.siem import (
    check_download_burst,
    check_ip_blocked,
    check_ip_rate_limit,
    log_event,
    utc_now,
)

router = APIRouter(prefix="/api/site", tags=["site"])

DOCUMENTS = [
    {"id": "fac-0412", "name": "Facture-2026-0412.pdf", "category": "Facturation", "updated": "2026-12-18"},
    {"id": "rel-t4", "name": "Releve-Compte-T4-2026.pdf", "category": "Comptabilité", "updated": "2026-12-15"},
    {"id": "ctr-2026", "name": "Contrat-Cadre-Services-v2.pdf", "category": "Juridique", "updated": "2026-11-29"},
    {"id": "att-fisc", "name": "Attestation-Fiscale-2026.pdf", "category": "Fiscalité", "updated": "2026-11-12"},
    {"id": "bc-8891", "name": "Bon-Commande-8891.pdf", "category": "Achats", "updated": "2026-10-30"},
    {"id": "ann-rh", "name": "Guide-Procedures-Client.pdf", "category": "Documentation", "updated": "2026-10-04"},
]


@router.get("/documents")
def list_documents(request: Request):
    user = require_user(request)
    ip = resolve_client_ip(request, user.get("ip"))
    ban = check_ip_blocked(ip, role="site")
    if ban:
        log_event("blocked_request", ip, user["nom"], {"route": "documents"}, role="site")
        raise HTTPException(status_code=403, detail="Accès temporairement bloqué.")
    return {"documents": DOCUMENTS}


@router.post("/documents/{doc_id}/download")
async def download_document(doc_id: str, request: Request):
    user = require_user(request)
    doc = next((d for d in DOCUMENTS if d["id"] == doc_id), None)
    if not doc:
        raise HTTPException(status_code=404, detail="Document introuvable.")

    ip = resolve_client_ip(request, user.get("ip"))
    ban = check_ip_blocked(ip, role="site")
    if ban:
        log_event("blocked_request", ip, user["nom"], {"route": f"download:{doc_id}"}, role="site")
        raise HTTPException(status_code=403, detail="Accès temporairement bloqué.")

    now = utc_now()
    body = build_pdf(
        "Atlas Gestion",
        [
            f"Document : {doc['name']}",
            f"Catégorie : {doc['category']}",
            f"Mis à jour le : {doc['updated']}",
            "",
            f"Téléchargé par {user['nom']} le {now:%d/%m/%Y à %H:%M} UTC",
            "Document de démonstration, sans valeur comptable.",
        ],
    )
    volume_mo = round(len(body) / (1024 * 1024), 4)

    log_event(
        "download",
        ip,
        user["nom"],
        {"fichier": doc["name"], "categorie": doc["category"], "doc_id": doc_id, "octets": len(body)},
        ts=now,
        volume_mo=volume_mo,
        role="site",
    )

    await check_ip_rate_limit(ip, user_id=user["id"], username=user["nom"])

    await check_download_burst(ip, user, doc["name"])

    return Response(
        content=body,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=\"{doc['name']}\""},
    )

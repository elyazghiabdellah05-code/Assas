import asyncio
import json
import re
import shlex
from collections import Counter
from datetime import datetime, timedelta, timezone

from bson import ObjectId
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from app.config import DEMO_MODE, RATE_LIMIT_PER_MIN
from app.db import FailoverRefused, cluster_health, mongo_db, pg_conn, promote_replica
from app.graph import get_graph_store
from app.security import require_analyst
from app.services.ai import run_isolation_forest
from app.services.evaluation import evaluate
from app.services.siem import (
    check_ip_blocked,
    ensure_utc,
    list_active_ip_bans,
    subscribe_events,
    time_since_filter,
    unblock_ip_mongo,
    unsubscribe_events,
    utc_now,
)

router = APIRouter(prefix="/api", tags=["dashboard"])

_SOURCETYPE_TO_ACTIONS = {
    "auth:login": ["login_ok", "login_fail"],
    "web:download": ["download"],
    "fw:block": ["blocked_request"],
}
_SEVERITY_TO_ACTIONS = {
    "high": ["blocked_request"],
    "warn": ["login_fail"],
    "info": ["login_ok", "download"],
}

ALLOWED_ACTIONS = {"", "login_ok", "login_fail", "download", "blocked_request"}
ALLOWED_DETAIL_FIELDS = {"fichier", "categorie", "doc_id", "cause", "raison", "route", "octets", "heure_simulee"}
ALLOWED_SEARCH_FIELDS = {"index", "host", "sourcetype", "severity", "action", "ip", "user", "volume_mo"} | ALLOWED_DETAIL_FIELDS
ALLOWED_STATS_FIELDS = {"action", "sourcetype", "severity", "ip", "user", "host", "index", "fichier", "categorie", "cause", "raison"}

_FORBIDDEN_MONGO_OP_RE = re.compile(
    r"\$(?:where|expr|function|accumulator|regex|ne|gt|gte|lt|lte|in|nin|or|and|nor|not|exists|elemMatch|jsonSchema)\b",
    re.I,
)


def _iso_rows(rows: list[dict]) -> list[dict]:
    for r in rows:
        for k, v in list(r.items()):
            if isinstance(v, datetime):
                r[k] = v.isoformat()
    return rows


def _doc_dt(doc: dict) -> datetime | None:
    return ensure_utc(doc.get("date") or doc.get("ts"))


def _enrich_log(doc: dict) -> dict:
    act = doc.get("action") or "event"
    if act in ("login_ok", "login_fail"):
        st = "auth:login"
    elif act == "download":
        st = "web:download"
    elif act == "blocked_request":
        st = "fw:block"
    else:
        st = "app:event"
    sev = "high" if act == "blocked_request" else ("warn" if act == "login_fail" else "info")
    dt = _doc_dt(doc)
    ts_iso = dt.isoformat() if dt else str(doc.get("date") or doc.get("ts") or "")
    vol = float(doc.get("volume_mo") or 0.0)
    detail = doc.get("detail") or {}
    parts = [ts_iso, "host=site-web", f"sourcetype={st}", f"severity={sev}", f"action={act}"]
    if doc.get("user"):
        parts.append(f'user="{doc["user"]}"')
    if doc.get("ip"):
        parts.append(f"ip={doc['ip']}")
    if vol:
        parts.append(f"volume_mo={vol}")
    for k, v in detail.items():
        parts.append(f'{k}="{v}"' if isinstance(v, str) else f"{k}={v}")
    return {
        "_id": str(doc["_id"]),
        "ts": ts_iso,
        "date": ts_iso,
        "volume_mo": vol,
        "index": "assas",
        "host": "site-web",
        "source": "mongodb://rs0/assas.logs",
        "sourcetype": st,
        "severity": sev,
        "action": act,
        "user": doc.get("user"),
        "ip": doc.get("ip"),
        "detail": detail,
        "_raw": " ".join(parts),
    }


def _wildcard_regex(val: str) -> dict:
    collapsed = re.sub(r"\*+", "*", val)
    if collapsed.count("*") > 5:
        raise HTTPException(status_code=400, detail="Trop de jokers '*' dans un filtre (5 maximum).")
    return {"$regex": "^" + re.escape(collapsed).replace(r"\*", ".*") + "$", "$options": "i"}


def _build_timeline_from_docs(docs: list[dict], hours: int = 24) -> list[dict]:
    now = utc_now()
    if hours == 1:
        step = timedelta(minutes=5)
        start = now.replace(minute=(now.minute // 5) * 5, second=0, microsecond=0) - step * 11
        count = 12
        fmt_key = "%Y-%m-%dT%H:%M"
        fmt_lbl = "%H:%M"
        def bucket_dt(d): return d.replace(minute=(d.minute // 5) * 5, second=0, microsecond=0)
    elif hours == 168:
        step = timedelta(days=1)
        start = now.replace(hour=0, minute=0, second=0, microsecond=0) - step * 6
        count = 7
        fmt_key = "%Y-%m-%d"
        fmt_lbl = "%m-%d"
        def bucket_dt(d): return d.replace(hour=0, minute=0, second=0, microsecond=0)
    else:
        step = timedelta(hours=1)
        start = now.replace(minute=0, second=0, microsecond=0) - step * 23
        count = 24
        fmt_key = "%Y-%m-%dT%H"
        fmt_lbl = "%H:00"
        def bucket_dt(d): return d.replace(minute=0, second=0, microsecond=0)

    buckets = {}
    ordered = []
    for i in range(count):
        dt = start + step * i
        key = dt.strftime(fmt_key)
        slot = {"key": key, "hour": dt.strftime(fmt_lbl), "ok": 0, "fail": 0, "blocked": 0, "download": 0, "total": 0}
        buckets[key] = slot
        ordered.append(slot)

    for doc in docs:
        dt = _doc_dt(doc)
        if not dt:
            continue
        slot = buckets.get(bucket_dt(dt).strftime(fmt_key))
        if not slot:
            continue
        act = doc.get("action", "")
        slot["total"] += 1
        if act == "login_fail":
            slot["fail"] += 1
        elif act == "blocked_request":
            slot["blocked"] += 1
        elif act == "download":
            slot["download"] += 1
        else:
            slot["ok"] += 1
    return ordered


def _parse_spl(raw_q: str, hours: int):
    text = raw_q or ""
    if len(text) > 300:
        raise HTTPException(status_code=400, detail="Requête trop longue (300 caractères maximum).")
    if _FORBIDDEN_MONGO_OP_RE.search(text):
        raise HTTPException(status_code=400, detail="Opérateur de recherche interdit.")

    segs = [s.strip() for s in text.split("|")]
    filter_part = segs[0] if segs else ""
    pipes = [s for s in segs[1:] if s]

    try:
        tokens = shlex.split(filter_part)
    except ValueError:
        tokens = filter_part.split()

    clauses: list[dict] = []
    filters_desc: list[str] = []
    if hours > 0:
        clauses.append(time_since_filter(utc_now() - timedelta(hours=hours)))

    for tok in tokens:
        op = None
        if "!=" in tok and not tok.startswith("!="):
            k, v = tok.split("!=", 1)
            op = "ne"
        elif "=" in tok and not tok.startswith("="):
            k, v = tok.split("=", 1)
            op = "eq"
        else:
            rx = {"$regex": re.escape(tok), "$options": "i"}
            clauses.append({"$or": [{"action": rx}, {"ip": rx}, {"user": rx}, {"detail.fichier": rx}, {"detail.cause": rx}]})
            filters_desc.append(f'term="{tok}"')
            continue

        key = k.strip().lower()
        val = v.strip()
        if key not in ALLOWED_SEARCH_FIELDS:
            raise HTTPException(status_code=400, detail=f"Champ de recherche non autorisé : {key}")

        filters_desc.append(f"{key}{'!=' if op == 'ne' else '='}{val}")

        if key == "index":
            if (op == "eq" and val.lower() not in ("assas", "*")) or (op == "ne" and val.lower() == "assas"):
                clauses.append({"_id": {"$exists": False}})
        elif key == "host":
            if (op == "eq" and val.lower() not in ("site-web", "*")) or (op == "ne" and val.lower() == "site-web"):
                clauses.append({"_id": {"$exists": False}})
        elif key == "sourcetype":
            known_all = [a for acts in _SOURCETYPE_TO_ACTIONS.values() for a in acts]
            if val in _SOURCETYPE_TO_ACTIONS:
                acts = _SOURCETYPE_TO_ACTIONS[val]
                clauses.append({"action": {"$in": acts} if op == "eq" else {"$nin": acts}})
            elif val == "app:event":
                clauses.append({"action": {"$nin": known_all} if op == "eq" else {"$in": known_all}})
            elif val != "*" and op == "eq":
                clauses.append({"_id": {"$exists": False}})
        elif key == "severity":
            acts = _SEVERITY_TO_ACTIONS.get(val.lower())
            if acts:
                clauses.append({"action": {"$in": acts} if op == "eq" else {"$nin": acts}})
            elif val != "*" and op == "eq":
                clauses.append({"_id": {"$exists": False}})
        elif key == "volume_mo":
            try:
                num = float(val.replace(",", "."))
            except ValueError:
                raise HTTPException(status_code=400, detail="Valeur numérique invalide pour volume_mo.")
            clauses.append({"volume_mo": num if op == "eq" else {"$ne": num}})
        elif key in ("action", "ip", "user"):
            if val == "*":
                if op == "ne":
                    clauses.append({"_id": {"$exists": False}})
            elif "*" in val:
                rx = _wildcard_regex(val)
                clauses.append({key: rx if op == "eq" else {"$not": rx}})
            elif key == "user" and val.lower() == "null":
                clauses.append({key: None if op == "eq" else {"$ne": None}})
            else:
                clauses.append({key: val if op == "eq" else {"$ne": val}})
        elif key in ALLOWED_DETAIL_FIELDS:
            field = f"detail.{key}"
            if "*" in val:
                rx = _wildcard_regex(val)
                clauses.append({field: rx if op == "eq" else {"$not": rx}})
            else:
                clauses.append({field: val if op == "eq" else {"$ne": val}})

    mongo_query = {"$and": clauses} if clauses else {}

    stats_cmd = None
    head_limit = None
    for p in pipes:
        m = re.fullmatch(r"stats\s+count\s+by\s+([a-zA-Z0-9_]+)", p, re.I)
        if m:
            target = m.group(1).lower()
            if target not in ALLOWED_STATS_FIELDS:
                raise HTTPException(status_code=400, detail=f"Champ d'agrégation non autorisé : {target}")
            stats_cmd = ("by", target)
            continue
        if re.fullmatch(r"stats\s+count", p, re.I):
            stats_cmd = ("total", None)
            continue
        m = re.fullmatch(r"top(?:\s+\d+)?\s+([a-zA-Z0-9_]+)", p, re.I)
        if m:
            target = m.group(1).lower()
            if target not in ALLOWED_STATS_FIELDS:
                raise HTTPException(status_code=400, detail=f"Champ d'agrégation non autorisé : {target}")
            stats_cmd = ("by", target)
            continue
        m = re.fullmatch(r"head\s+(\d+)", p, re.I)
        if m:
            head_limit = max(1, min(int(m.group(1)), 500))
            continue
        raise HTTPException(status_code=400, detail=f"Commande pipe non autorisée : {p}")

    return mongo_query, filters_desc, pipes, stats_cmd, head_limit


@router.get("/stream")
async def stream(request: Request):
    require_analyst(request)
    q = subscribe_events()

    async def gen():
        try:
            yield f"data: {json.dumps({'type': 'connected'})}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=15.0)
                    yield f"data: {json.dumps(ev, default=str)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            unsubscribe_events(q)

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/dashboard/overview")
def overview(request: Request):
    require_analyst(request)
    # Avant le journal : sinon une bascule en cours s'affiche avec l'ancien journal
    health = cluster_health()
    with pg_conn("dashboard", read_only=True) as conn:
        incidents = conn.execute(
            """
            SELECT i.id, i.type, i.gravite, i.statut, host(i.ip_source) AS ip_source,
                   i.utilisateur_id, u.nom AS utilisateur, i.alerte_mongo_id, i.cree_le
            FROM incidents i
            LEFT JOIN utilisateurs u ON u.id = i.utilisateur_id
            ORDER BY i.id DESC
            LIMIT 60
            """
        ).fetchall()
        users = conn.execute(
            """
            SELECT u.id, u.nom, r.nom AS role, u.statut, u.protege, u.cree_le
            FROM utilisateurs u
            JOIN roles r ON r.id = u.role_id
            ORDER BY u.id
            """
        ).fetchall()
        actions = conn.execute(
            """
            SELECT id, incident_id, type, auteur, motif, fait_le FROM actions
            UNION ALL
            SELECT id, NULL, 'bascule', auteur, motif, fait_le FROM bascules
            ORDER BY fait_le DESC LIMIT 50
            """
        ).fetchall()
        open_incidents = conn.execute(
            "SELECT count(*) AS n FROM incidents WHERE statut IN ('ouvert', 'en_cours')"
        ).fetchone()["n"]

    blocks = list_active_ip_bans(role="dashboard")
    mdb = mongo_db("dashboard")
    active_alerts = mdb.alertes.count_documents({"statut": "ouverte"})
    start = utc_now() - timedelta(hours=24)
    recent_docs = list(mdb.logs.find(time_since_filter(start), {"_id": 0, "ts": 1, "date": 1, "action": 1}).limit(5000))
    timeline = _build_timeline_from_docs(recent_docs, hours=24)

    return {
        "demo_mode": DEMO_MODE,
        "rate_limit_per_min": RATE_LIMIT_PER_MIN,
        "kpis": {
            "open_incidents": open_incidents,
            "active_alerts": active_alerts,
            "blocked_ips": len(blocks),
            "suspended_users": sum(1 for u in users if u["statut"] == "suspendu"),
            "events_24h": len(recent_docs),
        },
        "timeline": timeline,
        "incidents": _iso_rows(incidents),
        "blocks": blocks,
        "users": _iso_rows(users),
        "actions": _iso_rows(actions),
        "health": health,
    }


@router.get("/dashboard/search")
def search(request: Request, q: str = "index=assas", hours: int = 24, limit: int = 100):
    require_analyst(request)
    safe_hours = hours if hours in (0, 1, 24, 168) else 24
    mongo_query, filters_desc, pipes, stats_cmd, head_limit = _parse_spl(q, safe_hours)

    mdb = mongo_db("dashboard")
    total_db = mdb.logs.count_documents(mongo_query)
    raw_docs = list(mdb.logs.find(mongo_query).sort([("ts", -1)]).limit(2500))
    raw_docs.sort(key=lambda d: _doc_dt(d) or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
    enriched = [_enrich_log(d) for d in raw_docs]

    field_names = ["action", "sourcetype", "ip", "user", "severity", "host", "index"]
    total_scanned = len(enriched)
    fields = []
    for fn in field_names:
        cnt = Counter(str(e.get(fn)) if e.get(fn) not in (None, "") else "(null)" for e in enriched)
        top = [
            {"value": val, "count": c, "pct": round((c / total_scanned) * 100, 1) if total_scanned else 0}
            for val, c in cnt.most_common(10)
        ]
        fields.append({"name": fn, "distinct": len(cnt), "total": total_scanned, "top": top})

    stats_result = None
    if stats_cmd:
        mode, target = stats_cmd
        if mode == "total":
            stats_result = {
                "field": "count",
                "total": total_scanned,
                "rows": [{"value": "tous les événements", "count": total_scanned, "pct": 100.0}],
            }
        else:
            def _val(ev):
                if target in ev:
                    return str(ev.get(target)) if ev.get(target) not in (None, "") else "(null)"
                d = ev.get("detail") or {}
                return str(d.get(target)) if d.get(target) not in (None, "") else "(null)"
            cnt = Counter(_val(ev) for ev in enriched)
            stats_result = {
                "field": target,
                "total": total_scanned,
                "rows": [
                    {"value": val, "count": c, "pct": round((c / total_scanned) * 100, 1) if total_scanned else 0}
                    for val, c in cnt.most_common(50)
                ],
            }

    ev_cap = head_limit if head_limit is not None else max(1, min(limit, 500))
    return {
        "query": q,
        "hours": safe_hours,
        "parsed": {"filters": filters_desc, "pipes": pipes},
        "total": total_db,
        "scanned": total_scanned,
        "truncated": total_db > 2500,
        "timeline": _build_timeline_from_docs(raw_docs, hours=safe_hours),
        "fields": fields,
        "stats": stats_result,
        "events": enriched[:ev_cap],
    }


@router.get("/dashboard/events")
def events(request: Request, action: str = "", q: str = "", limit: int = 80):
    require_analyst(request)
    if action not in ALLOWED_ACTIONS:
        raise HTTPException(status_code=400, detail=f"Action non autorisée : {action}")
    if len(q) > 120:
        raise HTTPException(status_code=400, detail="Filtre trop long (120 caractères maximum).")
    query: dict = {}
    if action:
        query["action"] = action
    if q.strip():
        rx = {"$regex": re.escape(q.strip()), "$options": "i"}
        query["$or"] = [{"ip": rx}, {"user": rx}, {"action": rx}]
    cap = max(1, min(limit, 250))
    docs = list(mongo_db("dashboard").logs.find(query).sort("ts", -1).limit(cap))
    docs.sort(key=lambda d: _doc_dt(d) or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
    return {"events": [_enrich_log(doc) for doc in docs]}


@router.get("/dashboard/incidents/{incident_id}")
def incident_detail(incident_id: int, request: Request):
    require_analyst(request)
    with pg_conn("dashboard", read_only=True) as conn:
        inc = conn.execute(
            """
            SELECT i.id, i.type, i.gravite, i.statut, host(i.ip_source) AS ip_source,
                   i.utilisateur_id, u.nom AS utilisateur, u.statut AS utilisateur_statut,
                   u.protege AS utilisateur_protege, i.alerte_mongo_id, i.cree_le
            FROM incidents i
            LEFT JOIN utilisateurs u ON u.id = i.utilisateur_id
            WHERE i.id = %s
            """,
            (incident_id,),
        ).fetchone()
        if not inc:
            raise HTTPException(status_code=404, detail="Incident introuvable.")
        actions = conn.execute(
            "SELECT id, type, auteur, motif, fait_le FROM actions WHERE incident_id = %s ORDER BY id DESC",
            (incident_id,),
        ).fetchall()

    ip_blocked = bool(inc["ip_source"] and check_ip_blocked(inc["ip_source"], role="dashboard"))

    alert_doc = None
    if inc["alerte_mongo_id"]:
        try:
            raw = mongo_db("dashboard").alertes.find_one({"_id": ObjectId(inc["alerte_mongo_id"])})
            if raw:
                raw["_id"] = str(raw["_id"])
                dt = ensure_utc(raw.get("date") or raw.get("ts"))
                if dt:
                    raw["ts"] = dt.isoformat()
                    raw["date"] = dt.isoformat()
                alert_doc = raw
        except Exception:
            alert_doc = None

    inc = _iso_rows([inc])[0]
    inc["ip_blocked"] = ip_blocked
    return {"incident": inc, "actions": _iso_rows(actions), "mongo_alert": alert_doc}


class StatusBody(BaseModel):
    statut: str


@router.post("/dashboard/incidents/{incident_id}/status")
def update_incident_status(incident_id: int, body: StatusBody, request: Request):
    require_analyst(request)
    if body.statut not in ("ouvert", "en_cours", "ferme"):
        raise HTTPException(status_code=400, detail="Statut invalide.")
    with pg_conn("dashboard") as conn:
        row = conn.execute(
            "UPDATE incidents SET statut = %s WHERE id = %s RETURNING id, alerte_mongo_id",
            (body.statut, incident_id),
        ).fetchone()
        conn.commit()
    if not row:
        raise HTTPException(status_code=404, detail="Incident introuvable.")
    if row["alerte_mongo_id"]:
        mongo_status = {"ouvert": "ouverte", "en_cours": "acquittee", "ferme": "fermee"}[body.statut]
        try:
            mongo_db("dashboard").alertes.update_one(
                {"_id": ObjectId(row["alerte_mongo_id"])},
                {"$set": {"statut": mongo_status}},
            )
        except Exception:
            pass
    return {"ok": True, "incident_id": incident_id, "statut": body.statut}


@router.post("/dashboard/blocks/{ip}/unblock")
def unblock_ip(ip: str, request: Request):
    require_analyst(request)
    updated = unblock_ip_mongo(ip)
    return {"ok": True, "ip": ip, "updated": updated}


class ReactivateBody(BaseModel):
    motif: str = ""


@router.post("/dashboard/users/{user_id}/reactivate")
def reactivate_user(user_id: int, request: Request, body: ReactivateBody | None = None):
    analyst = require_analyst(request)
    motif = (body.motif if body else "").strip()
    if len(motif) < 3 or len(motif) > 300:
        raise HTTPException(
            status_code=400,
            detail="Un motif de réactivation explicite est obligatoire (3 à 300 caractères).",
        )

    action_logged = False
    with pg_conn("dashboard") as conn:
        u = conn.execute(
            "UPDATE utilisateurs SET statut = 'actif' WHERE id = %s RETURNING id, nom",
            (user_id,),
        ).fetchone()
        if not u:
            raise HTTPException(status_code=404, detail="Utilisateur introuvable.")
        inc = conn.execute(
            "SELECT id FROM incidents WHERE utilisateur_id = %s ORDER BY id DESC LIMIT 1",
            (user_id,),
        ).fetchone()
        if inc:
            conn.execute(
                "INSERT INTO actions (incident_id, type, auteur, motif) VALUES (%s, 'reactivation', %s, %s)",
                (inc["id"], analyst["nom"], motif),
            )
            action_logged = True
        conn.commit()
    return {"ok": True, "user": u["nom"], "auteur": analyst["nom"], "motif": motif, "action_logged": action_logged}


@router.post("/dashboard/cluster/failover")
def postgres_failover(request: Request):
    analyst = require_analyst(request)
    try:
        promote_replica()
    except FailoverRefused as e:
        raise HTTPException(status_code=409, detail=str(e)) from e
    with pg_conn("dashboard") as conn:
        conn.execute(
            "INSERT INTO bascules (auteur, motif) VALUES (%s, %s)",
            (analyst["nom"], "PostgreSQL : postgres en panne, postgres-copie devient le chef"),
        )
        conn.commit()
    return {"ok": True, "chef": "postgres-copie"}


@router.get("/dashboard/graph")
def attack_map(request: Request):
    """Carte des attaques : le chemin vient de Neo4j, l'etat des IP de MongoDB, celui des comptes de PostgreSQL."""
    require_analyst(request)
    store = get_graph_store()
    if not store.enabled:
        return {"enabled": False, "disponible": False, "noeuds": [], "liens": [], "ips_multi_comptes": [], "fichiers_exposes": []}
    try:
        data = store.read_map()
    except Exception:
        return {"enabled": True, "disponible": False, "noeuds": [], "liens": [], "ips_multi_comptes": [], "fichiers_exposes": []}

    blocked = {b["ip"] for b in list_active_ip_bans(role="dashboard")}
    with pg_conn("dashboard", read_only=True) as conn:
        suspended = {r["nom"] for r in conn.execute("SELECT nom FROM utilisateurs WHERE statut = 'suspendu'").fetchall()}

    nodes: dict[str, dict] = {}

    def add(kind: str, name: str) -> str:
        key = f"{kind}:{name}"
        nodes.setdefault(
            key,
            {
                "id": key,
                "type": kind,
                "nom": name,
                "bloquee": kind == "IP" and name in blocked,
                "suspendu": kind == "Compte" and name in suspended,
            },
        )
        return key

    links = []
    for link in data["liens"]:
        source = add(link["source_type"], link["source"])
        target = add(link["cible_type"], link["cible"])
        links.append(
            {
                "source": source,
                "cible": target,
                "relation": link["relation"],
                "nombre": link["nombre"],
                "depuis": link["depuis"],
                "dernier": link["dernier"],
            }
        )
    return {
        "enabled": True,
        "disponible": True,
        "noeuds": list(nodes.values()),
        "liens": links,
        "ips_multi_comptes": data["ips_multi_comptes"],
        "fichiers_exposes": data["fichiers_exposes"],
    }


@router.get("/dashboard/ai")
def ai_scan(request: Request, hours: int = 24):
    require_analyst(request)
    safe_hours = hours if hours in (1, 24, 168) else 24
    with pg_conn("dashboard", read_only=True) as conn:
        rows = conn.execute("SELECT nom, statut, protege FROM utilisateurs").fetchall()
    status_map = {r["nom"]: r for r in rows}
    return run_isolation_forest(hours=safe_hours, user_statuses=status_map)


@router.get("/dashboard/ai/evaluation")
def ai_evaluation(request: Request):
    """Fiabilite mesuree sur des donnees simulees, sans rien ecrire en base."""
    require_analyst(request)
    return evaluate()

import asyncio
from datetime import datetime, timedelta, timezone

import psycopg

from app import config
from app.db import mongo_db, pg_conn
from app.graph import get_graph_store
from app.services.site_auth import create_session_token, verify_credentials

_sse_subscribers: set[asyncio.Queue] = set()
AUTH_ERROR_MSG = "Identifiant ou mot de passe incorrect."

BRUTE_FORCE_THRESHOLD = 10
BRUTE_FORCE_WINDOW_MIN = 1
LOGIN_AFTER_FAILS_THRESHOLD = 5
LOGIN_AFTER_FAILS_WINDOW_MIN = 10
IP_BAN_MINUTES = 15
DOWNLOAD_BURST_THRESHOLD = 10
DOWNLOAD_BURST_WINDOW_MIN = 2


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime | None) -> datetime | None:
    if not isinstance(dt, datetime):
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def time_since_filter(since: datetime) -> dict:
    return {"$or": [{"date": {"$gte": since}}, {"ts": {"$gte": since}}]}


def subscribe_events() -> asyncio.Queue:
    q: asyncio.Queue = asyncio.Queue(maxsize=64)
    _sse_subscribers.add(q)
    return q


def unsubscribe_events(q: asyncio.Queue) -> None:
    _sse_subscribers.discard(q)


async def broadcast_event(payload: dict) -> None:
    dead = []
    for q in list(_sse_subscribers):
        try:
            q.put_nowait(payload)
        except asyncio.QueueFull:
            dead.append(q)
    for q in dead:
        _sse_subscribers.discard(q)


def log_event(
    action: str,
    ip: str,
    user: str | None = None,
    detail: dict | None = None,
    ts: datetime | None = None,
    volume_mo: float = 0.0,
    role: str = "site",
) -> None:
    dt = ensure_utc(ts) or utc_now()
    mongo_db(role).logs.insert_one(
        {
            "ts": dt,
            "date": dt,
            "action": action,
            "user": user,
            "ip": ip,
            "volume_mo": round(float(volume_mo), 4),
            "detail": detail or {},
        }
    )
    get_graph_store().record(action, ip, user, detail or {}, dt.isoformat())


def check_ip_blocked(ip: str, role: str = "site") -> dict | None:
    now = utc_now()
    doc = mongo_db(role).ip_bloquees.find_one(
        {"ip": ip, "expire_le": {"$gt": now}, "actif": {"$ne": False}},
        {"_id": 0, "ip": 1, "raison": 1, "expire_le": 1, "incident_id": 1, "bloque_le": 1},
    )
    if not doc:
        return None
    exp = ensure_utc(doc.get("expire_le"))
    if not exp or exp <= now:
        return None
    ttl_sec = max(0, int((exp - now).total_seconds()))
    return {
        "ip": doc["ip"],
        "raison": doc.get("raison", ""),
        "motif": doc.get("raison", ""),
        "incident_id": doc.get("incident_id"),
        "bloque_le": ensure_utc(doc.get("bloque_le")),
        "expire_le": exp,
        "ttl_sec": ttl_sec,
    }


def list_active_ip_bans(role: str = "dashboard") -> list[dict]:
    now = utc_now()
    rows = []
    cursor = mongo_db(role).ip_bloquees.find(
        {"expire_le": {"$gt": now}, "actif": {"$ne": False}},
        {"_id": 0},
    ).sort("expire_le", -1)
    for doc in cursor:
        exp = ensure_utc(doc.get("expire_le"))
        if not exp or exp <= now:
            continue
        bl = ensure_utc(doc.get("bloque_le"))
        rows.append(
            {
                "ip": doc["ip"],
                "raison": doc.get("raison", ""),
                "motif": doc.get("raison", ""),
                "incident_id": doc.get("incident_id"),
                "bloque_le": bl.isoformat() if bl else None,
                "expire_le": exp.isoformat(),
                "ttl_sec": max(0, int((exp - now).total_seconds())),
            }
        )
    return rows


def block_ip(ip: str, raison: str, incident_id: int | None = None, minutes: int = IP_BAN_MINUTES) -> datetime:
    now = utc_now()
    expire_at = now + timedelta(minutes=minutes)
    mongo_db("moteur").ip_bloquees.update_one(
        {"ip": ip},
        {
            "$set": {
                "ip": ip,
                "raison": raison,
                "incident_id": incident_id,
                "bloque_le": now,
                "expire_le": expire_at,
                "actif": True,
            }
        },
        upsert=True,
    )
    return expire_at


def unblock_ip_mongo(ip: str) -> int:
    now = utc_now()
    res = mongo_db("dashboard").ip_bloquees.update_one(
        {"ip": ip, "actif": {"$ne": False}},
        {"$set": {"actif": False, "expire_le": now}},
    )
    return int(res.modified_count)


def create_alert_and_incident(
    regle: str,
    gravite: str,
    ip: str,
    user_id: int | None = None,
    username: str | None = None,
    detail: dict | None = None,
    ban_ip_minutes: int | None = None,
    suspend_user: bool = False,
    motif: str = "",
) -> dict:
    now = utc_now()
    mdb = mongo_db("moteur")
    mongo_res = mdb.alertes.insert_one(
        {
            "ts": now,
            "date": now,
            "regle": regle,
            "gravite": gravite,
            "ip": ip,
            "statut": "ouverte",
            "utilisateur": username,
            "detail": detail or {},
        }
    )
    alerte_mongo_id = str(mongo_res.inserted_id)

    protection_triggered = False
    actions_done: list[str] = []

    with pg_conn("moteur") as conn:
        inc = conn.execute(
            """
            INSERT INTO incidents (type, gravite, statut, ip_source, utilisateur_id, machine_id, alerte_mongo_id)
            VALUES (%s, %s, 'ouvert', %s::inet, %s, 1, %s)
            RETURNING id
            """,
            (regle, gravite, ip, user_id, alerte_mongo_id),
        ).fetchone()
        incident_id = inc["id"]

        if ban_ip_minutes:
            reason_txt = motif or regle
            block_ip(ip, reason_txt, incident_id=incident_id, minutes=ban_ip_minutes)
            conn.execute(
                "INSERT INTO actions (incident_id, type, auteur, motif) VALUES (%s, 'blocage_ip', 'assas', %s)",
                (incident_id, f"IP {ip} bloquée {ban_ip_minutes} min ({reason_txt})"),
            )
            actions_done.append(f"blocage_ip:{ban_ip_minutes}m")

        conn.commit()

        if suspend_user and user_id is not None:
            try:
                conn.execute("UPDATE utilisateurs SET statut = 'suspendu' WHERE id = %s", (user_id,))
                conn.execute("UPDATE sessions SET revoquee = true WHERE utilisateur_id = %s", (user_id,))
                conn.execute(
                    "INSERT INTO actions (incident_id, type, auteur, motif) VALUES (%s, 'suspension', 'assas', %s)",
                    (incident_id, f"Compte '{username}' suspendu ({motif or regle})"),
                )
                conn.commit()
                actions_done.append(f"suspension:{username}")
            except psycopg.errors.CheckViolation:
                conn.rollback()
                protection_triggered = True
                actions_done.append("blocked_by:compte_protege_actif")

    return {
        "incident_id": incident_id,
        "alerte_mongo_id": alerte_mongo_id,
        "regle": regle,
        "gravite": gravite,
        "ip": ip,
        "actions": actions_done,
        "protection_triggered": protection_triggered,
    }


def _find_user_id_for_incident(username: str) -> int | None:
    if not username:
        return None
    with pg_conn("moteur") as conn:
        row = conn.execute("SELECT id FROM utilisateurs WHERE nom = %s", (username,)).fetchone()
        return row["id"] if row else None


def _failures_window_start(user_id: int, now: datetime) -> datetime:
    """Les echecs d'avant une reactivation ne comptent plus : l'analyste les a deja examines."""
    start = now - timedelta(minutes=LOGIN_AFTER_FAILS_WINDOW_MIN)
    with pg_conn("moteur") as conn:
        row = conn.execute(
            """
            SELECT max(a.fait_le) AS derniere
            FROM actions a
            JOIN incidents i ON i.id = a.incident_id
            WHERE i.utilisateur_id = %s AND a.type = 'reactivation'
            """,
            (user_id,),
        ).fetchone()
    last = ensure_utc(row["derniere"]) if row else None
    return max(start, last) if last else start


async def check_ip_rate_limit(
    ip: str,
    user_id: int | None = None,
    username: str | None = None,
    limit: int | None = None,
) -> dict | None:
    """Bloque l'IP 15 min si trop de requetes non bloquees surviennent en 1 min."""
    if check_ip_blocked(ip, role="moteur"):
        return None
    threshold = max(1, int(config.RATE_LIMIT_PER_MIN if limit is None else limit))
    now = utc_now()
    count = mongo_db("moteur").logs.count_documents(
        {
            "ip": ip,
            "action": {"$ne": "blocked_request"},
            **time_since_filter(now - timedelta(minutes=1)),
        }
    )
    if count >= threshold:
        ev = create_alert_and_incident(
            regle="exces_requetes",
            gravite="moyenne",
            ip=ip,
            user_id=user_id,
            username=username,
            detail={"requetes_1min": count, "seuil": threshold},
            ban_ip_minutes=IP_BAN_MINUTES,
            suspend_user=False,
            motif=f"{count} requêtes en 1 min (seuil {threshold})",
        )
        await broadcast_event({"type": "alert", **ev})
        return ev
    return None


async def check_download_burst(ip: str, user: dict, last_file: str) -> dict | None:
    """Suspend le compte si 10 telechargements ou plus ont lieu en 2 min."""
    count = mongo_db("moteur").logs.count_documents(
        {
            "action": "download",
            "user": user["nom"],
            **time_since_filter(utc_now() - timedelta(minutes=DOWNLOAD_BURST_WINDOW_MIN)),
        }
    )
    if count < DOWNLOAD_BURST_THRESHOLD:
        return None
    ev = create_alert_and_incident(
        regle="telechargement_rafale",
        gravite="moyenne",
        ip=ip,
        user_id=user["id"],
        username=user["nom"],
        detail={"downloads_2min": count, "dernier_fichier": last_file},
        suspend_user=not user["protege"],
        motif=f"{count} téléchargements en {DOWNLOAD_BURST_WINDOW_MIN} min",
    )
    await broadcast_event({"type": "alert", **ev})
    return ev


async def evaluate_login(
    username: str,
    password: str,
    ip: str,
    create_session: bool = True,
    require_roles: tuple[str, ...] | None = None,
    rate_limit: int | None = None,
) -> dict:
    ban = check_ip_blocked(ip, role="site")
    if ban:
        log_event("blocked_request", ip, username, {"raison": ban["raison"], "ttl_sec": ban["ttl_sec"]}, role="site")
        return {
            "ok": False,
            "status_code": 403,
            "reason": "ip_blocked",
            "message": f"Accès refusé depuis {ip} ({ban['ttl_sec']} s restantes).",
            "ttl_sec": ban["ttl_sec"],
        }

    auth = verify_credentials(username, password)
    now = utc_now()
    mdb = mongo_db("moteur")

    if not auth["valid"]:
        log_event("login_fail", ip, username, {"cause": "identifiants_invalides"}, role="site")
        triggered = []

        # Regle 1 : 10 login_fail en 1 min depuis une IP -> blocage IP 15 min, SANS suspendre le compte
        fails_ip = mdb.logs.count_documents(
            {
                "action": "login_fail",
                "ip": ip,
                **time_since_filter(now - timedelta(minutes=BRUTE_FORCE_WINDOW_MIN)),
            }
        )
        if fails_ip >= BRUTE_FORCE_THRESHOLD and not check_ip_blocked(ip, role="moteur"):
            ev = create_alert_and_incident(
                regle="brute_force",
                gravite="critique",
                ip=ip,
                user_id=_find_user_id_for_incident(username),
                username=username,
                detail={"echecs_1min": fails_ip},
                ban_ip_minutes=IP_BAN_MINUTES,
                suspend_user=False,
                motif=f"{fails_ip} échecs de connexion en 1 min",
            )
            triggered.append(ev)
            await broadcast_event({"type": "alert", **ev})

        # Regle bonus : password spraying (>= 3 comptes distincts en 5 min depuis la meme IP)
        distinct_users = [
            u
            for u in mdb.logs.distinct(
                "user",
                {"action": "login_fail", "ip": ip, **time_since_filter(now - timedelta(minutes=5))},
            )
            if u
        ]
        if len(distinct_users) >= 3:
            already = mdb.alertes.count_documents(
                {"regle": "password_spraying", "ip": ip, **time_since_filter(now - timedelta(minutes=2))}
            )
            if already == 0 and not check_ip_blocked(ip, role="moteur"):
                ev = create_alert_and_incident(
                    regle="password_spraying",
                    gravite="critique",
                    ip=ip,
                    user_id=None,
                    username=username,
                    detail={"comptes_cibles": distinct_users},
                    ban_ip_minutes=IP_BAN_MINUTES,
                    suspend_user=False,
                    motif=f"Pulvérisation de mot de passe sur {len(distinct_users)} comptes",
                )
                triggered.append(ev)
                await broadcast_event({"type": "alert", **ev})

        # Regle 2 : trop de requetes en 1 min depuis une IP -> blocage IP 15 min
        rl_ev = await check_ip_rate_limit(
            ip,
            user_id=_find_user_id_for_incident(username),
            username=username,
            limit=rate_limit,
        )
        if rl_ev:
            triggered.append(rl_ev)

        return {
            "ok": False,
            "status_code": 401,
            "reason": "invalid_credentials",
            "message": AUTH_ERROR_MSG,
            "fails_1min": fails_ip,
            "triggered": triggered,
        }

    user = auth["user"]
    if user["statut"] == "suspendu":
        log_event("login_fail", ip, user["nom"], {"cause": "compte_suspendu"}, role="site")
        await check_ip_rate_limit(ip, user_id=user["id"], username=user["nom"], limit=rate_limit)
        return {
            "ok": False,
            "status_code": 403,
            "reason": "suspended",
            "message": "Ce compte est actuellement suspendu.",
        }

    if require_roles and user["role"] not in require_roles:
        return {
            "ok": False,
            "status_code": 403,
            "reason": "forbidden_role",
            "message": "Accès réservé aux analystes et administrateurs.",
        }

    log_event("login_ok", ip, user["nom"], {"role": user["role"]}, role="site")
    await check_ip_rate_limit(ip, user_id=user["id"], username=user["nom"], limit=rate_limit)

    # Regle 3 : login_ok apres >= 5 echecs en 10 min -> gravite critique, suspension + revocation sessions
    fails_user = mdb.logs.count_documents(
        {
            "action": "login_fail",
            "user": user["nom"],
            **time_since_filter(_failures_window_start(user["id"], now)),
        }
    )
    if fails_user >= LOGIN_AFTER_FAILS_THRESHOLD:
        if not user["protege"]:
            ev = create_alert_and_incident(
                regle="login_apres_echecs",
                gravite="critique",
                ip=ip,
                user_id=user["id"],
                username=user["nom"],
                detail={"echecs_avant_succes": fails_user},
                suspend_user=True,
                motif=f"Connexion réussie après {fails_user} échecs en 10 min",
            )
            await broadcast_event({"type": "alert", **ev})
            return {
                "ok": False,
                "status_code": 403,
                "reason": "auto_suspended",
                "message": "Ce compte a été suspendu automatiquement suite à une activité suspecte.",
                "triggered": [ev],
            }
        already = mdb.alertes.count_documents(
            {
                "regle": "login_apres_echecs",
                "utilisateur": user["nom"],
                **time_since_filter(now - timedelta(minutes=2)),
            }
        )
        if already == 0:
            ev = create_alert_and_incident(
                regle="login_apres_echecs",
                gravite="critique",
                ip=ip,
                user_id=user["id"],
                username=user["nom"],
                detail={"echecs_avant_succes": fails_user, "compte_protege": True},
                suspend_user=False,
                motif=f"Connexion réussie après {fails_user} échecs en 10 min (compte protégé non suspendu)",
            )
            await broadcast_event({"type": "alert", **ev})

    token = create_session_token(user["id"], ip) if create_session else None
    return {"ok": True, "status_code": 200, "token": token, "user": user}

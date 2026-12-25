import os
import time
from contextlib import contextmanager
from urllib.parse import quote_plus

import psycopg
from psycopg.rows import dict_row
from pymongo import MongoClient

from app.config import (
    MONGO_DB,
    MONGO_HOSTS,
    MONGO_RS,
    PG_DB,
    PG_HOST,
    PG_PORT,
    PG_REPLICA_HOST,
)
from app.graph import get_graph_store

_PG_ENV = {
    "site": ("assas_site", "PG_SITE_PASSWORD"),
    "moteur": ("assas_moteur", "PG_MOTEUR_PASSWORD"),
    "dashboard": ("assas_dashboard", "PG_DASHBOARD_PASSWORD"),
    "ia": ("assas_ia", "PG_IA_PASSWORD"),
    "bascule": ("assas_bascule", "PG_BASCULE_PASSWORD"),
}

_MONGO_ENV = {
    "site": ("assas_site", "MONGO_SITE_PASSWORD"),
    "moteur": ("assas_moteur", "MONGO_MOTEUR_PASSWORD"),
    "dashboard": ("assas_dashboard", "MONGO_DASHBOARD_PASSWORD"),
    "ia": ("assas_ia", "MONGO_IA_PASSWORD"),
}

_mongo_clients: dict[str, MongoClient] = {}


def _pg_creds(role: str) -> tuple[str, str]:
    user, env_key = _PG_ENV[role]
    pw = os.getenv(env_key)
    if not pw:
        raise RuntimeError(f"Variable d'environnement manquante : {env_key}")
    return user, pw


def _mongo_creds(role: str) -> tuple[str, str]:
    user, env_key = _MONGO_ENV[role]
    pw = os.getenv(env_key)
    if not pw:
        raise RuntimeError(f"Variable d'environnement manquante : {env_key}")
    return user, pw


def build_mongo_uri(role: str) -> str:
    user, password = _mongo_creds(role)
    return (
        f"mongodb://{quote_plus(user)}:{quote_plus(password)}@{MONGO_HOSTS}"
        f"/{MONGO_DB}?replicaSet={MONGO_RS}&authSource={MONGO_DB}&retryWrites=true&retryReads=true"
    )


# postgres-copie d'abord : c'est une copie en temps normal (donc ignoree pour ecrire),
# et c'est elle qui a les donnees a jour si elle a ete promue, meme si l'ancien chef revient.
_PG_ORDER = [h for h in (PG_REPLICA_HOST, PG_HOST) if h]
_PG_LEADER_TTL = 15
_pg_leader = {"host": None, "until": 0.0}


def _pg_open(role: str, host: str, timeout: int, session: str = "any"):
    user, password = _pg_creds(role)
    return psycopg.connect(
        host=host,
        port=PG_PORT,
        dbname=PG_DB,
        user=user,
        password=password,
        connect_timeout=timeout,
        target_session_attrs=session,
        row_factory=dict_row,
    )


def _pg_open_leader(role: str, timeout: int):
    """Ouvre une connexion sur le serveur qui accepte les ecritures."""
    known = _pg_leader["host"]
    hosts = list(_PG_ORDER)
    if known and time.monotonic() < _pg_leader["until"]:
        hosts = [known] + [h for h in hosts if h != known]
    error: Exception | None = None
    for host in hosts:
        try:
            conn = _pg_open(role, host, timeout, "read-write")
        except psycopg.OperationalError as e:
            error = e
            continue
        if host != known or time.monotonic() >= _pg_leader["until"]:
            _pg_leader.update(host=host, until=time.monotonic() + _PG_LEADER_TTL)
        return conn
    raise error or psycopg.OperationalError("Aucun serveur PostgreSQL configure")


@contextmanager
def pg_conn(role: str, host: str | None = None, timeout: int = 3, read_only: bool = False):
    """Connexion au chef PostgreSQL. Avec read_only, une copie suffit si le chef est en panne."""
    if host:
        conn = _pg_open(role, host, timeout)
    else:
        try:
            conn = _pg_open_leader(role, timeout)
        except psycopg.OperationalError:
            if not read_only:
                raise
            conn = _pg_open(role, PG_REPLICA_HOST, timeout)
    try:
        yield conn
    finally:
        conn.close()


class FailoverRefused(Exception):
    pass


def promote_replica() -> None:
    """La copie devient le chef, seulement si l'ancien chef ne repond plus (jamais deux chefs)."""
    for _ in range(2):
        try:
            _pg_open("dashboard", PG_HOST, 2).close()
        except psycopg.OperationalError:
            continue
        raise FailoverRefused("Le serveur postgres répond encore : la bascule est refusée.")
    try:
        conn = _pg_open("bascule", PG_REPLICA_HOST, 3)
    except psycopg.OperationalError as e:
        raise FailoverRefused("Le serveur postgres-copie ne répond pas.") from e
    with conn:
        if not conn.execute("SELECT pg_is_in_recovery() AS r").fetchone()["r"]:
            raise FailoverRefused("postgres-copie est déjà le chef.")
        if not conn.execute("SELECT pg_promote(true, 30) AS ok").fetchone()["ok"]:
            raise FailoverRefused("La bascule a échoué.")
    _pg_leader.update(host=None, until=0.0)


def mongo_db(role: str):
    if role not in _mongo_clients:
        _mongo_clients[role] = MongoClient(
            build_mongo_uri(role),
            serverSelectionTimeoutMS=3000,
            connectTimeoutMS=3000,
            socketTimeoutMS=5000,
        )
    return _mongo_clients[role][MONGO_DB]


def _probe_mongo_nodes() -> list[dict]:
    results = []
    for host in [h.strip() for h in MONGO_HOSTS.split(",") if h.strip()]:
        state = "hors ligne"
        try:
            with MongoClient(
                f"mongodb://{host}/admin",
                directConnection=True,
                serverSelectionTimeoutMS=1000,
                connectTimeoutMS=1000,
                socketTimeoutMS=1000,
            ) as c:
                info = c.admin.command("hello")
                if info.get("isWritablePrimary"):
                    state = "primaire"
                elif info.get("secondary"):
                    state = "secondaire"
                else:
                    state = "en ligne"
        except Exception:
            state = "hors ligne"
        results.append({"host": host, "state": state})
    return results


def cluster_health() -> dict:
    nodes_detail = _probe_mongo_nodes()
    online_count = sum(1 for n in nodes_detail if n["state"] != "hors ligne")
    primary_node = next((n["host"] for n in nodes_detail if n["state"] == "primaire"), None)

    health = {
        "postgres": {"primary": "offline", "replica": "offline"},
        "mongo": {
            "status": "rs0" if online_count == len(nodes_detail) else ("degrade" if online_count > 0 else "offline"),
            "primary": primary_node,
            "nodes": [n["host"] for n in nodes_detail if n["state"] != "hors ligne"],
            "nodes_detail": nodes_detail,
            "online": online_count,
            "total": len(nodes_detail),
        },
        "neo4j": get_graph_store().status(),
    }

    try:
        with pg_conn("dashboard", host=PG_HOST, timeout=2) as c:
            rec = c.execute("SELECT pg_is_in_recovery() AS r").fetchone()["r"]
            health["postgres"]["primary"] = "standby" if rec else "primary"
    except Exception:
        pass

    try:
        with pg_conn("dashboard", host=PG_REPLICA_HOST, timeout=2) as c:
            rec = c.execute("SELECT pg_is_in_recovery() AS r").fetchone()["r"]
            health["postgres"]["replica"] = "streaming" if rec else "promoted"
    except Exception:
        pass

    return health

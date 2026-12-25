"""Carte des attaques dans Neo4j.

Le graphe suit trois relations :
  (IP)-[A_TENTE]->(Compte)            echecs de connexion
  (IP)-[CONNECTE_A]->(Compte)         connexions reussies
  (Compte)-[A_TELECHARGE]->(Fichier)  fichiers recuperes, avec l'IP d'origine

L'ecriture se fait en arriere-plan : une panne de Neo4j ne bloque jamais le site.
Les logs MongoDB restent la reference, voir app/sync_graph.py pour reconstruire.
"""
import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from app import config

log = logging.getLogger("assas.graph")

_WRITE_QUERIES = {
    "login_fail": """
        MERGE (i:IP {adresse: $ip})
        MERGE (c:Compte {nom: $user})
        MERGE (i)-[r:A_TENTE]->(c)
        SET r.echecs = coalesce(r.echecs, 0) + 1, r.dernier = $date
    """,
    "login_ok": """
        MERGE (i:IP {adresse: $ip})
        MERGE (c:Compte {nom: $user})
        MERGE (i)-[r:CONNECTE_A]->(c)
        SET r.nombre = coalesce(r.nombre, 0) + 1, r.dernier = $date
    """,
    "download": """
        MERGE (c:Compte {nom: $user})
        MERGE (f:Fichier {nom: $fichier})
        MERGE (c)-[r:A_TELECHARGE {depuis: $ip}]->(f)
        SET r.nombre = coalesce(r.nombre, 0) + 1, r.dernier = $date
    """,
}

_LINKS_QUERY = """
    MATCH (a)-[r:A_TENTE|CONNECTE_A|A_TELECHARGE]->(b)
    RETURN labels(a)[0] AS source_type, coalesce(a.adresse, a.nom) AS source,
           type(r) AS relation, coalesce(r.echecs, r.nombre, 1) AS nombre,
           r.depuis AS depuis, r.dernier AS dernier,
           labels(b)[0] AS cible_type, coalesce(b.adresse, b.nom) AS cible
    ORDER BY coalesce(r.dernier, '') DESC
    LIMIT 200
"""

_MULTI_TARGETS_QUERY = """
    MATCH (i:IP)-[t:A_TENTE]->(c:Compte)
    WITH i, collect(c.nom) AS comptes, sum(t.echecs) AS echecs
    WHERE size(comptes) > 1
    RETURN i.adresse AS ip, comptes, echecs
    ORDER BY echecs DESC
    LIMIT 10
"""

# Un compte attaque, puis ouvert depuis une IP exterieure, puis des fichiers recuperes par cette IP
_STOLEN_FILES_QUERY = """
    MATCH (attaque:IP)-[:A_TENTE]->(c:Compte)<-[:CONNECTE_A]-(entree:IP)
    WHERE NOT entree.adresse STARTS WITH '10.'
      AND NOT entree.adresse STARTS WITH '172.28.'
      AND NOT entree.adresse STARTS WITH '127.'
    MATCH (c)-[d:A_TELECHARGE]->(f:Fichier)
    WHERE d.depuis = entree.adresse
    RETURN c.nom AS compte, entree.adresse AS ip_entree,
           collect(DISTINCT attaque.adresse) AS ips_attaque,
           collect(DISTINCT f.nom) AS fichiers
    LIMIT 10
"""


class NoOpGraphStore:
    enabled = False

    def status(self) -> dict:
        return {"enabled": False, "status": "inactif", "nodes_detail": []}

    def record(self, action: str, ip: str, user: str | None, detail: dict, date_iso: str) -> None:
        return None

    def read_map(self) -> dict:
        return {"liens": [], "ips_multi_comptes": [], "fichiers_exposes": []}


class Neo4jGraphStore:
    enabled = True
    _MAX_PENDING = 2000
    _STATUS_CACHE_SEC = 8

    def __init__(self):
        from neo4j import GraphDatabase

        servers = [h.strip().rsplit(":", 1) for h in config.NEO4J_HOSTS.split(",") if h.strip()]
        self._servers = [(host, int(port)) for host, port in servers]

        def driver(user_role: str, retry_sec: float):
            password = os.getenv(f"NEO4J_{user_role.upper()}_PASSWORD")
            if not password:
                raise RuntimeError(f"Variable d'environnement manquante : NEO4J_{user_role.upper()}_PASSWORD")
            host, port = self._servers[0]
            return GraphDatabase.driver(
                f"neo4j://{host}:{port}",
                auth=(f"assas_{user_role}", password),
                resolver=lambda _address: self._servers,
                connection_timeout=3,
                connection_acquisition_timeout=6,
                max_transaction_retry_time=retry_sec,
            )

        self._writer = driver("moteur", 20)
        self._reader = driver("dashboard", 3)
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="graph")
        self._pending = 0
        self._lock = threading.Lock()
        self._known: set[str] = set()
        self._known_at = 0.0
        self._status_cache: tuple[float, dict] | None = None

    # --- ecriture, compte assas_moteur ---
    def _is_known_account(self, user: str) -> bool:
        """Evite de remplir la carte avec les noms inventes par un attaquant."""
        if user not in self._known and time.monotonic() - self._known_at > 5:
            from app.db import pg_conn

            with pg_conn("moteur") as conn:
                self._known = {r["nom"] for r in conn.execute("SELECT nom FROM utilisateurs").fetchall()}
            self._known_at = time.monotonic()
        return user in self._known

    def record(self, action: str, ip: str, user: str | None, detail: dict, date_iso: str) -> None:
        if action not in _WRITE_QUERIES or not user or not ip:
            return
        fichier = (detail or {}).get("fichier")
        if action == "download" and not fichier:
            return
        with self._lock:
            if self._pending >= self._MAX_PENDING:
                log.warning("File Neo4j pleine : evenement ignore, relancer app.sync_graph plus tard")
                return
            self._pending += 1
        self._pool.submit(self._write, action, {"ip": ip, "user": user, "fichier": fichier, "date": date_iso})

    def _write(self, action: str, params: dict) -> None:
        try:
            if self._is_known_account(params["user"]):
                with self._writer.session(database="neo4j") as session:
                    session.execute_write(lambda tx: tx.run(_WRITE_QUERIES[action], **params).consume())
        except Exception as exc:
            log.warning("Ecriture Neo4j impossible (%s) : %s", action, exc)
        finally:
            with self._lock:
                self._pending -= 1

    def flush(self) -> None:
        self._pool.submit(lambda: None).result()

    # --- lecture, compte assas_dashboard ---
    def _read(self, query: str) -> list[dict]:
        with self._reader.session(database="neo4j") as session:
            return session.execute_read(lambda tx: tx.run(query).data())

    def read_map(self) -> dict:
        return {
            "liens": self._read(_LINKS_QUERY),
            "ips_multi_comptes": self._read(_MULTI_TARGETS_QUERY),
            "fichiers_exposes": self._read(_STOLEN_FILES_QUERY),
        }

    def status(self) -> dict:
        now = time.monotonic()
        if self._status_cache and now - self._status_cache[0] < self._STATUS_CACHE_SEC:
            return self._status_cache[1]
        states = {f"{h}:{p}": "hors ligne" for h, p in self._servers}
        try:
            with self._reader.session(database="system") as session:
                rows = session.run(
                    "SHOW DATABASES YIELD name, address, writer, currentStatus "
                    "WHERE name = 'neo4j' RETURN address, writer, currentStatus"
                ).data()
            for r in rows:
                if r["address"] in states and r["currentStatus"] == "online":
                    states[r["address"]] = "primaire" if r["writer"] else "secondaire"
        except Exception as exc:
            log.warning("Etat Neo4j indisponible : %s", exc)
        online = sum(1 for s in states.values() if s != "hors ligne")
        total = len(states)
        result = {
            "enabled": True,
            "status": "ok" if online == total else ("degrade" if online else "offline"),
            "nodes_detail": [{"host": h, "state": s} for h, s in states.items()],
            "online": online,
            "total": total,
        }
        self._status_cache = (now, result)
        return result


_store = None
_store_lock = threading.Lock()


def get_graph_store():
    global _store
    with _store_lock:
        if _store is None:
            _store = Neo4jGraphStore() if config.NEO4J_ENABLED else NoOpGraphStore()
        return _store

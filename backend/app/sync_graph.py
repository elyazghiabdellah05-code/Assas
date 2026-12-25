"""Reconstruit la carte Neo4j a partir des logs MongoDB.

A lancer si Neo4j est reste longtemps en panne :
    docker compose exec backend python -m app.sync_graph
Les compteurs sont recalcules, donc on peut le relancer sans creer de doublons.
"""
from app.db import mongo_db, pg_conn
from app.graph import get_graph_store

QUERIES = {
    "login_fail": "MERGE (i:IP {adresse: l.ip}) MERGE (c:Compte {nom: l.user}) "
                  "MERGE (i)-[r:A_TENTE]->(c) SET r.echecs = l.n, r.dernier = l.date",
    "login_ok": "MERGE (i:IP {adresse: l.ip}) MERGE (c:Compte {nom: l.user}) "
                "MERGE (i)-[r:CONNECTE_A]->(c) SET r.nombre = l.n, r.dernier = l.date",
    "download": "MERGE (c:Compte {nom: l.user}) MERGE (f:Fichier {nom: l.fichier}) "
                "MERGE (c)-[r:A_TELECHARGE {depuis: l.ip}]->(f) SET r.nombre = l.n, r.dernier = l.date",
}


def grouped_logs(action: str, known: set[str]) -> list[dict]:
    rows = mongo_db("moteur").logs.aggregate(
        [
            {"$match": {"action": action, "user": {"$in": sorted(known)}}},
            {
                "$group": {
                    "_id": {"ip": "$ip", "user": "$user", "fichier": "$detail.fichier" if action == "download" else None},
                    "n": {"$sum": 1},
                    "date": {"$max": "$date"},
                }
            },
        ]
    )
    out = [{**r["_id"], "n": r["n"], "date": r["date"].isoformat() if r["date"] else ""} for r in rows]
    return [r for r in out if action != "download" or r.get("fichier")]


def main() -> None:
    store = get_graph_store()
    if not store.enabled:
        raise SystemExit("Neo4j est desactive (NEO4J_ENABLED=false).")
    with pg_conn("moteur") as conn:
        known = {r["nom"] for r in conn.execute("SELECT nom FROM utilisateurs").fetchall()}
    for action, query in QUERIES.items():
        rows = grouped_logs(action, known)
        with store._writer.session(database="neo4j") as session:
            session.execute_write(lambda tx: tx.run(f"UNWIND $rows AS l {query}", rows=rows).consume())
        print(f"{action} : {len(rows)} lien(s)")


if __name__ == "__main__":
    main()

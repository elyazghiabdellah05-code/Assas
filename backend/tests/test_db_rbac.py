import os
import unittest
from urllib.parse import parse_qs, urlparse

import psycopg
from pymongo import MongoClient
from pymongo.errors import OperationFailure

from app.config import MONGO_HOSTS, PG_DB, PG_HOST, PG_PORT
from app.db import build_mongo_uri
from app.graph import NoOpGraphStore, get_graph_store


def _pg_connect(user: str, env_key: str):
    return psycopg.connect(
        host=PG_HOST,
        port=PG_PORT,
        dbname=PG_DB,
        user=user,
        password=os.environ[env_key],
        connect_timeout=3,
    )


def _mongo_connect(role: str):
    return MongoClient(build_mongo_uri(role), serverSelectionTimeoutMS=3000)


class TestDbRbacAndFoundations(unittest.TestCase):
    def test_mongo_uri_has_three_hosts_rs0_and_retry_writes(self):
        uri = build_mongo_uri("dashboard")
        parsed = urlparse(uri)
        qs = parse_qs(parsed.query)
        self.assertEqual(qs.get("replicaSet"), ["rs0"])
        self.assertEqual(qs.get("retryWrites"), ["true"])
        hosts = parsed.netloc.split("@")[-1].split(",")
        self.assertEqual(len(hosts), len([h for h in MONGO_HOSTS.split(",") if h.strip()]))
        self.assertGreaterEqual(len(hosts), 3)

    def test_graph_store_noop_by_default(self):
        gs = get_graph_store()
        self.assertIsInstance(gs, NoOpGraphStore)
        st = gs.status()
        self.assertFalse(st["enabled"])
        self.assertEqual(st["status"], "inactif")

    def test_pg_dashboard_cannot_read_password_or_delete(self):
        with _pg_connect("assas_dashboard", "PG_DASHBOARD_PASSWORD") as conn:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                conn.execute("SELECT mot_de_passe FROM utilisateurs LIMIT 1")
            conn.rollback()
            for table in ("incidents", "actions", "utilisateurs"):
                with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                    conn.execute(f"DELETE FROM {table} WHERE id = -999999")
                conn.rollback()

    def test_pg_moteur_cannot_delete_and_cannot_suspend_protected_admin(self):
        with _pg_connect("assas_moteur", "PG_MOTEUR_PASSWORD") as conn:
            for table in ("incidents", "actions", "utilisateurs", "sessions"):
                with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                    conn.execute(f"DELETE FROM {table} WHERE id = -999999")
                conn.rollback()
            with self.assertRaises(psycopg.errors.CheckViolation):
                conn.execute("UPDATE utilisateurs SET statut = 'suspendu' WHERE nom = 'admin'")
            conn.rollback()

    def test_pg_site_has_minimal_auth_rights_only(self):
        with _pg_connect("assas_site", "PG_SITE_PASSWORD") as conn:
            row = conn.execute(
                "SELECT u.nom, r.nom, length(u.mot_de_passe) FROM utilisateurs u JOIN roles r ON r.id = u.role_id WHERE u.nom = 'analyste'"
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row[1], "analyste")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                conn.execute("SELECT id FROM incidents LIMIT 1")
            conn.rollback()
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                conn.execute("UPDATE utilisateurs SET statut = 'suspendu' WHERE nom = 'sara'")
            conn.rollback()
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                conn.execute("DELETE FROM sessions WHERE id = -999999")
            conn.rollback()

    def test_mongo_dashboard_cannot_list_indexes(self):
        with _mongo_connect("dashboard") as client:
            with self.assertRaises(OperationFailure) as ctx:
                client["assas"]["ip_bloquees"].index_information()
            self.assertEqual(ctx.exception.code, 13)

    def test_mongo_dashboard_no_delete_no_log_insert(self):
        with _mongo_connect("dashboard") as client:
            db = client["assas"]
            with self.assertRaises(OperationFailure) as ctx:
                db["logs"].insert_one({"ts": 1, "action": "x", "ip": "1.2.3.4"})
            self.assertEqual(ctx.exception.code, 13)
            for col in ("logs", "alertes", "ip_bloquees"):
                with self.assertRaises(OperationFailure) as ctx:
                    db[col].delete_one({"_id": "rbac-test-never-exists"})
                self.assertEqual(ctx.exception.code, 13)

    def test_mongo_moteur_no_delete(self):
        with _mongo_connect("moteur") as client:
            db = client["assas"]
            for col in ("logs", "alertes", "ip_bloquees"):
                with self.assertRaises(OperationFailure) as ctx:
                    db[col].delete_one({"_id": "rbac-test-never-exists"})
                self.assertEqual(ctx.exception.code, 13)

    def test_mongo_ia_strictly_readonly(self):
        with _mongo_connect("ia") as client:
            db = client["assas"]
            self.assertIsNotNone(db["logs"].find_one({}, {"_id": 1}) or True)
            with self.assertRaises(OperationFailure) as ctx:
                db["alertes"].insert_one({"ip": "1.2.3.4"})
            self.assertEqual(ctx.exception.code, 13)
            with self.assertRaises(OperationFailure) as ctx:
                db["ip_bloquees"].insert_one({"ip": "1.2.3.4"})
            self.assertEqual(ctx.exception.code, 13)
            for col in ("logs", "alertes", "ip_bloquees"):
                with self.assertRaises(OperationFailure) as ctx:
                    db[col].delete_one({"_id": "rbac-test-never-exists"})
                self.assertEqual(ctx.exception.code, 13)

    def test_mongo_site_minimal_rights(self):
        with _mongo_connect("site") as client:
            db = client["assas"]
            # Lecture ip_bloquees autorisee
            self.assertIn(db["ip_bloquees"].find_one({"ip": "198.51.100.254"}), (None,))
            # Lecture logs/alertes et ecriture ip_bloquees refusees
            for col in ("logs", "alertes"):
                with self.assertRaises(OperationFailure) as ctx:
                    db[col].find_one({})
                self.assertEqual(ctx.exception.code, 13)
            with self.assertRaises(OperationFailure) as ctx:
                db["ip_bloquees"].insert_one({"ip": "198.51.100.254"})
            self.assertEqual(ctx.exception.code, 13)
            with self.assertRaises(OperationFailure) as ctx:
                db["logs"].delete_one({"_id": "rbac-test-never-exists"})
            self.assertEqual(ctx.exception.code, 13)


if __name__ == "__main__":
    unittest.main(verbosity=2)

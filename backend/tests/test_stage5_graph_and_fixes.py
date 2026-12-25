import asyncio
import json
import unittest
import urllib.error
import urllib.request

from app import graph
from app.db import pg_conn
from app.graph import Neo4jGraphStore, NoOpGraphStore
from app.services import siem
from app.services.documents import build_pdf

BASE = "http://127.0.0.1:8000"
YOUSSEF = ("youssef", "Youssef-demo-2026")


def _reactivate(username: str) -> None:
    with pg_conn("dashboard") as conn:
        conn.execute("UPDATE utilisateurs SET statut = 'actif' WHERE nom = %s", (username,))
        inc = conn.execute(
            "SELECT i.id FROM incidents i JOIN utilisateurs u ON u.id = i.utilisateur_id "
            "WHERE u.nom = %s ORDER BY i.id DESC LIMIT 1",
            (username,),
        ).fetchone()
        if inc:
            conn.execute(
                "INSERT INTO actions (incident_id, type, auteur, motif) VALUES (%s, 'reactivation', 'test', 'test')",
                (inc["id"],),
            )
        conn.commit()


class _FakeResult:
    def consume(self):
        return None


class _FakeSession:
    def __init__(self, calls):
        self.calls = calls

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def run(self, query, **params):
        self.calls.append((query, params))
        return _FakeResult()

    def execute_write(self, fn):
        return fn(self)


class _FakeDriver:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def session(self, **_):
        if self.fail:
            raise ConnectionError("Neo4j arrete")
        return _FakeSession(self.calls)


def _store(driver) -> Neo4jGraphStore:
    store = Neo4jGraphStore.__new__(Neo4jGraphStore)
    store._writer = driver
    store._pool = graph.ThreadPoolExecutor(max_workers=1)
    store._pending = 0
    store._lock = graph.threading.Lock()
    store._known = set()
    store._known_at = -100.0
    return store


class TestGraphStore(unittest.TestCase):
    def test_records_known_accounts_only(self):
        driver = _FakeDriver()
        store = _store(driver)
        store.record("login_fail", "203.0.113.1", "sara", {}, "2026-12-24T10:00:00+00:00")
        store.record("login_fail", "203.0.113.1", "nom_invente", {}, "2026-12-24T10:00:01+00:00")
        store.record("download", "203.0.113.1", "sara", {"fichier": "a.pdf"}, "2026-12-24T10:00:02+00:00")
        store.record("blocked_request", "203.0.113.1", "sara", {}, "2026-12-24T10:00:03+00:00")
        store.flush()
        self.assertEqual(len(driver.calls), 2)
        self.assertIn("A_TENTE", driver.calls[0][0])
        self.assertEqual(driver.calls[1][1]["fichier"], "a.pdf")

    def test_neo4j_down_never_breaks_the_site(self):
        store = _store(_FakeDriver(fail=True))
        store.record("login_ok", "10.0.0.1", "sara", {}, "2026-12-24T10:00:00+00:00")
        store.flush()
        self.assertEqual(store._pending, 0)

    def test_noop_map_is_empty(self):
        self.assertEqual(NoOpGraphStore().read_map()["liens"], [])


class TestFixes(unittest.TestCase):
    def tearDown(self):
        _reactivate(YOUSSEF[0])
        siem.unblock_ip_mongo("203.0.113.71")

    def test_reactivated_account_can_log_in_again(self):
        async def scenario():
            _reactivate(YOUSSEF[0])
            for _ in range(siem.LOGIN_AFTER_FAILS_THRESHOLD):
                await siem.evaluate_login(YOUSSEF[0], "faux", "203.0.113.71", create_session=False)
            first = await siem.evaluate_login(*YOUSSEF, "198.51.100.71", create_session=False)
            _reactivate(YOUSSEF[0])
            second = await siem.evaluate_login(*YOUSSEF, "10.0.0.22", create_session=False)
            return first, second

        first, second = asyncio.run(scenario())
        self.assertEqual(first["reason"], "auto_suspended")
        self.assertTrue(second["ok"], second)

    def test_pdf_is_a_pdf(self):
        pdf = build_pdf("Titre (essai)", ["Catégorie : Fiscalité"])
        self.assertTrue(pdf.startswith(b"%PDF-1.4") and pdf.rstrip().endswith(b"%%EOF"))
        self.assertIn(b"\\(essai\\)", pdf)

    def test_graph_route_requires_login(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(f"{BASE}/api/dashboard/graph")
        self.assertEqual(ctx.exception.code, 401)

    def test_mode_is_public_and_minimal(self):
        self.assertEqual(set(json.load(urllib.request.urlopen(f"{BASE}/api/mode"))), {"demo_mode"})


if __name__ == "__main__":
    unittest.main()

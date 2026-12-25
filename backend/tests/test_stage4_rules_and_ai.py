import json
import random
import time
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from app.services import ai, siem

BASE = "http://127.0.0.1:8000"


def _http(method: str, path: str, body: dict | None = None, headers: dict | None = None, cookies: dict | None = None):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    if cookies:
        hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    req = urllib.request.Request(BASE + path, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw = r.read().decode("utf-8")
            return r.status, r.headers.get_all("Set-Cookie") or [], json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        return e.code, e.headers.get_all("Set-Cookie") or [], json.loads(raw) if raw else None


def _cookie(set_cookies: list[str], name: str) -> str | None:
    for h in set_cookies:
        first = h.split(";", 1)[0].strip()
        if first.startswith(f"{name}="):
            return first.split("=", 1)[1]
    return None


def _fake_mongo_for_logs(logs: list[dict], blocked: list[dict] | None = None):
    mdb = MagicMock()
    cur_logs = MagicMock()
    cur_logs.limit.return_value = logs
    mdb.logs.find.return_value = cur_logs
    mdb.ip_bloquees.find.return_value = blocked or []
    return mdb


class TestStage4RulesAndAi(unittest.IsolatedAsyncioTestCase):
    async def test_brute_force_triggers_at_10_in_1min_without_suspension(self):
        fake_mdb = MagicMock()
        fake_mdb.logs.distinct.return_value = ["sara"]
        fake_mdb.alertes.count_documents.return_value = 0

        with (
            patch.object(siem, "check_ip_blocked", return_value=None),
            patch.object(siem, "verify_credentials", return_value={"valid": False, "user": None}),
            patch.object(siem, "log_event"),
            patch.object(siem, "mongo_db", return_value=fake_mdb),
            patch.object(siem, "_find_user_id_for_incident", return_value=3),
            patch.object(siem, "broadcast_event") as mock_bc,
            patch.object(siem, "create_alert_and_incident", return_value={"incident_id": 1, "regle": "brute_force"}) as mock_inc,
        ):
            # 9 echecs : pas de blocage ni incident
            fake_mdb.logs.count_documents.side_effect = [9, 9]
            res9 = await siem.evaluate_login("sara", "bad", "203.0.113.10", rate_limit=20)
            self.assertEqual(res9["status_code"], 401)
            mock_inc.assert_not_called()

            # 10e echec : brute_force critique, IP bloquee 15 min, compte NON suspendu
            fake_mdb.logs.count_documents.side_effect = [10, 10]
            res10 = await siem.evaluate_login("sara", "bad", "203.0.113.10", rate_limit=20)
            self.assertEqual(res10["status_code"], 401)
            mock_inc.assert_called_once()
            kw = mock_inc.call_args.kwargs
            self.assertEqual(kw["regle"], "brute_force")
            self.assertEqual(kw["gravite"], "critique")
            self.assertEqual(kw["ban_ip_minutes"], 15)
            self.assertFalse(kw["suspend_user"])
            mock_bc.assert_awaited_once()

    async def test_rate_limit_blocks_ip_at_threshold(self):
        fake_mdb = MagicMock()
        with (
            patch.object(siem, "check_ip_blocked", return_value=None),
            patch.object(siem, "mongo_db", return_value=fake_mdb),
            patch.object(siem, "broadcast_event") as mock_bc,
            patch.object(siem, "create_alert_and_incident", return_value={"incident_id": 2, "regle": "exces_requetes"}) as mock_inc,
        ):
            fake_mdb.logs.count_documents.return_value = 19
            self.assertIsNone(await siem.check_ip_rate_limit("203.0.113.20", limit=20))
            mock_inc.assert_not_called()

            fake_mdb.logs.count_documents.return_value = 20
            ev = await siem.check_ip_rate_limit("203.0.113.20", limit=20)
            self.assertIsNotNone(ev)
            kw = mock_inc.call_args.kwargs
            self.assertEqual(kw["regle"], "exces_requetes")
            self.assertEqual(kw["ban_ip_minutes"], 15)
            self.assertFalse(kw["suspend_user"])
            mock_bc.assert_awaited_once()

    async def test_login_after_fails_threshold_5_critical_and_admin_protected(self):
        fake_mdb = MagicMock()
        fake_mdb.alertes.count_documents.return_value = 0

        sara_auth = {"valid": True, "user": {"id": 3, "nom": "sara", "role": "client", "statut": "actif", "protege": False}}
        admin_auth = {"valid": True, "user": {"id": 1, "nom": "admin", "role": "admin", "statut": "actif", "protege": True}}

        with (
            patch.object(siem, "check_ip_blocked", return_value=None),
            patch.object(siem, "log_event"),
            patch.object(siem, "check_ip_rate_limit", return_value=None),
            patch.object(siem, "create_session_token", return_value="tok-ok"),
            patch.object(siem, "mongo_db", return_value=fake_mdb),
            patch.object(siem, "broadcast_event"),
            patch.object(siem, "create_alert_and_incident", return_value={"incident_id": 3, "regle": "login_apres_echecs"}) as mock_inc,
        ):
            # 4 echecs -> connexion autorisee
            fake_mdb.logs.count_documents.return_value = 4
            with patch.object(siem, "verify_credentials", return_value=sara_auth):
                res4 = await siem.evaluate_login("sara", "soleil123", "203.0.113.30")
            self.assertTrue(res4["ok"])
            mock_inc.assert_not_called()

            # 5 echecs sur sara -> gravite critique, suspension + revocation sessions
            fake_mdb.logs.count_documents.return_value = 5
            with patch.object(siem, "verify_credentials", return_value=sara_auth):
                res5 = await siem.evaluate_login("sara", "soleil123", "203.0.113.30")
            self.assertFalse(res5["ok"])
            self.assertEqual(res5["status_code"], 403)
            self.assertEqual(res5["reason"], "auto_suspended")
            kw = mock_inc.call_args.kwargs
            self.assertEqual(kw["regle"], "login_apres_echecs")
            self.assertEqual(kw["gravite"], "critique")
            self.assertTrue(kw["suspend_user"])

            # 5 echecs sur admin (protege=True) -> connexion reste permise, jamais suspendu
            mock_inc.reset_mock()
            fake_mdb.logs.count_documents.return_value = 5
            with patch.object(siem, "verify_credentials", return_value=admin_auth):
                res_admin = await siem.evaluate_login("admin", "Admin-demo-2026", "203.0.113.30")
            self.assertTrue(res_admin["ok"])
            kw_adm = mock_inc.call_args.kwargs
            self.assertEqual(kw_adm["gravite"], "critique")
            self.assertFalse(kw_adm["suspend_user"])

    def test_ai_insufficient_data_invents_nothing(self):
        now = datetime.now(timezone.utc)
        sample = [
            {"date": now, "action": "login_ok", "ip": "192.0.2.1", "user": "sara", "volume_mo": 0.1},
            {"date": now, "action": "login_ok", "ip": "192.0.2.2", "user": "youssef", "volume_mo": 0.2},
        ]
        with patch.object(ai, "mongo_db", return_value=_fake_mongo_for_logs(sample)):
            res = ai.run_isolation_forest(hours=24)
        self.assertEqual(res["status"], "donnees_insuffisantes")
        self.assertFalse(res["sufficient_data"])
        self.assertEqual(res["baseline"], "donnees_reelles_uniquement")
        for row in res["ips"] + res["users"]:
            self.assertIsNone(row["risk"])
            self.assertEqual(row["verdict"], "indetermine")

    def test_ai_scores_both_ips_and_users_from_real_data(self):
        now = datetime.now(timezone.utc)
        logs = []
        # 5 IP et utilisateurs normaux
        for i in range(1, 6):
            logs.append({"date": now, "action": "login_ok", "ip": f"192.0.2.{i}", "user": f"user{i}", "volume_mo": 0.2})
            logs.append({"date": now, "action": "download", "ip": f"192.0.2.{i}", "user": f"user{i}", "volume_mo": 0.3})
        # 1 IP et utilisateur tres anomalique
        for _ in range(18):
            logs.append({"date": now - timedelta(minutes=1), "action": "login_fail", "ip": "203.0.113.99", "user": "intrus_test", "volume_mo": 0.0})
        for _ in range(12):
            logs.append({"date": now, "action": "download", "ip": "203.0.113.99", "user": "intrus_test", "volume_mo": 2.5})

        with patch.object(ai, "mongo_db", return_value=_fake_mongo_for_logs(logs)):
            res = ai.run_isolation_forest(hours=24)
        self.assertEqual(res["status"], "ok")
        self.assertTrue(res["sufficient_data"])
        self.assertEqual(res["ips"][0]["ip"], "203.0.113.99")
        self.assertGreaterEqual(res["ips"][0]["risk"], 75)
        self.assertEqual(res["users"][0]["user"], "intrus_test")
        self.assertGreaterEqual(res["users"][0]["risk"], 75)
        self.assertIn(res["ips"][0]["verdict"], ("critique", "suspect"))
        self.assertIn(res["users"][0]["verdict"], ("critique", "suspect"))

    def test_live_reactivate_requires_motif(self):
        st, sc, _ = _http(
            "POST",
            "/api/dashboard/auth/login",
            {"username": "analyste", "password": "Analyste-demo-2026", "demo_ip": "192.0.2.230"},
        )
        self.assertEqual(st, 200)
        cookies = {
            "assas_console_session": _cookie(sc, "assas_console_session"),
            "assas_csrf": _cookie(sc, "assas_csrf"),
        }
        hdrs = {"X-CSRF-Token": cookies["assas_csrf"]}
        try:
            for payload in (None, {}, {"motif": ""}, {"motif": "   "}, {"motif": "ok"}):
                code, _, data = _http("POST", "/api/dashboard/users/999999/reactivate", payload, headers=hdrs, cookies=cookies)
                self.assertEqual(code, 400, f"Attendu 400 pour {payload}, recu {code}: {data}")
                self.assertIn("motif", data["detail"].lower())

            # Motif valide sur ID inexistant -> 404 (passe bien la validation)
            code404, _, _ = _http(
                "POST",
                "/api/dashboard/users/999999/reactivate",
                {"motif": "Vérification effectuée par l'analyste"},
                headers=hdrs,
                cookies=cookies,
            )
            self.assertEqual(code404, 404)
        finally:
            _http("POST", "/api/dashboard/auth/logout", headers=hdrs, cookies=cookies)

    def test_live_ai_endpoint_and_real_brute_force_ban(self):
        # 1) Verifier /api/dashboard/ai (Mongo assas_ia seul + double liste ips/users)
        st, sc, _ = _http(
            "POST",
            "/api/dashboard/auth/login",
            {"username": "analyste", "password": "Analyste-demo-2026", "demo_ip": "192.0.2.231"},
        )
        self.assertEqual(st, 200)
        cookies = {
            "assas_console_session": _cookie(sc, "assas_console_session"),
            "assas_csrf": _cookie(sc, "assas_csrf"),
        }
        hdrs = {"X-CSRF-Token": cookies["assas_csrf"]}
        try:
            st_ai, _, data_ai = _http("GET", "/api/dashboard/ai?hours=24", cookies=cookies)
            self.assertEqual(st_ai, 200)
            self.assertEqual(data_ai["baseline"], "donnees_reelles_uniquement")
            self.assertIn("ips", data_ai)
            self.assertIn("users", data_ai)
            self.assertIn("status", data_ai)

            # 2) Test reel du blocage brute-force a 10 echecs/1 min sur IP isolee + compte fictif unique
            ip = f"203.0.113.{random.randint(100, 220)}"
            target = f"bf_probe_{int(time.time())}"
            try:
                for i in range(1, 11):
                    c, _, body = _http(
                        "POST",
                        "/api/site/auth/login",
                        {"username": target, "password": "wrong", "demo_ip": ip},
                    )
                    self.assertEqual(c, 401, f"Tentative {i} attendue 401, recu {c}: {body}")
                # 11e requete -> bloquee HTTP 403 par MongoDB ip_bloquees
                c11, _, body11 = _http(
                    "POST",
                    "/api/site/auth/login",
                    {"username": target, "password": "wrong", "demo_ip": ip},
                )
                self.assertEqual(c11, 403)
                self.assertEqual(body11["reason"], "ip_blocked")
            finally:
                siem.unblock_ip_mongo(ip)
        finally:
            _http("POST", "/api/dashboard/auth/logout", headers=hdrs, cookies=cookies)


if __name__ == "__main__":
    unittest.main(verbosity=2)

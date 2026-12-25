import json
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from app.db import mongo_db, pg_conn
from app.services.siem import (
    AUTH_ERROR_MSG,
    block_ip,
    check_ip_blocked,
    log_event,
    unblock_ip_mongo,
)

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


def _parse_cookie_value(set_cookies: list[str], name: str) -> tuple[str | None, str | None]:
    for header in set_cookies:
        parts = [p.strip() for p in header.split(";")]
        if parts and parts[0].startswith(f"{name}="):
            return parts[0].split("=", 1)[1], header
    return None, None


def _pick_active_client() -> tuple[str, str] | None:
    creds = [("sara", "soleil123"), ("youssef", "Youssef-demo-2026")]
    with pg_conn("dashboard") as conn:
        active = {
            r["nom"]
            for r in conn.execute("SELECT nom FROM utilisateurs WHERE statut = 'actif'").fetchall()
        }
    for u, p in creds:
        if u in active:
            return u, p
    return None


class TestStage2LogsBansAndAuth(unittest.TestCase):
    def test_log_event_writes_date_ts_and_volume_mo(self):
        marker = f"stage2-{int(datetime.now(timezone.utc).timestamp())}"
        log_event(
            "download",
            "198.51.100.250",
            "sara",
            {"marker": marker},
            volume_mo=1.25,
            role="site",
        )
        doc = mongo_db("dashboard").logs.find_one({"detail.marker": marker})
        self.assertIsNotNone(doc)
        self.assertIsInstance(doc["date"], datetime)
        self.assertIsInstance(doc["ts"], datetime)
        self.assertEqual(doc["volume_mo"], 1.25)
        self.assertEqual(doc["action"], "download")

    def test_ip_bloquees_active_logical_expiration_and_unblock(self):
        ip = "198.51.100.251"
        block_ip(ip, "test_stage2", minutes=5)
        active = check_ip_blocked(ip, role="site")
        self.assertIsNotNone(active)
        self.assertGreater(active["ttl_sec"], 0)
        self.assertEqual(active["raison"], "test_stage2")

        past = datetime.now(timezone.utc) - timedelta(seconds=5)
        mongo_db("moteur").ip_bloquees.update_one({"ip": ip}, {"$set": {"expire_le": past}})
        self.assertIsNone(check_ip_blocked(ip, role="site"))

        block_ip(ip, "test_stage2_unblock", minutes=5)
        self.assertIsNotNone(check_ip_blocked(ip, role="dashboard"))
        modified = unblock_ip_mongo(ip)
        self.assertEqual(modified, 1)
        self.assertIsNone(check_ip_blocked(ip, role="site"))

    def test_internal_verify_blocks_proxy_headers_and_checks_roles(self):
        st, _, _ = _http(
            "POST",
            "/internal/site/verify",
            {"username": "analyste", "password": "Analyste-demo-2026"},
            headers={"X-Forwarded-For": "203.0.113.10"},
        )
        self.assertEqual(st, 403)

        st_ok, _, data_ok = _http(
            "POST",
            "/internal/site/verify",
            {"username": "analyste", "password": "Analyste-demo-2026", "require_roles": ["admin", "analyste"]},
        )
        self.assertEqual(st_ok, 200)
        self.assertTrue(data_ok["ok"])
        self.assertEqual(data_ok["user"]["role"], "analyste")
        self.assertNotIn("mot_de_passe", data_ok["user"])

        st_u, _, data_u = _http("POST", "/internal/site/verify", {"username": "inexistant_xyz", "password": "wrong"})
        st_p, _, data_p = _http("POST", "/internal/site/verify", {"username": "analyste", "password": "wrong"})
        self.assertEqual(st_u, 401)
        self.assertEqual(st_p, 401)
        self.assertEqual(data_u["detail"], AUTH_ERROR_MSG)
        self.assertEqual(data_p["detail"], AUTH_ERROR_MSG)

        client = _pick_active_client()
        if client:
            u, p = client
            st_role, _, _ = _http(
                "POST",
                "/internal/site/verify",
                {"username": u, "password": p, "require_roles": ["admin", "analyste"]},
            )
            self.assertEqual(st_role, 403)

    def test_separate_cookies_httponly_samesite_and_generic_error(self):
        st1, _, d1 = _http("POST", "/api/site/auth/login", {"username": "inconnu_s2", "password": "bad", "demo_ip": "192.0.2.250"})
        st2, _, d2 = _http("POST", "/api/site/auth/login", {"username": "analyste", "password": "bad", "demo_ip": "192.0.2.250"})
        self.assertEqual(st1, 401)
        self.assertEqual(st2, 401)
        self.assertEqual(d1["message"], AUTH_ERROR_MSG)
        self.assertEqual(d2["message"], AUTH_ERROR_MSG)

        st_c, sc_c, _ = _http(
            "POST",
            "/api/dashboard/auth/login",
            {"username": "analyste", "password": "Analyste-demo-2026", "demo_ip": "192.0.2.251"},
        )
        self.assertEqual(st_c, 200)
        tok_c, hdr_c = _parse_cookie_value(sc_c, "assas_console_session")
        csrf_tok, _ = _parse_cookie_value(sc_c, "assas_csrf")
        self.assertIsNotNone(tok_c)
        self.assertIsNotNone(csrf_tok)
        self.assertIn("httponly", hdr_c.lower())
        self.assertIn("samesite=lax", hdr_c.lower())

        client = _pick_active_client()
        cookies = {"assas_console_session": tok_c, "assas_csrf": csrf_tok}
        if client:
            u, p = client
            st_ref, _, _ = _http(
                "POST",
                "/api/dashboard/auth/login",
                {"username": u, "password": p, "demo_ip": "192.0.2.252"},
            )
            self.assertEqual(st_ref, 403)

            st_s, sc_s, _ = _http(
                "POST",
                "/api/site/auth/login",
                {"username": u, "password": p, "demo_ip": "192.0.2.252"},
            )
            self.assertEqual(st_s, 200)
            tok_s, hdr_s = _parse_cookie_value(sc_s, "assas_site_session")
            new_csrf, _ = _parse_cookie_value(sc_s, "assas_csrf")
            if new_csrf:
                cookies["assas_csrf"] = new_csrf
            self.assertIsNotNone(tok_s)
            self.assertIn("httponly", hdr_s.lower())
            self.assertIn("samesite=lax", hdr_s.lower())
            cookies["assas_site_session"] = tok_s

            st_ms, _, ms = _http("GET", "/api/site/auth/me", cookies=cookies)
            st_mc, _, mc = _http("GET", "/api/dashboard/auth/me", cookies=cookies)
            self.assertEqual(st_ms, 200)
            self.assertEqual(ms["user"]["nom"], u)
            self.assertEqual(st_mc, 200)
            self.assertEqual(mc["user"]["nom"], "analyste")

            st_lo, _, _ = _http(
                "POST",
                "/api/site/auth/logout",
                cookies=cookies,
                headers={"X-CSRF-Token": cookies["assas_csrf"]},
            )
            self.assertEqual(st_lo, 200)
            st_ms2, _, _ = _http("GET", "/api/site/auth/me", cookies=cookies)
            st_mc2, _, _ = _http("GET", "/api/dashboard/auth/me", cookies=cookies)
            self.assertEqual(st_ms2, 401)
            self.assertEqual(st_mc2, 200)

        st_ov, _, ov = _http("GET", "/api/dashboard/overview", cookies=cookies)
        self.assertEqual(st_ov, 200)
        for usr in ov["users"]:
            self.assertNotIn("mot_de_passe", usr)

        st_lo_c, _, _ = _http(
            "POST",
            "/api/dashboard/auth/logout",
            cookies=cookies,
            headers={"X-CSRF-Token": cookies["assas_csrf"]},
        )
        self.assertEqual(st_lo_c, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)

import json
import unittest
import urllib.error
import urllib.parse
import urllib.request
from types import SimpleNamespace

from app.security import resolve_client_ip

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
            return r.status, dict(r.headers.items()), r.headers.get_all("Set-Cookie") or [], json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        return e.code, dict(e.headers.items()), e.headers.get_all("Set-Cookie") or [], json.loads(raw) if raw else None


def _cookie(set_cookies: list[str], name: str) -> tuple[str | None, str | None]:
    for h in set_cookies:
        first = h.split(";", 1)[0].strip()
        if first.startswith(f"{name}="):
            return first.split("=", 1)[1], h
    return None, None


class TestStage3Security(unittest.TestCase):
    def _login_analyst(self) -> dict[str, str]:
        st, _, sc, _ = _http(
            "POST",
            "/api/dashboard/auth/login",
            {"username": "analyste", "password": "Analyste-demo-2026", "demo_ip": "192.0.2.240"},
        )
        self.assertEqual(st, 200)
        tok, _ = _cookie(sc, "assas_console_session")
        csrf, _ = _cookie(sc, "assas_csrf")
        self.assertIsNotNone(tok)
        self.assertIsNotNone(csrf)
        return {"assas_console_session": tok, "assas_csrf": csrf}

    def test_csrf_endpoint_and_security_headers(self):
        st, hdrs, sc, data = _http("GET", "/api/auth/csrf")
        self.assertEqual(st, 200)
        tok, raw_cookie = _cookie(sc, "assas_csrf")
        self.assertEqual(tok, data["csrf_token"])
        self.assertIn("samesite=lax", raw_cookie.lower())
        self.assertNotIn("httponly", raw_cookie.lower())
        lower_h = {k.lower(): v for k, v in hdrs.items()}
        self.assertEqual(lower_h.get("x-content-type-options"), "nosniff")
        self.assertEqual(lower_h.get("x-frame-options"), "DENY")

    def test_csrf_blocks_missing_or_wrong_token_and_allows_valid(self):
        cookies = self._login_analyst()
        try:
            # Sans en-tete X-CSRF-Token -> 403
            st_miss, _, _, _ = _http("POST", "/api/dashboard/blocks/198.51.100.252/unblock", cookies=cookies)
            self.assertEqual(st_miss, 403)

            # Jeton errone -> 403
            st_bad, _, _, _ = _http(
                "POST",
                "/api/dashboard/blocks/198.51.100.252/unblock",
                cookies=cookies,
                headers={"X-CSRF-Token": "mauvais-jeton"},
            )
            self.assertEqual(st_bad, 403)

            # Logout sans CSRF -> 403
            st_lo_bad, _, _, _ = _http("POST", "/api/dashboard/auth/logout", cookies=cookies)
            self.assertEqual(st_lo_bad, 403)

            # Jeton valide -> 200
            st_ok, _, _, data = _http(
                "POST",
                "/api/dashboard/blocks/198.51.100.252/unblock",
                cookies=cookies,
                headers={"X-CSRF-Token": cookies["assas_csrf"]},
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(data["ok"])
        finally:
            _http(
                "POST",
                "/api/dashboard/auth/logout",
                cookies=cookies,
                headers={"X-CSRF-Token": cookies["assas_csrf"]},
            )

    def test_cross_origin_rejected_even_on_login(self):
        st, _, _, data = _http(
            "POST",
            "/api/site/auth/login",
            {"username": "analyste", "password": "bad"},
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(st, 403)
        self.assertIn("Origine", data["detail"])

    def test_resolve_client_ip_respects_demo_mode(self):
        fake_req = SimpleNamespace(
            headers={"x-forwarded-for": "203.0.113.77, 10.0.0.2"},
            client=SimpleNamespace(host="198.51.100.5"),
        )
        # DEMO_MODE=false : ignore override et X-Forwarded-For
        self.assertEqual(
            resolve_client_ip(fake_req, override="203.0.113.10", demo_mode=False),
            "198.51.100.5",
        )
        # DEMO_MODE=true : accepte override valide, sinon X-Forwarded-For gauche
        self.assertEqual(
            resolve_client_ip(fake_req, override="203.0.113.10", demo_mode=True),
            "203.0.113.10",
        )
        self.assertEqual(
            resolve_client_ip(fake_req, override=None, demo_mode=True),
            "203.0.113.77",
        )
        # IP invalide ignoree sans crash
        self.assertEqual(
            resolve_client_ip(fake_req, override="invalide; DROP TABLE", demo_mode=True),
            "203.0.113.77",
        )

    def test_search_whitelist_and_operator_blocking(self):
        cookies = self._login_analyst()
        try:
            rejected = [
                "mot_de_passe=secret",
                "champ_inconnu=valeur",
                "index=assas | stats count by mot_de_passe",
                "index=assas | top secret",
                "index=assas | drop",
                "$where=function(){return true}",
                "volume_mo=pas_un_nombre",
                "ip=1*2*3*4*5*6*7",
                "a" * 305,
            ]
            for q in rejected:
                url = "/api/dashboard/search?q=" + urllib.parse.quote(q)
                st, _, _, _ = _http("GET", url, cookies=cookies)
                self.assertEqual(st, 400, f"Devrait rejeter en 400 : {q!r} (recu {st})")

            # Requetes autorisees
            for q in [
                "index=assas action=login_ok",
                "index=assas fichier=Facture* | stats count by action",
                "index=assas | head 5",
            ]:
                url = "/api/dashboard/search?q=" + urllib.parse.quote(q)
                st, _, _, data = _http("GET", url, cookies=cookies)
                self.assertEqual(st, 200, f"Devrait accepter en 200 : {q!r} (recu {st})")
                self.assertIn("events", data)

            # Action invalide sur /api/dashboard/events -> 400
            st_ev, _, _, _ = _http("GET", "/api/dashboard/events?action=action_inventee", cookies=cookies)
            self.assertEqual(st_ev, 400)
        finally:
            _http(
                "POST",
                "/api/dashboard/auth/logout",
                cookies=cookies,
                headers={"X-CSRF-Token": cookies["assas_csrf"]},
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)

import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from app.services import ai, siem, trafic
from app.services.evaluation import evaluate


def _mongo(logs):
    mdb = MagicMock()
    mdb.logs.find.return_value.limit.return_value = logs
    mdb.ip_bloquees.find.return_value = []
    return mdb


class TestAiHistory(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 23, 15, 0, tzinfo=timezone.utc)

    def _run(self, extra, hours=24):
        logs = trafic.history(self.now) + trafic.to_logs(extra)
        with patch.object(ai, "mongo_db", return_value=_mongo(logs)), patch.object(ai, "utc_now", return_value=self.now):
            return ai.run_isolation_forest(hours=hours)

    def test_learns_then_flags_a_slow_attack(self):
        start = self.now - timedelta(hours=4)
        slow = [trafic._event("login_fail", start + timedelta(minutes=8 * i), "203.0.113.7", "sara") for i in range(25)]
        res = self._run(slow)
        self.assertTrue(res["learned"])
        self.assertEqual(res["baseline"], "avec_trafic_simule")
        self.assertEqual(res["ips"][0]["ip"], "203.0.113.7")
        self.assertEqual(res["ips"][0]["verdict"], "critique")

    def test_most_normal_profiles_stay_normal(self):
        for hours in (24, 168):
            rows = self._run([], hours)["ips"]
            flagged = [r for r in rows if r["is_anomaly"]]
            self.assertLessEqual(len(flagged), max(3, len(rows) * 0.2), (hours, flagged))

    def test_history_is_marked_and_valid(self):
        logs = trafic.history(self.now)
        self.assertTrue(all(d["detail"]["source"] == trafic.SOURCE and d["date"] < self.now for d in logs))
        self.assertTrue(all(isinstance(d["volume_mo"], float) and d["user"] for d in logs))

    def test_evaluation_is_reproducible_and_ai_adds_detection(self):
        res = evaluate()
        self.assertGreater(res["ensemble"]["rappel"], res["regles"]["rappel"])
        self.assertLess(res["ia"]["taux_fausses_alertes"], 0.05)
        self.assertEqual(res["regles"]["detectees"] + res["regles"]["ratees"], res["attaques"])


if __name__ == "__main__":
    unittest.main()

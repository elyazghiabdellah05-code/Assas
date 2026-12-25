import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi import HTTPException

from app import config
from app.routers import sim
from app.services import siem


def _fake_pg(row: dict):
    conn = MagicMock()
    conn.execute.return_value.fetchone.return_value = row
    cm = MagicMock()
    cm.__enter__.return_value = conn
    cm.__exit__.return_value = False
    return cm


class TestSimAlignment(unittest.IsolatedAsyncioTestCase):
    async def test_sim_disabled_when_demo_mode_false(self):
        with patch.object(config, "DEMO_MODE", False):
            with self.assertRaises(HTTPException) as ctx:
                await sim.run_scenario("brute_force", MagicMock())
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertIn("désactivé", ctx.exception.detail.lower())

    async def test_sim_brute_force_runs_10_attempts(self):
        mock_eval = AsyncMock(return_value={"status_code": 401, "reason": "invalid_credentials"})
        with (
            patch.object(config, "DEMO_MODE", True),
            patch.object(sim, "require_analyst", return_value={"nom": "analyste"}),
            patch.object(siem, "evaluate_login", mock_eval),
        ):
            res = await sim.run_scenario("brute_force", MagicMock())
        self.assertTrue(res["ok"])
        self.assertEqual(mock_eval.await_count, siem.BRUTE_FORCE_THRESHOLD)
        self.assertEqual(len(res["steps"]), 10)

    async def test_sim_account_takeover_runs_5_fails_then_valid(self):
        mock_eval = AsyncMock(
            side_effect=[{"status_code": 401, "reason": "invalid_credentials"}] * 5
            + [{"status_code": 403, "reason": "auto_suspended"}]
        )
        with (
            patch.object(config, "DEMO_MODE", True),
            patch.object(sim, "require_analyst", return_value={"nom": "analyste"}),
            patch.object(siem, "evaluate_login", mock_eval),
        ):
            res = await sim.run_scenario("account_takeover", MagicMock())
        self.assertTrue(res["ok"])
        self.assertEqual(mock_eval.await_count, 6)
        self.assertEqual(mock_eval.await_args_list[-1].args[1], "soleil123")

    async def test_sim_rate_limit_logs_threshold_and_checks_limit(self):
        mock_rl = AsyncMock(return_value={"regle": "exces_requetes", "incident_id": 99, "actions": ["blocage_ip:15m"]})
        with (
            patch.object(config, "DEMO_MODE", True),
            patch.object(config, "RATE_LIMIT_PER_MIN", 20),
            patch.object(sim, "require_analyst", return_value={"nom": "analyste"}),
            patch.object(sim, "pg_conn", return_value=_fake_pg({"id": 3, "nom": "sara"})),
            patch.object(siem, "check_ip_blocked", return_value=None),
            patch.object(siem, "log_event") as mock_log,
            patch.object(siem, "check_ip_rate_limit", mock_rl),
        ):
            res = await sim.run_scenario("rate_limit", MagicMock())
        self.assertTrue(res["ok"])
        self.assertEqual(mock_log.call_count, 20)
        self.assertGreater(mock_log.call_args.kwargs["volume_mo"], 0)
        mock_rl.assert_awaited_once()
        self.assertEqual(mock_rl.await_args.kwargs["limit"], 20)

    async def test_sim_night_exfiltration_records_volume_mo(self):
        with (
            patch.object(config, "DEMO_MODE", True),
            patch.object(sim, "require_analyst", return_value={"nom": "analyste"}),
            patch.object(sim, "pg_conn", return_value=_fake_pg({"id": 4, "nom": "youssef"})),
            patch.object(siem, "log_event") as mock_log,
            patch.object(siem, "create_alert_and_incident", return_value={"incident_id": 7, "actions": ["suspension:youssef"]}) as mock_inc,
            patch.object(siem, "broadcast_event", new_callable=AsyncMock),
        ):
            res = await sim.run_scenario("night_exfiltration", MagicMock())
        self.assertTrue(res["ok"])
        self.assertEqual(mock_log.call_count, 25)
        self.assertEqual(mock_log.call_args.kwargs["volume_mo"], 0.906)
        self.assertTrue(mock_inc.call_args.kwargs["suspend_user"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

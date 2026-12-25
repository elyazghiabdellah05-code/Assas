import unittest
from unittest.mock import MagicMock, patch

import psycopg

from app import db


class TestPgFailover(unittest.TestCase):
    def setUp(self):
        db._pg_leader.update(host=None, until=0.0)

    tearDown = setUp

    def _open(self, writable, alive):
        def fake(role, host, timeout, session="any"):
            if host not in alive or (session == "read-write" and host not in writable):
                raise psycopg.OperationalError(host)
            return MagicMock(server=host)
        return patch.object(db, "_pg_open", side_effect=fake)

    def _leader(self, **kw):
        with self._open(**kw), db.pg_conn("site") as c:
            return c.server

    def test_normal_uses_primary(self):
        self.assertEqual(self._leader(writable={db.PG_HOST}, alive={db.PG_HOST, db.PG_REPLICA_HOST}), db.PG_HOST)

    def test_promoted_copy_is_used(self):
        self._leader(writable={db.PG_HOST}, alive={db.PG_HOST, db.PG_REPLICA_HOST})
        self.assertEqual(self._leader(writable={db.PG_REPLICA_HOST}, alive={db.PG_REPLICA_HOST}), db.PG_REPLICA_HOST)

    def test_promoted_copy_wins_if_old_primary_returns(self):
        both = {db.PG_HOST, db.PG_REPLICA_HOST}
        self.assertEqual(self._leader(writable=both, alive=both), db.PG_REPLICA_HOST)

    def test_before_promotion_reads_work_and_writes_fail(self):
        with self._open(writable=set(), alive={db.PG_REPLICA_HOST}):
            with db.pg_conn("dashboard", read_only=True) as c:
                self.assertEqual(c.server, db.PG_REPLICA_HOST)
            with self.assertRaises(psycopg.OperationalError):
                with db.pg_conn("site"):
                    pass

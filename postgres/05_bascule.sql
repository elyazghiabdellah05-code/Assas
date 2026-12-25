BEGIN;

-- Qui a fait une bascule, et quand
CREATE TABLE IF NOT EXISTS bascules (
  id      SERIAL PRIMARY KEY,
  auteur  TEXT NOT NULL,
  motif   TEXT NOT NULL,
  fait_le TIMESTAMPTZ NOT NULL DEFAULT now()
);
GRANT SELECT, INSERT ON bascules TO assas_dashboard;
GRANT USAGE ON SEQUENCE bascules_id_seq TO assas_dashboard;

-- Un compte qui sait faire une seule chose : promouvoir la copie
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'assas_bascule') THEN
    CREATE ROLE assas_bascule LOGIN CONNECTION LIMIT 3;
  END IF;
END $$;
GRANT EXECUTE ON FUNCTION pg_promote(boolean, integer) TO assas_bascule;

COMMIT;

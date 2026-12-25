BEGIN;

-- Les sessions : qui est connecte, et jusqu'a quand
CREATE TABLE IF NOT EXISTS sessions (
  id             SERIAL PRIMARY KEY,
  token_hash     TEXT UNIQUE NOT NULL,
  utilisateur_id INT NOT NULL REFERENCES utilisateurs(id),
  ip             INET,
  cree_le        TIMESTAMPTZ NOT NULL DEFAULT now(),
  expire_le      TIMESTAMPTZ NOT NULL,
  revoquee       BOOLEAN NOT NULL DEFAULT false
);

-- Le site ouvre et ferme les sessions
GRANT SELECT, INSERT ON sessions TO assas_site;
GRANT UPDATE (revoquee) ON sessions TO assas_site;
GRANT USAGE ON SEQUENCE sessions_id_seq TO assas_site;

-- Le moteur deconnecte un compte suspendu, sans voir les jetons
GRANT SELECT (id, utilisateur_id) ON sessions TO assas_moteur;
GRANT UPDATE (revoquee) ON sessions TO assas_moteur;

COMMIT;

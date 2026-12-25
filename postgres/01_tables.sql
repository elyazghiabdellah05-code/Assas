BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE roles (
  id   SERIAL PRIMARY KEY,
  nom  TEXT UNIQUE NOT NULL
);

CREATE TABLE utilisateurs (
  id            SERIAL PRIMARY KEY,
  nom           TEXT UNIQUE NOT NULL,
  mot_de_passe  TEXT NOT NULL,
  role_id       INT NOT NULL REFERENCES roles(id),
  statut        TEXT NOT NULL DEFAULT 'actif'
                CHECK (statut IN ('actif', 'suspendu')),
  protege       BOOLEAN NOT NULL DEFAULT false,
  cree_le       TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT compte_protege_actif CHECK (NOT (protege AND statut = 'suspendu'))
);

CREATE TABLE machines (
  id   SERIAL PRIMARY KEY,
  nom  TEXT UNIQUE NOT NULL,
  ip   INET
);

CREATE TABLE incidents (
  id              SERIAL PRIMARY KEY,
  type            TEXT NOT NULL,
  gravite         TEXT NOT NULL
                  CHECK (gravite IN ('faible', 'moyenne', 'critique')),
  statut          TEXT NOT NULL DEFAULT 'ouvert'
                  CHECK (statut IN ('ouvert', 'en_cours', 'ferme')),
  ip_source       INET,
  utilisateur_id  INT REFERENCES utilisateurs(id),
  machine_id      INT REFERENCES machines(id),
  alerte_mongo_id TEXT,
  cree_le         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE actions (
  id           SERIAL PRIMARY KEY,
  incident_id  INT NOT NULL REFERENCES incidents(id),
  type         TEXT NOT NULL
               CHECK (type IN ('blocage_ip', 'suspension', 'reactivation')),
  auteur       TEXT NOT NULL DEFAULT 'assas',
  motif        TEXT NOT NULL,
  fait_le      TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO roles (nom) VALUES ('admin'), ('analyste'), ('client');

INSERT INTO utilisateurs (nom, mot_de_passe, role_id, protege)
SELECT v.nom, crypt(v.mdp, gen_salt('bf', 10)), r.id, v.protege
FROM (VALUES
  ('admin',    'Admin-demo-2026',    'admin',    true),
  ('analyste', 'Analyste-demo-2026', 'analyste', false),
  ('sara',     'soleil123',          'client',   false),
  ('youssef',  'Youssef-demo-2026',  'client',   false)
) AS v(nom, mdp, role, protege)
JOIN roles r ON r.nom = v.role;

INSERT INTO machines (nom) VALUES ('site-web');

COMMIT;

BEGIN;

CREATE ROLE assas_site      LOGIN;
CREATE ROLE assas_moteur    LOGIN;
CREATE ROLE assas_dashboard LOGIN;

GRANT SELECT ON utilisateurs, roles TO assas_site;

GRANT SELECT (id, nom, role_id, statut, protege) ON utilisateurs TO assas_moteur;
GRANT UPDATE (statut) ON utilisateurs TO assas_moteur;
GRANT SELECT ON roles, machines TO assas_moteur;
GRANT SELECT, INSERT ON incidents, actions TO assas_moteur;
GRANT USAGE ON SEQUENCE incidents_id_seq, actions_id_seq TO assas_moteur;

GRANT SELECT (id, nom, role_id, statut, protege, cree_le) ON utilisateurs TO assas_dashboard;
GRANT UPDATE (statut) ON utilisateurs TO assas_dashboard;
GRANT SELECT ON roles, machines, incidents, actions TO assas_dashboard;
GRANT UPDATE (statut) ON incidents TO assas_dashboard;
GRANT INSERT ON actions TO assas_dashboard;
GRANT USAGE ON SEQUENCE actions_id_seq TO assas_dashboard;

COMMIT;

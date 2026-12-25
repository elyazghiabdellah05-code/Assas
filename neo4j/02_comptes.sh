#!/bin/bash
cd "$(dirname "$0")/.."
lire() { grep "^$1=" .env | cut -d= -f2; }
sudo docker exec -i -e NEO4J_USERNAME=neo4j -e NEO4J_PASSWORD="$(lire NEO4J_PASSWORD)" assas-neo4j1 \
  cypher-shell -a neo4j://neo4j1:7687 -d system --format verbose << FIN
CREATE ROLE role_moteur IF NOT EXISTS;
GRANT ACCESS ON DATABASE neo4j TO role_moteur;
GRANT MATCH {*} ON GRAPH neo4j ELEMENTS * TO role_moteur;
GRANT MERGE {*} ON GRAPH neo4j ELEMENTS * TO role_moteur;
GRANT CREATE NEW PROPERTY NAME ON DATABASE neo4j TO role_moteur;
CREATE ROLE role_dashboard IF NOT EXISTS;
GRANT ACCESS ON DATABASE neo4j TO role_dashboard;
GRANT MATCH {*} ON GRAPH neo4j ELEMENTS * TO role_dashboard;
CREATE USER assas_moteur IF NOT EXISTS SET PASSWORD '$(lire NEO4J_MOTEUR_PASSWORD)' CHANGE NOT REQUIRED;
CREATE USER assas_dashboard IF NOT EXISTS SET PASSWORD '$(lire NEO4J_DASHBOARD_PASSWORD)' CHANGE NOT REQUIRED;
GRANT ROLE role_moteur TO assas_moteur;
GRANT ROLE role_dashboard TO assas_dashboard;
SHOW ROLES WITH USERS YIELD role, member WHERE role STARTS WITH 'role_' RETURN member AS compte, role ORDER BY compte;
SHOW ROLE role_moteur, role_dashboard PRIVILEGES YIELD role, access, action RETURN DISTINCT role, access, action ORDER BY role, action;
FIN

#!/bin/bash
# Efface les incidents, les logs et la carte des attaques, et reactive tous les comptes.
# Les comptes, les mots de passe et les droits ne changent pas.
# Utilisation : bash demo/remise_a_zero.sh
cd "$(dirname "$0")/.." || exit 1
erreur() { echo; echo "ERREUR : $1"; exit 1; }
D="docker"; docker info >/dev/null 2>&1 || D="sudo docker"

echo "=== 1. Verification des 3 bases (rien n'est encore efface)"
[ -f .env ] || erreur "Il manque .env"
case "$($D exec assas-postgres psql -U postgres -d assas -Atqc 'SELECT pg_is_in_recovery()' 2>/dev/null)" in
  f) ;;
  *) erreur "postgres n'est pas disponible. Apres une bascule, lance d'abord : bash postgres/retour.sh" ;;
esac
[ "$($D exec assas-postgres-copie psql -U postgres -d assas -Atqc 'SELECT pg_is_in_recovery()' 2>/dev/null)" = "t" ] ||
  erreur "postgres-copie n'est pas une copie en marche. Apres une bascule, lance d'abord : bash postgres/retour.sh"
CHEF=""
for m in mongo1 mongo2 mongo3; do
  CHEF=$($D exec "assas-$m" mongosh --quiet --eval 'db.hello().primary' 2>/dev/null | grep -o 'mongo[123]' | head -1)
  [ -n "$CHEF" ] && break
done
[ -n "$CHEF" ] || erreur "MongoDB n'a pas de chef."
cypher() { # la requete passe sur le serveur qui est chef
  $D exec -i assas-neo4j1 bash -c 'export NEO4J_USERNAME=neo4j NEO4J_PASSWORD="${NEO4J_AUTH#*/}"; cypher-shell -a neo4j://neo4j1:7687 -d neo4j --format plain'
}
echo 'RETURN 1;' | cypher >/dev/null || erreur "Neo4j ne repond pas."
echo "Tout est pret."

echo
echo "Ceci efface les incidents, le journal, les logs, les alertes et la carte des attaques."
read -r -p "Tape oui pour continuer : " REP
[ "$REP" = "oui" ] || { echo "Annule, rien n'a change."; exit 0; }

echo "=== 2. PostgreSQL"
$D exec -i assas-postgres psql -q -U postgres -d assas -v ON_ERROR_STOP=1 <<'SQL' || erreur "PostgreSQL : rien n'a ete efface."
BEGIN;
TRUNCATE actions, incidents, sessions, bascules RESTART IDENTITY;
UPDATE utilisateurs SET statut = 'actif' WHERE statut <> 'actif';
COMMIT;
SQL
echo "=== 3. MongoDB"
MDP=$(grep '^MONGO_ROOT_PASSWORD=' .env | cut -d= -f2-)
{ echo "db.getSiblingDB('admin').auth('root', '$MDP');"
  echo "const b = db.getSiblingDB('assas'); for (const c of ['logs', 'alertes', 'ip_bloquees']) b[c].deleteMany({}, {writeConcern: {w: 'majority'}});"; } |
  $D exec -i "assas-$CHEF" bash -c 'cat > /tmp/s.js; mongosh --quiet /tmp/s.js; R=$?; rm -f /tmp/s.js; exit $R' || erreur "MongoDB rate. Relance ce script."
echo "=== 4. Neo4j"
echo 'MATCH (n) DETACH DELETE n;' | cypher >/dev/null || erreur "Neo4j rate. Relance ce script."

echo
echo "La demo est remise a zero. Reconnecte-toi a la console."
echo "Puis, dans Banc d'essai, relance « Historique normal » pour que l'IA puisse apprendre."

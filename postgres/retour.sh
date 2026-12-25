#!/bin/bash
# Apres une bascule : postgres reprend les donnees a jour et redevient le chef,
# puis postgres-copie redevient sa copie. Le site est coupe pendant l'operation.
# Utilisation : bash postgres/retour.sh
P=assas-postgres; C=assas-postgres-copie
D="docker"; docker info >/dev/null 2>&1 || D="sudo docker"
SITE_COUPE=""
fin() { [ -n "$SITE_COUPE" ] && $D start assas-backend >/dev/null; }
trap fin EXIT
erreur() { echo; echo "ERREUR : $1"; exit 1; }
sql() { $D exec "$1" psql -U postgres -d assas -Atqc "$2" 2>/dev/null; }
attendre() { for i in $(seq 1 40); do [ "$(sql "$1" 'SELECT pg_is_in_recovery()')" = "$2" ] && return 0; sleep 2; done; return 1; }
compte() { sql "$1" "SELECT (SELECT count(*) FROM utilisateurs)||' comptes, '||(SELECT count(*) FROM incidents)||' incidents, '||(SELECT count(*) FROM actions)||' actions'"; }

# Copie les donnees du serveur $2 dans le volume du conteneur arrete $1.
# Les anciennes donnees ne sont effacees que si la copie a reussi.
recopier() {
  $D run --rm -i --user root --volumes-from "$1" --network "$RESEAU" -e PGPASSWORD="$MDP" -e SOURCE="$2" -e OPTION="$3" \
    --entrypoint bash "$IMAGE" -s <<'DANS'
set -e
cd /var/lib/postgresql/data
rm -rf nouveau
mkdir nouveau; chown postgres:postgres nouveau; chmod 700 nouveau
gosu postgres pg_basebackup -h "$SOURCE" -U replicateur -D "$PWD/nouveau" -X stream -c fast $OPTION
find . -mindepth 1 -maxdepth 1 ! -name nouveau -exec rm -rf {} +
find nouveau -mindepth 1 -maxdepth 1 -exec mv -t . {} +
rmdir nouveau
DANS
}

echo "=== 1. Verification"
case "$(sql $C 'SELECT pg_is_in_recovery()')" in
  f) ;;
  t) echo "postgres-copie est deja une copie : rien a faire."; exit 0 ;;
  *) erreur "$C ne repond pas." ;;
esac
IMAGE=$($D inspect -f '{{.Config.Image}}' $P) || erreur "$P introuvable."
for c in $P $C; do
  $D inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' $c | grep -qw /var/lib/postgresql/data || erreur "Volume inattendu pour $c : je ne touche a rien."
done
RESEAU=$($D inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' $C | cut -d' ' -f1)
MDP=$(sql $C 'SHOW primary_conninfo' | grep -o "password=[^ ]*" | head -1 | cut -d= -f2- | tr -d "'")
[ -n "$MDP" ] || MDP=$(grep '^PG_REPLICATION_PASSWORD=' "$(dirname "$0")/../.env" 2>/dev/null | cut -d= -f2-)
[ -n "$MDP" ] || erreur "Mot de passe du compte replicateur introuvable."

echo "=== 2. Le site est coupe pour ne perdre aucune ecriture"
if [ "$($D inspect -f '{{.State.Running}}' assas-backend 2>/dev/null)" = "true" ]; then SITE_COUPE=1; $D stop assas-backend >/dev/null; fi
AVANT=$(compte $C); [ -n "$AVANT" ] || erreur "Lecture impossible sur $C."
echo "Donnees a jour : $AVANT"

echo "=== 3. postgres reprend les donnees de postgres-copie"
$D stop $P >/dev/null
recopier $P $C "" || erreur "Copie impossible. postgres-copie reste le chef, rien n'est perdu."
$D start $P >/dev/null
attendre $P f || erreur "$P ne redemarre pas. postgres-copie reste le chef."
[ "$(compte $P)" = "$AVANT" ] || erreur "Les donnees sont differentes. postgres-copie n'a pas ete touche."

echo "=== 4. postgres-copie redevient une copie"
$D stop $C >/dev/null
recopier $C postgres "-R" || erreur "Copie impossible. postgres est le chef et marche ; relance $C a la main."
$D start $C >/dev/null
attendre $C t || erreur "$C ne redemarre pas. postgres est le chef et marche."
for i in $(seq 1 15); do [ "$(sql $P "SELECT count(*) FROM pg_stat_replication WHERE state='streaming'")" = "1" ] && break; sleep 2; done
[ "$(sql $P "SELECT count(*) FROM pg_stat_replication WHERE state='streaming'")" = "1" ] || erreur "La replication n'a pas repris."

echo
echo "C'est revenu a la normale : postgres est le chef, postgres-copie est la copie."
echo "Donnees : $(compte $P)"

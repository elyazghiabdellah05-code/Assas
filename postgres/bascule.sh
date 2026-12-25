#!/bin/bash
# Le chef PostgreSQL est en panne : la copie devient le nouveau chef.
# Utilisation : bash postgres/bascule.sh
erreur() { echo; echo "ERREUR : $1"; exit 1; }
D="docker"; docker info >/dev/null 2>&1 || D="sudo docker"
sql() { $D exec "$1" psql -U postgres -d assas -Atqc "$2"; }

# Deux chefs en meme temps = donnees differentes des deux cotes. On l'interdit.
[ "$($D inspect -f '{{.State.Running}}' assas-postgres 2>/dev/null)" = "true" ] &&
  erreur "assas-postgres tourne encore. La bascule sert seulement quand il est arrete."

case "$(sql assas-postgres-copie 'SELECT pg_is_in_recovery()')" in
  t) ;;
  f) echo "postgres-copie est deja le chef."; exit 0 ;;
  *) erreur "assas-postgres-copie ne repond pas." ;;
esac
[ "$(sql assas-postgres-copie 'SELECT pg_promote()')" = "t" ] || erreur "La bascule a echoue."
echo "postgres-copie est le nouveau chef. Le site peut de nouveau ecrire."
echo "Pour revenir a la normale : bash postgres/retour.sh"
echo "Ne relance pas assas-postgres a la main."

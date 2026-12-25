#!/bin/bash
# Usage : ./neo4j/etat.sh [numero du serveur a interroger, 1 par defaut]
cd "$(dirname "$0")/.."
N=${1:-1}
MDP=$(grep '^NEO4J_PASSWORD=' .env | cut -d= -f2)
req() {
  sudo docker exec -e NEO4J_USERNAME=neo4j -e NEO4J_PASSWORD="$MDP" assas-neo4j$N \
    cypher-shell -a "neo4j://neo4j$N:7687" -d system --format verbose "$1"
}
echo "--- Serveurs"
req "SHOW SERVERS YIELD address, state, health"
echo "--- Base neo4j : qui est le chef ?"
req "SHOW DATABASES YIELD name, address, role, writer, currentStatus WHERE name = 'neo4j' RETURN address, role, writer, currentStatus"

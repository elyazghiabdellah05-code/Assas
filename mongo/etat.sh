#!/bin/bash
cd "$(dirname "$0")/.."
{ grep '^MONGO_ROOT_PASSWORD=' .env | sed 's/^\([^=]*\)=\(.*\)$/const \1 = "\2";/'; cat mongo/etat.js; } |
sudo docker exec -i assas-mongo2 bash -c 'cat > /tmp/s.js
mongosh --quiet "mongodb://mongo1:27017,mongo2:27017,mongo3:27017/?replicaSet=rs0" /tmp/s.js
rm -f /tmp/s.js'

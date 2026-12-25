import os

PG_HOST = os.getenv("PG_HOST", "postgres")
PG_REPLICA_HOST = os.getenv("PG_REPLICA_HOST", "postgres-copie")
PG_PORT = os.getenv("PG_PORT", "5432")
PG_DB = os.getenv("PG_DB", "assas")

MONGO_HOSTS = os.getenv("MONGO_HOSTS", "mongo1:27017,mongo2:27017,mongo3:27017")
MONGO_RS = os.getenv("MONGO_RS", "rs0")
MONGO_DB = os.getenv("MONGO_DB", "assas")

DEMO_MODE = os.getenv("DEMO_MODE", "true").lower() == "true"
TRUST_REAL_IP = os.getenv("TRUST_REAL_IP", "true").lower() == "true"
RATE_LIMIT_PER_MIN = int(os.getenv("RATE_LIMIT_PER_MIN", "20"))
NEO4J_ENABLED = os.getenv("NEO4J_ENABLED", "false").lower() == "true"
NEO4J_HOSTS = os.getenv("NEO4J_HOSTS", "neo4j1:7687,neo4j2:7687,neo4j3:7687")

SITE_SESSION_COOKIE = "assas_site_session"
CONSOLE_SESSION_COOKIE = "assas_console_session"
CSRF_COOKIE = "assas_csrf"
CSRF_HEADER = "X-CSRF-Token"
SESSION_TTL_HOURS = 8

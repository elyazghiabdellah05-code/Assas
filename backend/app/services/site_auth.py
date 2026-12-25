import hashlib
import secrets
from datetime import datetime, timedelta, timezone

import bcrypt

from app.config import SESSION_TTL_HOURS
from app.db import pg_conn


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except ValueError:
        return False


def verify_credentials(username: str, password: str) -> dict:
    """Authentifie un utilisateur via le role PostgreSQL assas_site.
    Ne renvoie jamais mot_de_passe et ne revele pas l'existence du compte si le mot de passe est faux.
    """
    with pg_conn("site") as conn:
        row = conn.execute(
            """
            SELECT u.id, u.nom, u.mot_de_passe, u.statut, u.protege, r.nom AS role
            FROM utilisateurs u
            JOIN roles r ON r.id = u.role_id
            WHERE u.nom = %s
            """,
            (username,),
        ).fetchone()

    if not row or not verify_password(password, row["mot_de_passe"]):
        return {"valid": False, "user": None}

    return {
        "valid": True,
        "user": {
            "id": row["id"],
            "nom": row["nom"],
            "role": row["role"],
            "statut": row["statut"],
            "protege": row["protege"],
        },
    }


def create_session_token(user_id: int, ip: str, hours: int = SESSION_TTL_HOURS) -> str:
    token = secrets.token_urlsafe(32)
    expire_at = datetime.now(timezone.utc) + timedelta(hours=hours)
    with pg_conn("site") as conn:
        conn.execute(
            "INSERT INTO sessions (token_hash, utilisateur_id, ip, expire_le) VALUES (%s, %s, %s::inet, %s)",
            (hash_token(token), user_id, ip, expire_at),
        )
        conn.commit()
    return token


def revoke_session_token(token: str | None) -> None:
    if not token:
        return
    with pg_conn("site") as conn:
        conn.execute("UPDATE sessions SET revoquee = true WHERE token_hash = %s", (hash_token(token),))
        conn.commit()


def get_session_user(token: str | None) -> dict | None:
    if not token:
        return None
    with pg_conn("site", read_only=True) as conn:
        return conn.execute(
            """
            SELECT u.id, u.nom, r.nom AS role, u.statut, u.protege, host(s.ip) AS ip
            FROM sessions s
            JOIN utilisateurs u ON u.id = s.utilisateur_id
            JOIN roles r ON r.id = u.role_id
            WHERE s.token_hash = %s
              AND s.revoquee = false
              AND s.expire_le > now()
              AND u.statut = 'actif'
            """,
            (hash_token(token),),
        ).fetchone()

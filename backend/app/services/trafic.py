"""Trafic simule : l'historique normal qui sert a l'apprentissage, et des attaques pour evaluer l'IA.

Tout ce qui sort d'ici est simule. En base, chaque log porte detail.source = "trafic_simule".
"""
import random
from datetime import datetime, timedelta

SOURCE = "trafic_simule"
HISTORY_DAYS = 21
CLIENTS = 40

FICHIERS = [
    "Facture-2026-0412.pdf", "Releve-Compte-T4-2026.pdf", "Contrat-Cadre-Services-v2.pdf",
    "Attestation-Fiscale-2026.pdf", "Bon-Commande-8891.pdf", "Guide-Procedures-Client.pdf",
]


def population() -> list[dict]:
    """Des habitudes fixes par client : adresse, frequence, volume."""
    rng = random.Random(7)
    people = [
        {"user": "sara", "ip": "10.0.0.15", "presence": 0.8, "docs": 2.0, "tard": False},
        {"user": "youssef", "ip": "10.0.0.22", "presence": 0.8, "docs": 2.0, "tard": False},
    ]
    for n in range(1, CLIENTS + 1):
        people.append({
            "user": f"client-{n:02d}",
            # Les trois derniers partagent le wifi d'un meme bureau
            "ip": "10.0.1.200" if n > CLIENTS - 3 else f"10.0.1.{n + 10}",
            "presence": rng.uniform(0.3, 0.9),
            "docs": rng.choice([1.0, 1.5, 2.0, 2.5, 4.0]),
            "tard": n % 13 == 0,
        })
    return people


def _event(action: str, when: datetime, ip: str, user: str, volume: float = 0.0, fichier: str | None = None) -> dict:
    return {"action": action, "date": when, "ip": ip, "user": user, "volume_mo": round(volume, 3), "fichier": fichier}


def _poisson(rng: random.Random, mean: float) -> int:
    n, p, limit = 0, rng.random(), 2.718281828 ** -mean
    while p > limit:
        n, p = n + 1, p * rng.random()
    return n


def normal_day(rng: random.Random, day: datetime) -> list[dict]:
    """Une journee normale. day = minuit. Contient aussi les cas penibles : oublis de mot de passe, gros lecteurs, couche-tard."""
    out = []
    weekend = day.weekday() >= 5
    for p in population():
        if rng.random() > p["presence"] * (0.25 if weekend else 1):
            continue
        for _ in range(rng.choice([1, 1, 1, 2, 2, 3])):
            hour = rng.gauss(21.5, 2) if p["tard"] or rng.random() < 0.03 else rng.gauss(13, 2.6)
            t = day + timedelta(hours=max(0.0, min(23.4, hour % 24)), seconds=rng.uniform(0, 59))
            fails = rng.choices([0, 1, 2, 3, 5], [82, 12, 4, 1.5, 0.5])[0]
            for _ in range(fails):
                out.append(_event("login_fail", t, p["ip"], p["user"]))
                t += timedelta(seconds=rng.uniform(8, 40))
            out.append(_event("login_ok", t, p["ip"], p["user"]))
            docs = _poisson(rng, p["docs"] * (3 if rng.random() < 0.02 else 1))
            for _ in range(docs):
                t += timedelta(seconds=rng.uniform(15, 240))
                out.append(_event("download", t, p["ip"], p["user"], rng.uniform(0.1, 1.6), rng.choice(FICHIERS)))
    return out


ATTACKS = ("force_brute", "pulverisation", "prise_de_compte", "vol_de_fichiers", "exfiltration_nocturne")


def attack(rng: random.Random, kind: str, day: datetime, ip: str, slow: bool) -> list[dict]:
    """Une attaque rapide, ou lente (etalee pour rester sous les seuils des regles fixes)."""
    users = [p["user"] for p in population()]
    user = rng.choice(users)
    t = day + timedelta(hours=rng.uniform(0, 5) if kind == "exfiltration_nocturne" else rng.uniform(6, 14))
    out = []

    def wait(fast: tuple, lent: tuple):
        nonlocal t
        t += timedelta(seconds=rng.uniform(*(lent if slow else fast)))

    if kind == "force_brute":
        for _ in range(rng.randint(5, 40) if slow else rng.randint(12, 60)):
            out.append(_event("login_fail", t, ip, user))
            wait((0.5, 4), (60, 600))
    elif kind == "pulverisation":
        for u in rng.sample(users, rng.randint(3, 15)):
            out.append(_event("login_fail", t, ip, u))
            wait((1, 20), (180, 1200))
    elif kind == "prise_de_compte":
        for _ in range(rng.randint(3, 9)):
            out.append(_event("login_fail", t, ip, user))
            wait((3, 25), (150, 900))
        out.append(_event("login_ok", t, ip, user))
        for _ in range(rng.randint(1, 8)):
            wait((5, 30), (30, 300))
            out.append(_event("download", t, ip, user, rng.uniform(0.3, 2.5), rng.choice(FICHIERS)))
    else:
        out.append(_event("login_ok", t, ip, user))
        for _ in range(rng.randint(6, 25) if slow else rng.randint(10, 40)):
            wait((1, 9), (20, 400))
            out.append(_event("download", t, ip, user, rng.uniform(0.3, 2.5), rng.choice(FICHIERS)))
    return out


def to_logs(events: list[dict]) -> list[dict]:
    return [
        {
            "ts": e["date"], "date": e["date"], "action": e["action"], "user": e["user"], "ip": e["ip"],
            "volume_mo": float(e["volume_mo"]),
            "detail": {"source": SOURCE, **({"fichier": e["fichier"]} if e["fichier"] else {})},
        }
        for e in events
    ]


def history(now: datetime, days: int = HISTORY_DAYS, seed: int = 2026) -> list[dict]:
    """Les journees normales jusqu'a maintenant."""
    rng = random.Random(seed)
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    events = [e for d in range(days, -1, -1) for e in normal_day(rng, today - timedelta(days=d))]
    return to_logs([e for e in events if e["date"] < now])

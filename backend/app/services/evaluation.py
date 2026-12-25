"""Mesure de la fiabilite : regles fixes seules, IA seule, puis les deux ensemble.

Tout est simule et reste en memoire, rien n'est ecrit en base. L'IA apprend sur 3 semaines normales,
puis juge d'autres journees normales et des attaques qu'elle n'a jamais vues.
Le reglage CONTAMINATION a ete choisi avec d'autres graines (100 a 103 et 500 a 503).
"""
import random
import threading
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from app import config
from app.services import siem, trafic
from app.services.ai import CONTAMINATION, BehaviourModel, _new_bucket, add_event

ROUNDS = 3
TEST_DAYS = 14
ATTACKS_PER_KIND = 20  # moitie rapides, moitie lentes
_START = datetime(2026, 3, 2, tzinfo=timezone.utc)
_lock = threading.Lock()
_result: dict | None = None


def _profile(events: list[dict]) -> dict:
    bucket = _new_bucket(events[0]["ip"])
    for e in events:
        add_event(bucket, e["action"], e["user"], e["volume_mo"], e["date"].hour <= 5)
    return bucket


def _by_ip_and_day(events: list[dict]) -> list[list[dict]]:
    groups = defaultdict(list)
    for e in events:
        groups[e["ip"], e["date"].date()].append(e)
    return list(groups.values())


def _burst(events: list[dict], minutes: int, count: int) -> bool:
    times = sorted(e["date"] for e in events)
    return any(times[i + count - 1] - times[i] <= timedelta(minutes=minutes) for i in range(len(times) - count + 1))


def rules_detect(events: list[dict]) -> bool:
    """Les memes seuils que siem.py, appliques a une journee d'une IP."""
    fails = [e for e in events if e["action"] == "login_fail"]
    downloads = [e for e in events if e["action"] == "download"]
    if (
        _burst(fails, siem.BRUTE_FORCE_WINDOW_MIN, siem.BRUTE_FORCE_THRESHOLD)
        or _burst(events, 1, config.RATE_LIMIT_PER_MIN)
        or _burst(downloads, siem.DOWNLOAD_BURST_WINDOW_MIN, siem.DOWNLOAD_BURST_THRESHOLD)
    ):
        return True

    def recent_fails(end: datetime, minutes: int) -> list[dict]:
        return [f for f in fails if timedelta(0) <= end - f["date"] <= timedelta(minutes=minutes)]

    if any(len({f["user"] for f in recent_fails(e["date"], 5)}) >= 3 for e in fails):
        return True
    return any(
        sum(f["user"] == e["user"] for f in recent_fails(e["date"], siem.LOGIN_AFTER_FAILS_WINDOW_MIN))
        >= siem.LOGIN_AFTER_FAILS_THRESHOLD
        for e in events
        if e["action"] == "login_ok"
    )


def _measure() -> dict:
    normal: list[tuple[bool, bool]] = []
    attacks: dict[tuple[str, bool], list[tuple[bool, bool]]] = defaultdict(list)

    for n in range(ROUNDS):
        rng = random.Random(9000 + n)
        learning = [e for d in range(21) for e in trafic.normal_day(rng, _START + timedelta(days=d))]
        model = BehaviourModel([_profile(g) for g in _by_ip_and_day(learning)])

        rng = random.Random(9500 + n)
        days = [_START + timedelta(days=21 + d) for d in range(TEST_DAYS)]
        cases = [(None, g) for day in days for g in _by_ip_and_day(trafic.normal_day(rng, day))]
        for kind in trafic.ATTACKS:
            for i in range(ATTACKS_PER_KIND):
                slow = i % 2 == 0
                cases.append(((kind, slow), trafic.attack(rng, kind, rng.choice(days), "203.0.113.10", slow)))

        verdicts = model.judge([_profile(g) for _, g in cases])
        for (label, events), (_, _, anomaly) in zip(cases, verdicts):
            (normal if label is None else attacks[label]).append((rules_detect(events), anomaly))

    everything = [pair for pairs in attacks.values() for pair in pairs]

    def summary(decide) -> dict:
        caught = sum(decide(p) for p in everything)
        false_alarms = sum(decide(p) for p in normal)
        return {
            "detectees": caught,
            "ratees": len(everything) - caught,
            "fausses_alertes": false_alarms,
            "rappel": round(caught / len(everything), 3),
            "precision": round(caught / max(caught + false_alarms, 1), 3),
            "taux_fausses_alertes": round(false_alarms / len(normal), 3),
        }

    def share(pairs, index) -> float:
        return round(sum(p[index] for p in pairs) / len(pairs), 3)

    return {
        "journees_normales": len(normal),
        "attaques": len(everything),
        "contamination": CONTAMINATION,
        "regles": summary(lambda p: p[0]),
        "ia": summary(lambda p: p[1]),
        "ensemble": summary(lambda p: p[0] or p[1]),
        "par_attaque": [
            {"attaque": kind, "lente": slow, "nombre": len(attacks[kind, slow]),
             "regles": share(attacks[kind, slow], 0), "ia": share(attacks[kind, slow], 1)}
            for kind in trafic.ATTACKS for slow in (False, True)
        ],
    }


def evaluate() -> dict:
    global _result
    with _lock:
        if _result is None:
            _result = _measure()
        return _result

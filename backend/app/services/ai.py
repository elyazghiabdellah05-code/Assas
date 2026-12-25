from datetime import timedelta

import numpy as np
from sklearn.ensemble import IsolationForest

from app.db import mongo_db
from app.services.siem import ensure_utc, time_since_filter, utc_now

MIN_ENTITIES_FOR_MODEL = 5
HISTORY_DAYS = 21
MIN_HISTORY_PROFILES = 100
# Part des profils d'apprentissage consideres hors norme. Choisi sur des donnees de reglage, voir evaluation.py
CONTAMINATION = 0.02
MAX_LOGS = 50000


def _new_bucket(key: str) -> dict:
    return {
        "key": key,
        "related": set(),
        "failed_related": set(),
        "total": 0,
        "fails": 0,
        "oks": 0,
        "downloads": 0,
        "blocked": 0,
        "night": 0,
        "volume_mo": 0.0,
    }


def _extract_reasons(it: dict, night_pct: int, kind: str) -> list[str]:
    reasons = []
    if it["fails"] >= 10:
        reasons.append(f"{it['fails']} échecs auth")
    elif it["fails"] >= 5:
        reasons.append(f"{it['fails']} échecs répétés")
    if kind == "ip" and len(it["failed_related"]) >= 3:
        reasons.append(f"pulvérisation ({len(it['failed_related'])} comptes)")
    if kind == "user" and len(it["related"]) >= 3:
        reasons.append(f"multi-IP ({len(it['related'])} sources)")
    if it["downloads"] >= 10:
        reasons.append(f"téléchargements massifs ({it['downloads']})")
    if it["volume_mo"] >= 10.0:
        reasons.append(f"volume élevé ({round(it['volume_mo'], 2)} Mo)")
    if night_pct >= 50:
        reasons.append(f"activité hors horaires ({night_pct}%)")
    if it["fails"] >= 5 and it["oks"] >= 1:
        reasons.append("succès après échecs")
    return reasons


def add_event(bucket: dict, action: str, other: str | None, volume: float, night: bool) -> None:
    """other : le compte pour un profil d'IP, l'IP pour un profil de compte."""
    bucket["total"] += 1
    bucket["volume_mo"] += volume
    if other:
        bucket["related"].add(other)
    if action == "login_fail":
        bucket["fails"] += 1
        if other:
            bucket["failed_related"].add(other)
    elif action == "login_ok":
        bucket["oks"] += 1
    elif action == "download":
        bucket["downloads"] += 1
    elif action == "blocked_request":
        bucket["blocked"] += 1
    if night:
        bucket["night"] += 1


def features_of(it: dict) -> list[float]:
    total = max(it["total"], 1)
    return [
        it["total"], it["fails"], it["oks"], it["downloads"], len(it["related"]),
        it["volume_mo"], it["night"] / total, it["fails"] / total,
    ]


class BehaviourModel:
    """Apprend a quoi ressemble une journee normale, puis juge de nouvelles journees."""

    def __init__(self, history: list[dict]):
        x = np.array([features_of(b) for b in history], dtype=float)
        self._forest = IsolationForest(n_estimators=200, contamination=CONTAMINATION, random_state=42).fit(x)
        self._best = float(self._forest.decision_function(x).max())

    def judge(self, items: list[dict]) -> list[tuple[float, int, bool]]:
        """Pour chaque profil : score brut, risque sur 100 (50 = limite de la normale), anomalie ou non."""
        raw = self._forest.decision_function(np.array([features_of(b) for b in items], dtype=float))
        out = []
        for r in map(float, raw):
            if r >= 0:
                risk = 50 * (1 - r / self._best) if self._best > 0 else 0
            else:
                risk = 50 + 50 * min(1.0, -r / 0.15)
            out.append((r, int(round(max(0.0, min(100.0, risk)))), r < 0))
        return out


def _row(it, kind, blocked_ips, night_pct, raw_out, risk, is_anomaly, verdict, reasons) -> dict:
    base = {
        "total": it["total"],
        "fails": it["fails"],
        "oks": it["oks"],
        "downloads": it["downloads"],
        "blocked": it["blocked"],
        "volume_mo": round(it["volume_mo"], 4),
        "night_pct": night_pct,
        "raw_score": raw_out,
        "risk": risk,
        "is_anomaly": is_anomaly,
        "verdict": verdict,
        "reasons": reasons or (["profil différent des autres"] if is_anomaly else ["aucun signal notable"]),
    }
    if kind == "ip":
        base.update(
            {
                "ip": it["key"],
                "users": sorted(it["related"]),
                "is_blocked": it["key"] in blocked_ips,
            }
        )
    else:
        base.update(
            {
                "user": it["key"],
                "ips": sorted(it["related"]),
                "has_blocked_ip": any(x in blocked_ips for x in it["related"]),
            }
        )
    return base


def _score_group(
    items: list[dict], kind: str, blocked_ips: set[str], days: dict[str, list[dict]], history: list[dict]
) -> tuple[list[dict], bool]:
    rows = []
    if not items:
        return rows, False

    if len(history) >= MIN_HISTORY_PROFILES:
        model = BehaviourModel(history)
        for it in items:
            # Sur plusieurs jours, on garde la pire journee
            slices = days[it["key"]]
            raw, risk, is_anomaly, worst = max(
                ((*verdict, b) for verdict, b in zip(model.judge(slices), slices)), key=lambda v: v[1]
            )
            night_pct = int(round(100 * worst["night"] / max(worst["total"], 1)))
            reasons = _extract_reasons(worst, night_pct, kind)
            verdict = "critique" if is_anomaly and reasons else "suspect" if is_anomaly or reasons else "normal"
            rows.append(_row(it, kind, blocked_ips, night_pct, round(raw, 4), risk, is_anomaly, verdict, reasons))
        rows.sort(key=lambda x: (x["risk"], x["total"]), reverse=True)
        return rows, True

    # Pas assez d'historique : on compare seulement les profils entre eux

    features = np.array(
        [
            [
                it["total"],
                it["fails"],
                it["oks"],
                it["downloads"],
                len(it["related"]),
                it["volume_mo"],
                it["night"] / max(it["total"], 1),
            ]
            for it in items
        ],
        dtype=float,
    )

    sufficient = len(items) >= MIN_ENTITIES_FOR_MODEL
    if sufficient:
        clf = IsolationForest(n_estimators=120, contamination="auto", random_state=42)
        clf.fit(features)
        raw_scores = clf.decision_function(features)
        preds = clf.predict(features)
        s_min = float(raw_scores.min())
        s_max = float(raw_scores.max())
    else:
        raw_scores = [None] * len(items)
        preds = [0] * len(items)
        s_min = 0.0
        s_max = 0.0

    for it, feat, raw, pred in zip(items, features, raw_scores, preds):
        night_pct = int(round(feat[6] * 100))
        reasons = _extract_reasons(it, night_pct, kind)

        if sufficient and raw is not None:
            if s_max - s_min <= 1e-9:
                risk = 0
            else:
                norm = (s_max - float(raw)) / (s_max - s_min)
                risk = int(round(max(0.0, min(1.0, norm)) * 100))
            is_anomaly = int(pred) == -1
            if is_anomaly and reasons:
                verdict = "critique"
            elif is_anomaly or reasons:
                verdict = "suspect"
            else:
                verdict = "normal"
            raw_out = round(float(raw), 4)
        else:
            risk = None
            raw_out = None
            is_anomaly = False
            verdict = "indetermine"

        rows.append(_row(it, kind, blocked_ips, night_pct, raw_out, risk, is_anomaly, verdict, reasons))

    rows.sort(key=lambda x: ((x["risk"] if x["risk"] is not None else -1), x["total"]), reverse=True)
    return rows, sufficient


def run_isolation_forest(hours: int = 24, user_statuses: dict[str, dict] | None = None) -> dict:
    now = utc_now()
    since = now - timedelta(hours=hours)
    mdb_ia = mongo_db("ia")

    # Lecture strictement MongoDB avec le compte lecture seule assas_ia (aucun acces PostgreSQL)
    logs = list(
        mdb_ia.logs.find(
            time_since_filter(since - timedelta(days=HISTORY_DAYS)),
            {"_id": 0, "ts": 1, "date": 1, "action": 1, "ip": 1, "user": 1, "volume_mo": 1, "detail": 1},
        ).limit(MAX_LOGS)
    )

    blocked_ips: set[str] = set()
    for b in mdb_ia.ip_bloquees.find(
        {"expire_le": {"$gt": now}, "actif": {"$ne": False}},
        {"_id": 0, "ip": 1, "expire_le": 1},
    ):
        exp = ensure_utc(b.get("expire_le"))
        if exp and exp > now:
            blocked_ips.add(b["ip"])

    ip_buckets: dict[str, dict] = {}
    user_buckets: dict[str, dict] = {}
    # Les memes profils decoupes en tranches de 24 h : c'est ce que le modele compare
    ip_days: dict[tuple, dict] = {}
    user_days: dict[tuple, dict] = {}
    ip_history: dict[tuple, dict] = {}
    user_history: dict[tuple, dict] = {}
    current_logs = simulated = 0

    for doc in logs:
        ip = doc.get("ip") or "inconnu"
        user = doc.get("user")
        act = doc.get("action", "")
        vol = float(doc.get("volume_mo") or 0.0)
        detail = doc.get("detail") or {}
        hour = detail.get("heure_simulee")
        dt = ensure_utc(doc.get("date") or doc.get("ts"))
        if hour is None and dt is not None:
            hour = dt.hour
        is_night = hour is not None and 0 <= int(hour) <= 5
        if detail.get("source") == "trafic_simule":
            simulated += 1

        if dt is not None and dt < since:
            n = int((since - dt).total_seconds() // 86400)
            targets = [(ip_history, user_history, (ip, n), (user, n))]
        else:
            current_logs += 1
            n = int((now - dt).total_seconds() // 86400) if dt is not None else 0
            targets = [(ip_buckets, user_buckets, ip, user), (ip_days, user_days, (ip, n), (user, n))]
        for by_ip, by_user, ip_key, user_key in targets:
            add_event(by_ip.setdefault(ip_key, _new_bucket(ip)), act, user, vol, is_night)
            if user:
                add_event(by_user.setdefault(user_key, _new_bucket(user)), act, ip, vol, is_night)

    def by_entity(days: dict[tuple, dict]) -> dict[str, list[dict]]:
        out: dict[str, list[dict]] = {}
        for (key, _), bucket in days.items():
            out.setdefault(key, []).append(bucket)
        return out

    ips, ip_ok = _score_group(list(ip_buckets.values()), "ip", blocked_ips, by_entity(ip_days), list(ip_history.values()))
    users, user_ok = _score_group(
        list(user_buckets.values()), "user", blocked_ips, by_entity(user_days), list(user_history.values())
    )
    learned = min(len(ip_history), len(user_history)) >= MIN_HISTORY_PROFILES

    status_map = user_statuses or {}
    for row in ips:
        first_u = row["users"][0] if row["users"] else None
        row["user_status"] = status_map.get(first_u, {}).get("statut") if first_u else None
    for row in users:
        row["user_status"] = status_map.get(row["user"], {}).get("statut")

    sufficient_any = ip_ok or user_ok
    if not current_logs:
        note = "Aucun log sur la période sélectionnée."
        status = "donnees_insuffisantes"
    elif not sufficient_any:
        note = (
            f"Données réelles insuffisantes pour entraîner Isolation Forest "
            f"(minimum {MIN_ENTITIES_FOR_MODEL} IP ou utilisateurs distincts ; "
            f"actuellement {len(ip_buckets)} IP et {len(user_buckets)} utilisateurs). "
            f"Aucun score n'a été inventé."
        )
        status = "donnees_insuffisantes"
    elif not ip_ok or not user_ok:
        note = (
            f"Entraînement partiel sur données réelles uniquement "
            f"(IP : {'ok' if ip_ok else 'insuffisant'}, utilisateurs : {'ok' if user_ok else 'insuffisant'} ; "
            f"seuil {MIN_ENTITIES_FOR_MODEL})."
        )
        status = "partiel"
    elif learned:
        note = (
            f"L'IA a appris sur {len(ip_history)} journées d'activité passées, puis elle a jugé la période choisie."
            + (" Cet historique contient du trafic simulé." if simulated else "")
        )
        status = "ok"
    else:
        note = "Pas encore assez d'historique : l'IA compare seulement les profils de la période entre eux."
        status = "ok"

    return {
        "scanned_at": now.isoformat(),
        "hours": hours,
        "model": f"IsolationForest(n=200, contamination={CONTAMINATION})" if learned else "IsolationForest(n=120, contamination='auto')",
        "baseline": "avec_trafic_simule" if simulated else "donnees_reelles_uniquement",
        "learned": learned,
        "history_profiles": len(ip_history),
        "role": "assas_ia (MongoDB lecture seule)",
        "min_entities": MIN_ENTITIES_FOR_MODEL,
        "status": status,
        "sufficient_data": sufficient_any,
        "note": note,
        "total_logs": current_logs,
        "ips_sufficient": ip_ok,
        "users_sufficient": user_ok,
        "ips": ips,
        "users": users,
        "entities": ips,
    }

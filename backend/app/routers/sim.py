from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Request

from app import config
from app.db import mongo_db, pg_conn
from app.security import require_analyst
from app.services import siem, trafic

router = APIRouter(prefix="/api/sim", tags=["simulateur"])


@router.post("/{scenario}")
async def run_scenario(scenario: str, request: Request):
    if not config.DEMO_MODE:
        raise HTTPException(status_code=403, detail="Banc d'essai désactivé (DEMO_MODE=false).")
    require_analyst(request)

    steps: list[str] = []

    if scenario == "brute_force":
        ip = "203.0.113.45"
        total = siem.BRUTE_FORCE_THRESHOLD
        for i in range(total):
            r = await siem.evaluate_login("sara", f"mauvais-{i}", ip, create_session=False)
            steps.append(f"[{i + 1}/{total}] sara @ {ip} -> HTTP {r['status_code']} ({r['reason']})")
        return {"ok": True, "scenario": scenario, "steps": steps}

    if scenario == "rate_limit":
        ip = "203.0.113.60"
        existing_ban = siem.check_ip_blocked(ip, role="moteur")
        if existing_ban:
            steps.append(f"IP {ip} déjà bloquée ({existing_ban['ttl_sec']} s restantes).")
            return {"ok": True, "scenario": scenario, "steps": steps}
        with pg_conn("moteur") as conn:
            sara = conn.execute("SELECT id, nom FROM utilisateurs WHERE nom = 'sara'").fetchone()
        limit = config.RATE_LIMIT_PER_MIN
        now = datetime.now(timezone.utc)
        for i in range(limit):
            siem.log_event(
                "download",
                ip,
                "sara",
                {"fichier": f"doc-test-{i + 1}.pdf", "source": "banc_essai"},
                ts=now,
                volume_mo=0.12,
                role="site",
            )
        ev = await siem.check_ip_rate_limit(
            ip,
            user_id=sara["id"] if sara else None,
            username="sara",
            limit=limit,
        )
        steps.append(f"{limit} téléchargements simulés depuis {ip} en moins d'une minute.")
        if ev:
            steps.append(
                f"Règle déclenchée : {ev['regle']} (incident #{ev['incident_id']}, "
                f"actions={', '.join(ev['actions'])})."
            )
        else:
            steps.append("Aucune nouvelle alerte déclenchée (IP déjà bloquée).")
        return {"ok": True, "scenario": scenario, "steps": steps}

    if scenario == "password_spray":
        ip = "198.51.100.22"
        for target in ("admin", "sara", "youssef", "analyste"):
            r = await siem.evaluate_login(target, "Hiver2026!", ip, create_session=False)
            steps.append(f"cible={target} @ {ip} -> HTTP {r['status_code']} ({r['reason']})")
        return {"ok": True, "scenario": scenario, "steps": steps}

    if scenario == "account_takeover":
        ip = "192.0.2.77"
        fails = siem.LOGIN_AFTER_FAILS_THRESHOLD
        for i in range(fails):
            r = await siem.evaluate_login("sara", f"essai-{i}", ip, create_session=False)
            steps.append(f"échec {i + 1}/{fails} : sara @ {ip} -> HTTP {r['status_code']} ({r['reason']})")
        r = await siem.evaluate_login("sara", "soleil123", ip, create_session=False)
        steps.append(f"mot de passe valide : sara @ {ip} -> HTTP {r['status_code']} ({r['reason']})")
        return {"ok": True, "scenario": scenario, "steps": steps}

    if scenario == "stealth_theft":
        ip_attack, ip_entry = "203.0.113.46", "198.51.100.89"
        for i in range(siem.LOGIN_AFTER_FAILS_THRESHOLD - 1):
            r = await siem.evaluate_login("youssef", f"essai-{i}", ip_attack, create_session=False)
            steps.append(f"échec {i + 1} : youssef @ {ip_attack} -> HTTP {r['status_code']} ({r['reason']})")
        r = await siem.evaluate_login("youssef", "Youssef-demo-2026", ip_entry, create_session=False)
        steps.append(f"autre IP, bon mot de passe : youssef @ {ip_entry} -> HTTP {r['status_code']}")
        if not r["ok"]:
            steps.append("Arrêt : le compte est déjà suspendu ou l'IP bloquée. Réactivez youssef puis relancez.")
            return {"ok": True, "scenario": scenario, "steps": steps}
        files = [f"contrat-client-{n:02d}.pdf" for n in range(1, siem.DOWNLOAD_BURST_THRESHOLD - 1)]
        files += ["salaires-2026.xlsx", "base-clients.zip"]
        for name in files:
            siem.log_event("download", ip_entry, "youssef", {"fichier": name, "source": "banc_essai"}, volume_mo=1.4, role="site")
        steps.append(f"{len(files)} fichiers téléchargés depuis {ip_entry}")
        ev = await siem.check_download_burst(ip_entry, r["user"], files[-1])
        if ev:
            steps.append(f"Règle déclenchée : {ev['regle']} (incident #{ev['incident_id']}, actions={', '.join(ev['actions'])})")
        return {"ok": True, "scenario": scenario, "steps": steps}

    if scenario == "admin_protection":
        ip = "203.0.113.99"
        with pg_conn("moteur") as conn:
            admin_row = conn.execute("SELECT id, nom FROM utilisateurs WHERE nom = 'admin'").fetchone()
        if not admin_row:
            raise HTTPException(status_code=404, detail="Compte administrateur introuvable.")
        ev = siem.create_alert_and_incident(
            regle="protection_compte_admin",
            gravite="critique",
            ip=ip,
            user_id=admin_row["id"],
            username="admin",
            detail={"contrainte": "compte_protege_actif"},
            suspend_user=True,
            motif="Tentative de suspension du compte administrateur protégé (banc d'essai)",
        )
        await siem.broadcast_event({"type": "alert", **ev})
        steps.append("Tentative : UPDATE utilisateurs SET statut='suspendu' WHERE nom='admin'")
        steps.append(f"Résultat PostgreSQL : {', '.join(ev['actions'])}")
        steps.append(f"Incident #{ev['incident_id']} — alerte MongoDB {ev['alerte_mongo_id']}")
        return {"ok": True, "scenario": scenario, "steps": steps}

    if scenario == "night_exfiltration":
        ip = "198.51.100.88"
        with pg_conn("moteur") as conn:
            y = conn.execute("SELECT id, nom FROM utilisateurs WHERE nom = 'youssef'").fetchone()
        if not y:
            raise HTTPException(status_code=404, detail="Compte youssef introuvable.")
        now = datetime.now(timezone.utc)
        for i in range(25):
            siem.log_event(
                "download",
                ip,
                "youssef",
                {"fichier": f"archive-client-{i + 1}.zip", "octets": 950_000, "heure_simulee": 3},
                ts=now,
                volume_mo=0.906,
                role="site",
            )
        ev = siem.create_alert_and_incident(
            regle="exfiltration_nocturne",
            gravite="critique",
            ip=ip,
            user_id=y["id"],
            username="youssef",
            detail={"fichiers": 25, "volume_total_mo": round(25 * 0.906, 2), "heure_simulee": 3},
            suspend_user=True,
            motif="25 téléchargements effectués à 03h00 UTC (banc d'essai)",
        )
        await siem.broadcast_event({"type": "alert", **ev})
        steps.append(f"25 téléchargements ajoutés (youssef @ {ip}, 03h00 UTC, 0,906 Mo/fichier)")
        steps.append(f"Actions : {', '.join(ev['actions'])} — incident #{ev['incident_id']}")
        return {"ok": True, "scenario": scenario, "steps": steps}

    if scenario == "normal_traffic":
        now = datetime.now(timezone.utc)
        for ip, u in (("10.0.0.15", "sara"), ("10.0.0.22", "youssef")):
            siem.log_event("login_ok", ip, u, {"heure_simulee": 11}, ts=now, volume_mo=0.02, role="site")
            siem.log_event(
                "download",
                ip,
                u,
                {"fichier": "Guide-Procedures-Client.pdf", "heure_simulee": 14},
                ts=now,
                volume_mo=0.62,
                role="site",
            )
        steps.append("Événements normaux de jour ajoutés pour 10.0.0.15 (sara) et 10.0.0.22 (youssef).")
        return {"ok": True, "scenario": scenario, "steps": steps}

    if scenario == "normal_history":
        already = mongo_db("moteur").logs.find_one({"detail.source": trafic.SOURCE}, {"_id": 1})
        if already:
            steps.append("L'historique est déjà chargé : rien n'a été ajouté.")
            return {"ok": True, "scenario": scenario, "steps": steps}
        # On s'arrete avant l'instant present pour ne declencher aucune regle
        logs = trafic.history(datetime.now(timezone.utc) - timedelta(minutes=15))
        mongo_db("site").logs.insert_many(logs)
        steps.append(f"{len(logs)} événements normaux simulés ajoutés sur {trafic.HISTORY_DAYS} jours")
        steps.append(f"{len({d['user'] for d in logs})} clients, {len({d['ip'] for d in logs})} adresses IP, aucune attaque")
        steps.append("Chaque événement porte la marque detail.source = trafic_simule")
        return {"ok": True, "scenario": scenario, "steps": steps}

    raise HTTPException(status_code=404, detail="Scénario inconnu.")

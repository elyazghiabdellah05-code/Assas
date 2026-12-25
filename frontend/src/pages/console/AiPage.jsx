import { useCallback, useEffect, useState } from "react";
import { apiFetch, fmtTime, fmtVolume } from "../../api";
import { UserStatusTag, VerdictTag } from "../../components/SeverityTag";
import { IconRefresh } from "../../components/Icons";

function RiskBar({ risk }) {
  if (risk === null || risk === undefined) {
    return <span style={{ color: "var(--text-muted)", fontSize: 13 }}>Indéterminé</span>;
  }
  const cls = risk >= 75 ? "crit" : risk >= 50 ? "warn" : "ok";
  return (
    <div className="risk-meter">
      <div className="risk-track">
        <div className={`risk-fill ${cls}`} style={{ width: `${Math.min(100, risk)}%` }} />
      </div>
      <strong className="mono" style={{ minWidth: 38, textAlign: "right" }}>{risk}</strong>
    </div>
  );
}

const ATTACK_NAMES = {
  force_brute: "Force brute",
  pulverisation: "Pulvérisation de mot de passe",
  prise_de_compte: "Prise de compte",
  vol_de_fichiers: "Vol de fichiers",
  exfiltration_nocturne: "Exfiltration nocturne"
};
const pct = (v) => `${(v * 100).toLocaleString("fr-FR", { maximumFractionDigits: 1 })} %`;

function Reliability() {
  const [res, setRes] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function measure() {
    setBusy(true);
    setError("");
    try {
      setRes(await apiFetch("/api/dashboard/ai/evaluation"));
    } catch (err) {
      setError(err.message || "La mesure a échoué.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Fiabilité mesurée</h2>
          <p className="panel-subtitle">
            Test sur des journées normales et des attaques simulées, jamais vues pendant l’apprentissage. Rien n’est écrit dans les bases.
          </p>
        </div>
        <button type="button" className="btn btn-primary btn-sm" onClick={measure} disabled={busy}>
          {busy ? "Mesure en cours…" : "Mesurer la fiabilité"}
        </button>
      </div>
      {error && <div className="banner banner-crit">{error}</div>}
      {res && (
        <>
          <p style={{ margin: "0 0 12px" }}>{res.attaques} attaques et {res.journees_normales} journées normales testées.</p>
          <div className="table-wrap" style={{ marginBottom: 18 }}>
            <table className="data-table">
              <thead>
                <tr><th>Détection</th><th>Attaques détectées (rappel)</th><th>Attaques ratées</th><th>Fausses alertes</th><th>Précision</th></tr>
              </thead>
              <tbody>
                {[["Règles fixes seules", res.regles], ["IA seule", res.ia], ["Règles + IA", res.ensemble]].map(([name, r]) => (
                  <tr key={name}>
                    <td><strong>{name}</strong></td>
                    <td>{r.detectees} ({pct(r.rappel)})</td>
                    <td>{r.ratees}</td>
                    <td>{r.fausses_alertes} ({pct(r.taux_fausses_alertes)} des journées)</td>
                    <td>{pct(r.precision)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr><th>Type d’attaque</th><th>Vitesse</th><th>Vues par les règles</th><th>Vues par l’IA</th></tr>
              </thead>
              <tbody>
                {res.par_attaque.map((a) => (
                  <tr key={`${a.attaque}-${a.lente}`}>
                    <td>{ATTACK_NAMES[a.attaque] || a.attaque}</td>
                    <td>{a.lente ? "Lente" : "Rapide"}</td>
                    <td>{pct(a.regles)}</td>
                    <td>{pct(a.ia)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}

export default function AiPage() {
  const [hours, setHours] = useState(24);
  const [tab, setTab] = useState("ips");
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async (h) => {
    setLoading(true);
    setError("");
    try {
      const res = await apiFetch(`/api/dashboard/ai?hours=${h}`);
      setData(res);
    } catch (err) {
      setError(err.message || "Erreur lors de l'analyse IA.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load(hours);
  }, [hours, load]);

  const bannerCls =
    data?.status === "ok" ? "banner-ok" : data?.status === "partiel" ? "banner-warn" : "banner-info";

  return (
    <>
      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Analyse comportementale Isolation Forest</h2>
            <p className="panel-subtitle">
              L’IA apprend l’activité habituelle, puis signale ce qui en sort. Elle lit les logs MongoDB avec le compte en lecture seule <span className="mono">assas_ia</span> et ne bloque jamais personne.
            </p>
          </div>
          <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
            <select className="select" style={{ width: 180 }} value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Période d'analyse">
              <option value={1}>Dernière heure</option>
              <option value={24}>24 dernières heures</option>
              <option value={168}>7 derniers jours</option>
            </select>
            <button type="button" className="btn btn-primary btn-sm" onClick={() => load(hours)} disabled={loading}>
              <IconRefresh size={16} />
              {loading ? "Analyse…" : "Relancer l’analyse"}
            </button>
          </div>
        </div>

        {error && <div className="banner banner-crit">{error}</div>}

        {data && (
          <>
            <div className={`banner ${bannerCls}`} style={{ marginBottom: 14 }}>
              <div>
                <strong>
                  {data.status === "ok"
                    ? (data.learned ? "Modèle entraîné sur l’historique" : "Comparaison entre profils")
                    : data.status === "partiel"
                    ? "Entraînement partiel"
                    : "Données insuffisantes : aucun score inventé"}
                </strong>
                <div style={{ marginTop: 4 }}>{data.note}</div>
              </div>
              <span style={{ fontSize: 13, whiteSpace: "nowrap" }}>{fmtTime(data.scanned_at)}</span>
            </div>

            <div className="kpi-grid">
              <div className="kpi-card">
                <span className="kpi-label">Logs analysés</span>
                <span className="kpi-value info">{data.total_logs}</span>
                <span className="kpi-hint">{data.learned ? `Appris sur ${data.history_profiles} journées passées` : `Seuil minimum : ${data.min_entities} entités distinctes`}</span>
              </div>
              <div className="kpi-card">
                <span className="kpi-label">Adresses IP observées</span>
                <span className="kpi-value">{data.ips?.length || 0}</span>
                <span className="kpi-hint">{data.ips_sufficient ? "Score calculé" : "Volume insuffisant"}</span>
              </div>
              <div className="kpi-card">
                <span className="kpi-label">Utilisateurs observés</span>
                <span className="kpi-value">{data.users?.length || 0}</span>
                <span className="kpi-hint">{data.users_sufficient ? "Score calculé" : "Volume insuffisant"}</span>
              </div>
            </div>
          </>
        )}
      </section>

      {data && (
        <section className="panel">
          <div className="tabs" style={{ marginBottom: 16 }}>
            <button type="button" className={`tab-btn ${tab === "ips" ? "active" : ""}`} onClick={() => setTab("ips")}>
              Par adresse IP ({data.ips?.length || 0})
            </button>
            <button type="button" className={`tab-btn ${tab === "users" ? "active" : ""}`} onClick={() => setTab("users")}>
              Par utilisateur ({data.users?.length || 0})
            </button>
          </div>

          {tab === "ips" ? (
            data.ips?.length ? (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Adresse IP</th>
                      <th>Score /100</th>
                      <th>Verdict</th>
                      <th>Comptes liés</th>
                      <th>Événements</th>
                      <th>Échecs</th>
                      <th>Volume</th>
                      <th>Nuit</th>
                      <th>Signaux observés</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.ips.map((row) => (
                      <tr key={row.ip}>
                        <td>
                          <div className="mono"><strong>{row.ip}</strong></div>
                          {row.is_blocked && <span className="tag tag-crit" style={{ marginTop: 4 }}>IP bloquée</span>}
                        </td>
                        <td><RiskBar risk={row.risk} /></td>
                        <td><VerdictTag value={row.verdict} /></td>
                        <td>{row.users?.length ? row.users.join(", ") : "—"}</td>
                        <td>{row.total}</td>
                        <td>{row.fails}</td>
                        <td className="mono">{fmtVolume(row.volume_mo)}</td>
                        <td>{row.night_pct}%</td>
                        <td style={{ color: "var(--text-secondary)", fontSize: 13 }}>{(row.reasons || []).join(" · ")}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="empty-state">Aucune adresse IP observée sur cette période.</div>
            )
          ) : data.users?.length ? (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Utilisateur</th>
                    <th>Statut</th>
                    <th>Score /100</th>
                    <th>Verdict</th>
                    <th>Adresses IP</th>
                    <th>Événements</th>
                    <th>Échecs</th>
                    <th>Volume</th>
                    <th>Signaux observés</th>
                  </tr>
                </thead>
                <tbody>
                  {data.users.map((row) => (
                    <tr key={row.user}>
                      <td><strong>{row.user}</strong></td>
                      <td>{row.user_status ? <UserStatusTag value={row.user_status} /> : "—"}</td>
                      <td><RiskBar risk={row.risk} /></td>
                      <td><VerdictTag value={row.verdict} /></td>
                      <td className="mono">{row.ips?.join(", ") || "—"}</td>
                      <td>{row.total}</td>
                      <td>{row.fails}</td>
                      <td className="mono">{fmtVolume(row.volume_mo)}</td>
                      <td style={{ color: "var(--text-secondary)", fontSize: 13 }}>{(row.reasons || []).join(" · ")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="empty-state">Aucun utilisateur observé sur cette période.</div>
          )}
        </section>
      )}
      <Reliability />
    </>
  );
}

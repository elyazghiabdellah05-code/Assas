import { useEffect, useState } from "react";
import { Link, useOutletContext } from "react-router-dom";
import { apiFetch, fmtShort, fmtTtl } from "../../api";
import EventHistogram from "../../components/EventHistogram";
import { SeverityTag } from "../../components/SeverityTag";
import { ruleLabel } from "../../ruleInfo";

export default function OverviewPage() {
  const { overview, reloadOverview, openIncident } = useOutletContext();
  const [tick, setTick] = useState(0);
  const [busyIp, setBusyIp] = useState("");
  const [msg, setMsg] = useState("");

  useEffect(() => {
    const t = setInterval(() => setTick((x) => x + 1), 1000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    setTick(0);
  }, [overview]);

  if (!overview) {
    return <div className="empty-state">Chargement de la vue d’ensemble…</div>;
  }

  const k = overview.kpis || {};
  const activeBlocks = (overview.blocks || [])
    .map((b) => ({ ...b, liveTtl: Math.max(0, (b.ttl_sec || 0) - tick) }))
    .filter((b) => b.liveTtl > 0);
  const recentIncidents = (overview.incidents || []).slice(0, 10);

  async function unblock(ip) {
    setBusyIp(ip);
    setMsg("");
    try {
      await apiFetch(`/api/dashboard/blocks/${encodeURIComponent(ip)}/unblock`, { method: "POST" });
      setMsg(`Adresse IP ${ip} débloquée.`);
      reloadOverview();
    } catch (err) {
      setMsg(err.message);
    } finally {
      setBusyIp("");
    }
  }

  return (
    <>
      {msg && <div className="banner banner-info">{msg}</div>}

      <section className="kpi-grid" aria-label="Indicateurs clés">
        <div className="kpi-card">
          <span className="kpi-label">Incidents ouverts / en cours</span>
          <span className={`kpi-value ${k.open_incidents > 0 ? "crit" : "accent"}`}>{k.open_incidents ?? 0}</span>
          <span className="kpi-hint">{k.active_alerts ?? 0} alerte(s) à traiter</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Adresses IP bloquées</span>
          <span className={`kpi-value ${activeBlocks.length > 0 ? "warn" : "accent"}`}>{activeBlocks.length}</span>
          <span className="kpi-hint">Blocage automatique 15 minutes</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Comptes suspendus</span>
          <span className={`kpi-value ${k.suspended_users > 0 ? "crit" : "accent"}`}>{k.suspended_users ?? 0}</span>
          <span className="kpi-hint">Réactivation avec motif obligatoire</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Événements (24 h)</span>
          <span className="kpi-value info">{k.events_24h ?? 0}</span>
          <span className="kpi-hint">Limite active : {overview.rate_limit_per_min ?? 20} req./min par IP</span>
        </div>
      </section>

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Activité des 24 dernières heures</h2>
            <p className="panel-subtitle">Événements par heure, depuis les logs MongoDB</p>
          </div>
          <Link to="/console/search" className="btn btn-sm">Explorer les journaux</Link>
        </div>
        <EventHistogram data={overview.timeline || []} />
      </section>

      <section className="split-grid">
        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Incidents récents</h2>
              <p className="panel-subtitle">Cliquez sur une ligne pour ouvrir le détail et les actions</p>
            </div>
            <Link to="/console/incidents" className="btn btn-sm">Voir tout</Link>
          </div>
          {recentIncidents.length ? (
            <div className="table-wrap">
              <table className="data-table compact">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Règle</th>
                    <th>Gravité</th>
                    <th>IP source</th>
                    <th>Compte</th>
                    <th>Date (UTC)</th>
                  </tr>
                </thead>
                <tbody>
                  {recentIncidents.map((inc) => (
                    <tr key={inc.id} className="clickable" onClick={() => openIncident(inc.id)}>
                      <td className="mono">#{inc.id}</td>
                      <td>{ruleLabel(inc.type)}</td>
                      <td><SeverityTag value={inc.gravite} /></td>
                      <td className="mono">{inc.ip_source || "—"}</td>
                      <td>{inc.utilisateur || "—"}</td>
                      <td className="mono" style={{ whiteSpace: "nowrap" }}>{fmtShort(inc.cree_le)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="empty-state">Aucun incident enregistré pour le moment.</div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Blocages IP actifs</h2>
              <p className="panel-subtitle">Déblocage automatique à la fin du compte à rebours</p>
            </div>
            <Link to="/console/access" className="btn btn-sm">Gérer</Link>
          </div>
          {activeBlocks.length ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {activeBlocks.map((b) => (
                <div
                  key={b.ip}
                  style={{
                    padding: 12,
                    borderRadius: 6,
                    border: "1px solid var(--border)",
                    background: "var(--bg-elevated)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 8
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
                    <strong className="mono" style={{ fontSize: 14 }}>{b.ip}</strong>
                    <span className="tag tag-warn mono">{fmtTtl(b.liveTtl)}</span>
                  </div>
                  <div style={{ fontSize: 13, color: "var(--text-secondary)" }}>{b.raison || b.motif || "Blocage actif"}</div>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                    {b.incident_id ? (
                      <button type="button" className="btn btn-ghost btn-sm" onClick={() => openIncident(b.incident_id)}>
                        Incident #{b.incident_id}
                      </button>
                    ) : <span />}
                    <button type="button" className="btn btn-sm btn-warn" disabled={busyIp === b.ip} onClick={() => unblock(b.ip)}>
                      {busyIp === b.ip ? "Déblocage…" : "Débloquer"}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="empty-state">Aucune adresse IP n’est actuellement bloquée.</div>
          )}
        </div>
      </section>
    </>
  );
}

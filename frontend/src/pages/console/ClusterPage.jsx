import { useState } from "react";
import { useOutletContext } from "react-router-dom";
import { apiFetch, fmtTime } from "../../api";
import { ActionTag } from "../../components/SeverityTag";

const STATE_LABELS = {
  primaire: "Chef : reçoit les écritures",
  secondaire: "Copie",
  "en ligne": "En ligne",
  "hors ligne": "Hors ligne"
};

function describe(health) {
  const pg = health?.postgres || {};
  const pgNodes = [
    { host: "postgres", state: pg.primary === "primary" ? "primaire" : pg.primary === "standby" ? "secondaire" : "hors ligne" },
    {
      host: "postgres-copie",
      state: pg.replica === "streaming" ? "secondaire" : pg.replica === "promoted" ? "primaire" : "hors ligne"
    }
  ];
  const neo = health?.neo4j || {};
  return [
    { name: "PostgreSQL", role: "Comptes, incidents et actions", nodes: pgNodes },
    { name: "MongoDB", role: "Logs, alertes et IP bloquées", nodes: health?.mongo?.nodes_detail || [] },
    { name: "Neo4j", role: "Carte des attaques", nodes: neo.nodes_detail || [], disabled: neo.enabled === false }
  ];
}

function EngineCard({ engine, children }) {
  const online = engine.nodes.filter((n) => n.state !== "hors ligne").length;
  const total = engine.nodes.length;
  const leaders = engine.nodes.filter((n) => n.state === "primaire").length;
  let tag = { cls: "tag-ok", text: "Tout est en ligne" };
  if (engine.disabled) tag = { cls: "", text: "Désactivé" };
  else if (!online) tag = { cls: "tag-crit", text: "Hors ligne" };
  else if (!leaders) tag = { cls: "tag-crit", text: "Pas de chef" };
  else if (leaders > 1) tag = { cls: "tag-crit", text: "2 chefs : à réparer" };
  else if (online < total) tag = { cls: "tag-warn", text: `${total - online} serveur(s) en panne` };

  return (
    <article className="engine-card">
      <div className="engine-head">
        <div>
          <h3 className="engine-name">{engine.name}</h3>
          <p className="panel-subtitle">{engine.role}</p>
        </div>
        <span className={`tag ${tag.cls}`}>{tag.text}</span>
      </div>
      {engine.nodes.length > 0 && (
        <ul className="node-list">
          {engine.nodes.map((n) => (
            <li key={n.host} className={`node-row ${n.state === "hors ligne" ? "down" : n.state === "primaire" ? "leader" : ""}`}>
              <span className="node-dot" aria-hidden="true" />
              <span className="mono">{n.host.split(":")[0]}</span>
              <span className="node-state">{STATE_LABELS[n.state] || n.state}</span>
            </li>
          ))}
        </ul>
      )}
      {children}
    </article>
  );
}

function PostgresFailover({ health, onDone }) {
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pg = health?.postgres || {};

  if (pg.replica === "promoted") {
    return (
      <p className="engine-note">
        Pour revenir à la normale, lancez <code className="mono">bash postgres/retour.sh</code> dans le terminal.
      </p>
    );
  }
  if (pg.primary !== "offline" || pg.replica !== "streaming") return null;

  async function promote() {
    setBusy(true);
    setError("");
    try {
      await apiFetch("/api/dashboard/cluster/failover", { method: "POST" });
      setConfirming(false);
    } catch (err) {
      setError(err.message || "La bascule a échoué.");
    } finally {
      setBusy(false);
      onDone();
    }
  }

  return (
    <div className="engine-note">
      <p>{confirming
        ? "postgres-copie va devenir le chef. Ne relancez pas postgres à la main ensuite."
        : "Le chef est en panne : le site ne peut plus écrire."}</p>
      {error && <p className="engine-error" role="alert">{error}</p>}
      <div className="engine-buttons">
        {confirming ? (
          <>
            <button type="button" className="btn btn-primary btn-sm" onClick={promote} disabled={busy}>
              {busy ? "Bascule en cours…" : "Confirmer la bascule"}
            </button>
            <button type="button" className="btn btn-sm" onClick={() => setConfirming(false)} disabled={busy}>Annuler</button>
          </>
        ) : (
          <button type="button" className="btn btn-primary btn-sm" onClick={() => setConfirming(true)}>
            Basculer sur postgres-copie
          </button>
        )}
      </div>
    </div>
  );
}

export default function ClusterPage() {
  const { overview, openIncident, reloadOverview } = useOutletContext();
  const actions = overview?.actions || [];

  return (
    <>
      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">État des 3 bases</h2>
            <p className="panel-subtitle">Mis à jour toutes les 20 secondes, ou avec le bouton Actualiser</p>
          </div>
        </div>
        {overview ? (
          <div className="engine-grid">
            {describe(overview.health).map((e) => (
              <EngineCard key={e.name} engine={e}>
                {e.name === "PostgreSQL" && <PostgresFailover health={overview.health} onDone={reloadOverview} />}
              </EngineCard>
            ))}
          </div>
        ) : (
          <div className="empty-state">Chargement de l’état des bases…</div>
        )}
      </section>

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Journal des actions ({actions.length})</h2>
            <p className="panel-subtitle">Chaque blocage, suspension, réactivation et bascule, avec son auteur et son motif</p>
          </div>
        </div>
        {actions.length ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr><th>Date</th><th>Type</th><th>Auteur</th><th>Incident</th><th>Motif</th></tr>
              </thead>
              <tbody>
                {actions.map((a) => (
                  <tr key={`${a.type}-${a.id}`}>
                    <td className="mono" style={{ whiteSpace: "nowrap" }}>{fmtTime(a.fait_le)}</td>
                    <td><ActionTag value={a.type} /></td>
                    <td><strong>{a.auteur}</strong></td>
                    <td>
                      {a.incident_id ? (<button type="button" className="btn btn-ghost btn-sm" onClick={() => openIncident(a.incident_id)}>
                        #{a.incident_id}
                      </button>) : "—"}
                    </td>
                    <td>{a.motif}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="empty-state">Aucune action enregistrée pour le moment.</div>
        )}
      </section>
    </>
  );
}

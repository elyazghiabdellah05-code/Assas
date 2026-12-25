import { useMemo, useState } from "react";
import { useOutletContext } from "react-router-dom";
import { fmtTime } from "../../api";
import { SeverityTag, StatusTag } from "../../components/SeverityTag";
import { ruleLabel } from "../../ruleInfo";

export default function IncidentsPage() {
  const { overview, openIncident } = useOutletContext();
  const [statusFilter, setStatusFilter] = useState("tous");
  const [sevFilter, setSevFilter] = useState("toutes");
  const [term, setTerm] = useState("");

  const rows = useMemo(() => {
    const list = overview?.incidents || [];
    const q = term.trim().toLowerCase();
    return list.filter((inc) => {
      if (statusFilter !== "tous" && inc.statut !== statusFilter) return false;
      if (sevFilter !== "toutes" && inc.gravite !== sevFilter) return false;
      if (!q) return true;
      return (
        String(inc.id).includes(q) ||
        ruleLabel(inc.type).toLowerCase().includes(q) ||
        (inc.ip_source || "").toLowerCase().includes(q) ||
        (inc.utilisateur || "").toLowerCase().includes(q)
      );
    });
  }, [overview, statusFilter, sevFilter, term]);

  return (
    <section className="panel">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Registre des incidents ({rows.length})</h2>
          <p className="panel-subtitle">Sélectionnez un incident pour consulter l’alerte MongoDB et les actions PostgreSQL</p>
        </div>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <input
            className="input"
            style={{ width: 240 }}
            placeholder="Filtrer par IP, compte, règle…"
            value={term}
            onChange={(e) => setTerm(e.target.value)}
            aria-label="Filtrer les incidents"
          />
          <select className="select" style={{ width: 155 }} value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} aria-label="Filtrer par statut">
            <option value="tous">Tous statuts</option>
            <option value="ouvert">Ouverts</option>
            <option value="en_cours">En cours</option>
            <option value="ferme">Fermés</option>
          </select>
          <select className="select" style={{ width: 155 }} value={sevFilter} onChange={(e) => setSevFilter(e.target.value)} aria-label="Filtrer par gravité">
            <option value="toutes">Toutes gravités</option>
            <option value="critique">Critique</option>
            <option value="haute">Haute</option>
            <option value="moyenne">Moyenne</option>
            <option value="faible">Faible</option>
          </select>
        </div>
      </div>

      {rows.length ? (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Règle déclenchée</th>
                <th>Gravité</th>
                <th>Statut</th>
                <th>IP source</th>
                <th>Compte concerné</th>
                <th>Détecté le</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((inc) => (
                <tr key={inc.id} className="clickable" onClick={() => openIncident(inc.id)}>
                  <td className="mono">#{inc.id}</td>
                  <td><strong>{ruleLabel(inc.type)}</strong></td>
                  <td><SeverityTag value={inc.gravite} /></td>
                  <td><StatusTag value={inc.statut} /></td>
                  <td className="mono">{inc.ip_source || "—"}</td>
                  <td>{inc.utilisateur || "—"}</td>
                  <td className="mono">{fmtTime(inc.cree_le)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="empty-state">Aucun incident ne correspond aux filtres sélectionnés.</div>
      )}
    </section>
  );
}

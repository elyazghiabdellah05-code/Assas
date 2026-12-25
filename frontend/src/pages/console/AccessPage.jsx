import { useEffect, useState } from "react";
import { useOutletContext } from "react-router-dom";
import { apiFetch, fmtTime, fmtTtl } from "../../api";
import ReactivateModal from "../../components/ReactivateModal";
import { UserStatusTag } from "../../components/SeverityTag";
import { roleLabel } from "../../ruleInfo";

export default function AccessPage() {
  const { overview, reloadOverview, openIncident } = useOutletContext();
  const [tick, setTick] = useState(0);
  const [busyIp, setBusyIp] = useState("");
  const [modalUser, setModalUser] = useState(null);
  const [banner, setBanner] = useState(null);

  useEffect(() => {
    const t = setInterval(() => setTick((x) => x + 1), 1000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    setTick(0);
  }, [overview]);

  const blocks = (overview?.blocks || [])
    .map((b) => ({ ...b, liveTtl: Math.max(0, (b.ttl_sec || 0) - tick) }))
    .filter((b) => b.liveTtl > 0);
  const users = overview?.users || [];

  async function unblock(ip) {
    setBusyIp(ip);
    setBanner(null);
    try {
      await apiFetch(`/api/dashboard/blocks/${encodeURIComponent(ip)}/unblock`, { method: "POST" });
      setBanner({ type: "ok", text: `Adresse IP ${ip} débloquée avec succès.` });
      reloadOverview();
    } catch (err) {
      setBanner({ type: "crit", text: err.message || "Échec du déblocage." });
    } finally {
      setBusyIp("");
    }
  }

  return (
    <>
      {banner && <div className={`banner banner-${banner.type}`}>{banner.text}</div>}

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Adresses IP bloquées ({blocks.length})</h2>
            <p className="panel-subtitle">Le blocage dure 15 minutes, puis se termine tout seul</p>
          </div>
        </div>
        {blocks.length ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Adresse IP</th>
                  <th>Motif</th>
                  <th>Bloqué le</th>
                  <th>Temps restant</th>
                  <th>Incident</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {blocks.map((b) => (
                  <tr key={b.ip}>
                    <td className="mono"><strong>{b.ip}</strong></td>
                    <td>{b.raison || b.motif || "—"}</td>
                    <td className="mono">{fmtTime(b.bloque_le)}</td>
                    <td><span className="tag tag-warn mono">{fmtTtl(b.liveTtl)}</span></td>
                    <td>
                      {b.incident_id ? (
                        <button type="button" className="btn btn-ghost btn-sm" onClick={() => openIncident(b.incident_id)}>
                          #{b.incident_id}
                        </button>
                      ) : "—"}
                    </td>
                    <td>
                      <button type="button" className="btn btn-sm btn-warn" disabled={busyIp === b.ip} onClick={() => unblock(b.ip)}>
                        {busyIp === b.ip ? "Déblocage…" : "Débloquer"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="empty-state">Aucune adresse IP bloquée actuellement.</div>
        )}
      </section>

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Comptes utilisateurs ({users.length})</h2>
            <p className="panel-subtitle">Le compte administrateur protégé ne peut jamais être suspendu. La réactivation exige un motif tracé.</p>
          </div>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Identifiant</th>
                <th>Rôle</th>
                <th>Statut</th>
                <th>Créé le</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id}>
                  <td><strong>{u.nom}</strong></td>
                  <td>{roleLabel(u.role)}</td>
                  <td><UserStatusTag value={u.statut} protege={u.protege} /></td>
                  <td className="mono">{fmtTime(u.cree_le)}</td>
                  <td>
                    {u.statut === "suspendu" && !u.protege ? (
                      <button type="button" className="btn btn-sm btn-primary" onClick={() => setModalUser(u)}>
                        Réactiver…
                      </button>
                    ) : (
                      <span style={{ color: "var(--text-muted)", fontSize: 13 }}>
                        {u.protege ? "Immunité active" : "Aucune action requise"}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <ReactivateModal
        user={modalUser}
        onClose={() => setModalUser(null)}
        onSuccess={(res) => {
          setBanner({ type: "ok", text: `Compte « ${res.user} » réactivé par ${res.auteur} (motif : ${res.motif}).` });
          reloadOverview();
        }}
      />
    </>
  );
}

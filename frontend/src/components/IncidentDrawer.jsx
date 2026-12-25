import { useCallback, useEffect, useState } from "react";
import { apiFetch, fmtTime } from "../api";
import { RULE_DESCRIPTIONS, ruleLabel, statusLabel } from "../ruleInfo";
import { IconClose } from "./Icons";
import ReactivateModal from "./ReactivateModal";
import { ActionTag, SeverityTag, StatusTag, UserStatusTag } from "./SeverityTag";

export default function IncidentDrawer({ incidentId, onClose, onUpdated }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [feedback, setFeedback] = useState("");
  const [busy, setBusy] = useState(false);
  const [modalUser, setModalUser] = useState(null);

  const load = useCallback(async () => {
    if (!incidentId) return;
    setLoading(true);
    setError("");
    try {
      const res = await apiFetch(`/api/dashboard/incidents/${incidentId}`);
      setData(res);
    } catch (err) {
      setError(err.message || "Impossible de charger l'incident.");
    } finally {
      setLoading(false);
    }
  }, [incidentId]);

  useEffect(() => {
    setFeedback("");
    load();
  }, [load]);

  useEffect(() => {
    if (!incidentId) return;
    const onKey = (e) => {
      if (e.key === "Escape" && !modalUser) onClose?.();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [incidentId, modalUser, onClose]);

  if (!incidentId) return null;

  async function setStatus(statut) {
    setBusy(true);
    setError("");
    setFeedback("");
    try {
      await apiFetch(`/api/dashboard/incidents/${incidentId}/status`, {
        method: "POST",
        body: JSON.stringify({ statut })
      });
      setFeedback(`Statut mis à jour : ${statusLabel(statut)}.`);
      await load();
      onUpdated?.();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function unblockIp(ip) {
    setBusy(true);
    setError("");
    setFeedback("");
    try {
      await apiFetch(`/api/dashboard/blocks/${encodeURIComponent(ip)}/unblock`, { method: "POST" });
      setFeedback(`Adresse IP ${ip} débloquée.`);
      await load();
      onUpdated?.();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  const inc = data?.incident;

  return (
    <>
      <div className="backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-label="Détail de l'incident">
        <div className="drawer" onClick={(e) => e.stopPropagation()}>
          <div className="drawer-header">
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                <h2 className="panel-title" style={{ fontSize: 18 }}>Incident #{incidentId}</h2>
                {inc && <SeverityTag value={inc.gravite} />}
                {inc && <StatusTag value={inc.statut} />}
              </div>
              {inc && (
                <p className="panel-subtitle" style={{ marginTop: 6 }}>
                  {ruleLabel(inc.type)} — détecté le {fmtTime(inc.cree_le)}
                </p>
              )}
            </div>
            <button type="button" className="btn btn-ghost btn-icon" onClick={onClose} aria-label="Fermer le panneau">
              <IconClose />
            </button>
          </div>

          <div className="drawer-body">
            {loading && <div className="empty-state">Chargement du détail de l’incident…</div>}
            {error && <div className="banner banner-crit">{error}</div>}
            {feedback && <div className="banner banner-ok">{feedback}</div>}

            {inc && (
              <>
                <div className="panel" style={{ padding: 14, background: "var(--bg-elevated)" }}>
                  <div style={{ fontSize: 13, color: "var(--text-secondary)" }}>
                    {RULE_DESCRIPTIONS[inc.type] || "Règle de détection personnalisée."}
                  </div>
                </div>

                <div className="kv-grid" style={{ marginTop: 0 }}>
                  <div className="kv-item"><span className="kv-key">Règle :</span>{ruleLabel(inc.type)}</div>
                  <div className="kv-item"><span className="kv-key">IP source :</span><span className="mono">{inc.ip_source || "—"}</span></div>
                  <div className="kv-item">
                    <span className="kv-key">Compte :</span>
                    {inc.utilisateur || "—"}
                    {inc.utilisateur && (
                      <span style={{ marginLeft: 8 }}>
                        <UserStatusTag value={inc.utilisateur_statut} protege={inc.utilisateur_protege} />
                      </span>
                    )}
                  </div>
                  <div className="kv-item"><span className="kv-key">Blocage IP :</span>{inc.ip_blocked ? "Actif" : "Inactif"}</div>
                </div>

                <div className="panel" style={{ padding: 14 }}>
                  <div className="panel-title" style={{ marginBottom: 10 }}>Traitement et actions</div>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
                    {(["ouvert", "en_cours", "ferme"]).map((st) => (
                      <button
                        key={st}
                        type="button"
                        disabled={busy || inc.statut === st}
                        className={`btn btn-sm ${inc.statut === st ? "btn-primary" : ""}`}
                        onClick={() => setStatus(st)}
                      >
                        Marquer « {statusLabel(st)} »
                      </button>
                    ))}
                  </div>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                    {inc.ip_blocked && inc.ip_source && (
                      <button type="button" className="btn btn-sm btn-warn" disabled={busy} onClick={() => unblockIp(inc.ip_source)}>
                        Débloquer {inc.ip_source}
                      </button>
                    )}
                    {inc.utilisateur_id && inc.utilisateur_statut === "suspendu" && !inc.utilisateur_protege && (
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        disabled={busy}
                        onClick={() => setModalUser({ id: inc.utilisateur_id, nom: inc.utilisateur })}
                      >
                        Réactiver « {inc.utilisateur} »
                      </button>
                    )}
                  </div>
                </div>

                <div className="panel" style={{ padding: 14 }}>
                  <div className="panel-title" style={{ marginBottom: 10 }}>Historique des actions PostgreSQL</div>
                  {data.actions?.length ? (
                    <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                      {data.actions.map((a) => (
                        <div key={a.id} style={{ padding: 10, background: "var(--bg-elevated)", borderRadius: 6, border: "1px solid var(--border)" }}>
                          <div style={{ display: "flex", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
                            <ActionTag value={a.type} />
                            <span style={{ fontSize: 13, color: "var(--text-muted)" }}>{fmtTime(a.fait_le)}</span>
                          </div>
                          <div style={{ marginTop: 6, fontSize: 14, color: "var(--text-primary)" }}>{a.motif}</div>
                          <div style={{ marginTop: 2, fontSize: 13, color: "var(--text-muted)" }}>Auteur : {a.auteur}</div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="empty-state">Aucune action enregistrée pour cet incident.</div>
                  )}
                </div>

                {data.mongo_alert && (
                  <div className="panel" style={{ padding: 14 }}>
                    <div className="panel-title" style={{ marginBottom: 10 }}>Document d’alerte MongoDB</div>
                    <pre className="json-box">{JSON.stringify(data.mongo_alert, null, 2)}</pre>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      </div>

      <ReactivateModal
        user={modalUser}
        onClose={() => setModalUser(null)}
        onSuccess={async (res) => {
          setFeedback(`Compte « ${res.user} » réactivé avec motif enregistré.`);
          await load();
          onUpdated?.();
        }}
      />
    </>
  );
}

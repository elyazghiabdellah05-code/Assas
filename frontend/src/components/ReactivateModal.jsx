import { useEffect, useState } from "react";
import { apiFetch } from "../api";
import { IconClose } from "./Icons";

export default function ReactivateModal({ user, onClose, onSuccess }) {
  const [motif, setMotif] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setMotif("");
    setError("");
  }, [user?.id]);

  if (!user) return null;

  async function submit(e) {
    e.preventDefault();
    const cleaned = motif.trim();
    if (cleaned.length < 3) {
      setError("Veuillez saisir un motif explicite d'au moins 3 caractères.");
      return;
    }
    if (cleaned.length > 300) {
      setError("Le motif ne doit pas dépasser 300 caractères.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const res = await apiFetch(`/api/dashboard/users/${user.id}/reactivate`, {
        method: "POST",
        body: JSON.stringify({ motif: cleaned })
      });
      onSuccess?.(res);
      onClose?.();
    } catch (err) {
      setError(err.message || "Échec de la réactivation.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-labelledby="reactivate-title">
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="panel-header" style={{ marginBottom: 0 }}>
          <div>
            <h2 id="reactivate-title" className="panel-title">Réactiver le compte « {user.nom} »</h2>
            <p className="panel-subtitle">Le motif et votre identifiant seront enregistrés dans le journal d’audit.</p>
          </div>
          <button type="button" className="btn btn-ghost btn-icon" onClick={onClose} aria-label="Fermer">
            <IconClose />
          </button>
        </div>

        <form onSubmit={submit} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div className="field">
            <label htmlFor="motif-input">Motif de réactivation (obligatoire)</label>
            <textarea
              id="motif-input"
              className="textarea"
              placeholder="Ex. : Vérification téléphonique effectuée avec l'utilisateur, réinitialisation du mot de passe confirmée."
              value={motif}
              onChange={(e) => setMotif(e.target.value)}
              maxLength={300}
              autoFocus
            />
            <span style={{ fontSize: 13, color: "var(--text-muted)", alignSelf: "flex-end" }}>
              {motif.trim().length} / 300 caractères
            </span>
          </div>

          {error && <div className="banner banner-crit">{error}</div>}

          <div style={{ display: "flex", justifyContent: "flex-end", gap: 10 }}>
            <button type="button" className="btn" onClick={onClose} disabled={busy}>Annuler</button>
            <button type="submit" className="btn btn-primary" disabled={busy || motif.trim().length < 3}>
              {busy ? "Réactivation…" : "Confirmer la réactivation"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

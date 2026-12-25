import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { apiFetch, ensureCsrfToken, fmtDay } from "../../api";
import { IconDownload, IconLogout } from "../../components/Icons";

export default function SitePortalPage() {
  const navigate = useNavigate();
  const [user, setUser] = useState(null);
  const [docs, setDocs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [downloading, setDownloading] = useState("");
  const [notice, setNotice] = useState(null);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const me = await apiFetch("/api/site/auth/me");
        if (!active) return;
        setUser(me.user);
        const list = await apiFetch("/api/site/documents");
        if (!active) return;
        setDocs(list.documents || []);
      } catch (err) {
        if (!active) return;
        if (err.status === 401) {
          navigate("/site/login", { replace: true });
        } else {
          setNotice({ type: "error", text: err.message || "Accès impossible aux documents." });
        }
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => { active = false; };
  }, [navigate]);

  async function download(doc) {
    setDownloading(doc.id);
    setNotice(null);
    try {
      const csrf = await ensureCsrfToken();
      const res = await fetch(`/api/site/documents/${doc.id}/download`, {
        method: "POST",
        credentials: "include",
        headers: csrf ? { "X-CSRF-Token": csrf } : {}
      });
      if (!res.ok) {
        let msg = `Erreur HTTP ${res.status}`;
        try {
          const j = await res.json();
          msg = j.detail || j.message || msg;
        } catch {
          // Garder msg par defaut
        }
        throw new Error(msg);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = doc.name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setNotice({ type: "ok", text: `Document « ${doc.name} » téléchargé.` });
    } catch (err) {
      setNotice({ type: "error", text: err.message || "Échec du téléchargement." });
    } finally {
      setDownloading("");
    }
  }

  async function logout() {
    try {
      await apiFetch("/api/site/auth/logout", { method: "POST" });
    } catch {
      // Redirection quand meme
    }
    navigate("/site/login", { replace: true });
  }

  return (
    <div className="site-shell">
      <header className="site-header">
        <div className="site-brand">
          <div className="site-brand-mark">AG</div>
          <div>
            <div className="site-brand-name">Atlas Gestion</div>
            <div className="site-brand-sub">Espace client sécurisé</div>
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
          {user && <span style={{ color: "#2A3742", fontWeight: 600 }}>Bonjour, {user.nom}</span>}
          <button type="button" className="site-btn site-btn-secondary" onClick={logout}>
            <IconLogout size={16} />
            Déconnexion
          </button>
        </div>
      </header>

      <main className="site-main">
        <div className="site-card">
          <h1 style={{ margin: 0, fontSize: 22, color: "#172027" }}>Vos documents</h1>
          <p style={{ margin: "6px 0 0", color: "#4E5E6C" }}>
            Les téléchargements sont enregistrés pour protéger votre compte.
          </p>
        </div>

        {notice && (
          <div className={`site-alert ${notice.type === "error" ? "site-alert-error" : "site-alert-ok"}`} role="alert">
            {notice.text}
          </div>
        )}

        {loading ? (
          <div className="site-card" style={{ textAlign: "center", color: "#4E5E6C" }}>Chargement de vos documents…</div>
        ) : (
          <div className="site-doc-grid">
            {docs.map((doc) => (
              <div key={doc.id} className="site-doc-card">
                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <span className="site-doc-cat" style={{ alignSelf: "flex-start" }}>{doc.category}</span>
                  <div style={{ fontSize: 16, fontWeight: 600, color: "#172027" }}>{doc.name}</div>
                  <div style={{ fontSize: 13, color: "#4E5E6C" }}>
                    Mis à jour le {fmtDay(doc.updated)}
                  </div>
                </div>
                <button
                  type="button"
                  className="site-btn"
                  disabled={downloading === doc.id}
                  onClick={() => download(doc)}
                  style={{ alignSelf: "flex-start" }}
                >
                  <IconDownload size={16} />
                  {downloading === doc.id ? "Téléchargement…" : "Télécharger"}
                </button>
              </div>
            ))}
          </div>
        )}
      </main>

      <footer className="site-footer">
        <span>© 2026 Atlas Gestion — Portail documentaire</span>
      </footer>
    </div>
  );
}

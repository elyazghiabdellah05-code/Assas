import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { apiFetch, fmtTtl, isDemoMode } from "../../api";

export default function SiteLoginPage() {
  const navigate = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [demoIp, setDemoIp] = useState("");
  const [error, setError] = useState("");
  const [ttl, setTtl] = useState(0);
  const [busy, setBusy] = useState(false);
  const [demo, setDemo] = useState(false);

  useEffect(() => { isDemoMode().then(setDemo); }, []);

  useEffect(() => {
    if (ttl <= 0) return;
    const t = setInterval(() => setTtl((v) => Math.max(0, v - 1)), 1000);
    return () => clearInterval(t);
  }, [ttl]);

  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setTtl(0);
    try {
      const payload = { username: username.trim(), password };
      if (demoIp.trim()) payload.demo_ip = demoIp.trim();
      await apiFetch("/api/site/auth/login", {
        method: "POST",
        body: JSON.stringify(payload)
      });
      navigate("/site", { replace: true });
    } catch (err) {
      setError(err.data?.message || err.message || "Identifiant ou mot de passe incorrect.");
      if (err.data?.ttl_sec) setTtl(Number(err.data.ttl_sec));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="site-shell">
      <header className="site-header">
        <div className="site-brand">
          <div className="site-brand-mark">AG</div>
          <div>
            <div className="site-brand-name">Atlas Gestion</div>
            <div className="site-brand-sub">Portail documentaire client</div>
          </div>
        </div>
      </header>

      <main className="site-auth-wrap">
        <div className="site-auth-card">
          <div>
            <h1 style={{ margin: 0, fontSize: 22, color: "#172027" }}>Connexion à votre espace</h1>
            <p style={{ margin: "6px 0 0", color: "#4E5E6C" }}>
              Accédez à vos factures, relevés et attestations en toute sécurité.
            </p>
          </div>

          <form onSubmit={submit} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div>
              <label htmlFor="site-user" className="site-label">Identifiant</label>
              <input
                id="site-user"
                className="site-input"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="username"
                required
                autoFocus
              />
            </div>

            <div>
              <label htmlFor="site-pass" className="site-label">Mot de passe</label>
              <input
                id="site-pass"
                className="site-input"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                required
              />
            </div>

            {demo && <details style={{ borderTop: "1px solid #E2E8EE", paddingTop: 10 }}>
              <summary style={{ cursor: "pointer", fontSize: 13, color: "#4E5E6C" }}>
                Démonstration : simuler une adresse IP
              </summary>
              <div style={{ marginTop: 10 }}>
                <label htmlFor="site-demo-ip" className="site-label">Adresse IP simulée</label>
                <input
                  id="site-demo-ip"
                  className="site-input mono"
                  placeholder="Ex. : 198.51.100.12"
                  value={demoIp}
                  onChange={(e) => setDemoIp(e.target.value)}
                />
              </div>
            </details>}

            {error && (
              <div className="site-alert site-alert-error" role="alert">
                {error}{ttl > 0 ? ` — Temps restant : ${fmtTtl(ttl)}` : ""}
              </div>
            )}

            <button type="submit" className="site-btn" disabled={busy}>
              {busy ? "Connexion…" : "Se connecter"}
            </button>
          </form>
        </div>
      </main>

      <footer className="site-footer">
        <span>© 2026 Atlas Gestion — Tous droits réservés</span>
      </footer>
    </div>
  );
}

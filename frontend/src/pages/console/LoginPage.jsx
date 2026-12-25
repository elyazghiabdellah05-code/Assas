import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { apiFetch, fmtTtl, isDemoMode } from "../../api";

export default function ConsoleLoginPage() {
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
      await apiFetch("/api/dashboard/auth/login", {
        method: "POST",
        body: JSON.stringify(payload)
      });
      navigate("/console", { replace: true });
    } catch (err) {
      setError(err.data?.message || err.message || "Échec de la connexion.");
      if (err.data?.ttl_sec) setTtl(Number(err.data.ttl_sec));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-screen">
      <div className="auth-card">
        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <img src="/brand/assas-logo-console.svg" alt="Assas" className="auth-logo" />
          <h1 style={{ margin: 0, fontSize: 20, fontWeight: 600 }}>Connexion à la console</h1>
          <p style={{ margin: 0, fontSize: 14, color: "var(--text-muted)" }}>
            Accès réservé aux analystes et administrateurs de sécurité.
          </p>
        </div>

        <form onSubmit={submit} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div className="field">
            <label htmlFor="console-user">Identifiant</label>
            <input
              id="console-user"
              className="input"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              required
              autoFocus
            />
          </div>

          <div className="field">
            <label htmlFor="console-pass">Mot de passe</label>
            <input
              id="console-pass"
              className="input"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              required
            />
          </div>

          {demo && <details className="auth-details">
            <summary>Démonstration : simuler une adresse IP</summary>
            <div className="field" style={{ marginTop: 10 }}>
              <label htmlFor="console-demo-ip">Adresse IP simulée</label>
              <input
                id="console-demo-ip"
                className="input mono"
                placeholder="Ex. : 203.0.113.10"
                value={demoIp}
                onChange={(e) => setDemoIp(e.target.value)}
              />
            </div>
          </details>}

          {error && (
            <div className="banner banner-crit" role="alert">
              <span>{error}{ttl > 0 ? ` — Temps restant : ${fmtTtl(ttl)}` : ""}</span>
            </div>
          )}

          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? "Connexion…" : "Se connecter"}
          </button>
        </form>

      </div>
    </div>
  );
}

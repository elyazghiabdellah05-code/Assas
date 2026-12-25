import { useState } from "react";
import { useOutletContext } from "react-router-dom";
import { apiFetch } from "../../api";

export default function SimulatorPage() {
  const { demoMode, rateLimitPerMin, reloadOverview } = useOutletContext();
  const [running, setRunning] = useState("");
  const [logs, setLogs] = useState([]);
  const [error, setError] = useState("");

  if (!demoMode) {
    return (
      <section className="panel">
        <h2 className="panel-title">Banc d’essai désactivé</h2>
        <p className="panel-subtitle" style={{ marginTop: 8 }}>
          L’environnement fonctionne actuellement en mode production (<span className="mono">DEMO_MODE=false</span>).
          Les scénarios de simulation et la substitution d’adresse IP sont désactivés côté serveur.
        </p>
      </section>
    );
  }

  const scenarios = [
    {
      id: "normal_history",
      title: "Historique normal (3 semaines)",
      desc: "À lancer en premier : ajoute 3 semaines d’activité normale simulée, pour que l’IA apprenne ce qui est habituel."
    },
    {
      id: "brute_force",
      title: "Force brute (10 échecs / 1 min)",
      desc: "Envoie 10 tentatives invalides pour sara depuis 203.0.113.45. Doit bloquer l’IP 15 min sans suspendre le compte."
    },
    {
      id: "rate_limit",
      title: `Excès de requêtes (${rateLimitPerMin} / 1 min)`,
      desc: `Simule ${rateLimitPerMin} téléchargements en moins d’une minute depuis 203.0.113.60 pour déclencher le blocage IP.`
    },
    {
      id: "password_spray",
      title: "Pulvérisation de mot de passe",
      desc: "Teste le même mot de passe sur 4 comptes distincts depuis 198.51.100.22."
    },
    {
      id: "account_takeover",
      title: "Connexion après 5 échecs",
      desc: "Envoie 5 échecs puis le bon mot de passe de sara depuis 192.0.2.77. Gravité critique, suspension et révocation."
    },
    {
      id: "stealth_theft",
      title: "Vol discret de fichiers",
      desc: "Une IP se trompe 4 fois sur youssef, une autre entre avec le bon mot de passe et prend 10 fichiers. À suivre dans la Carte des attaques."
    },
    {
      id: "admin_protection",
      title: "Immunité du compte administrateur",
      desc: "Tente de suspendre admin afin de vérifier le blocage PostgreSQL par la contrainte compte_protege_actif."
    },
    {
      id: "night_exfiltration",
      title: "Exfiltration nocturne (03h00 UTC)",
      desc: "Ajoute 25 téléchargements de 0,906 Mo pour youssef depuis 198.51.100.88 et déclenche la suspension."
    },
    {
      id: "normal_traffic",
      title: "Trafic légitime de jour",
      desc: "Insère des connexions et téléchargements normaux depuis 10.0.0.15 et 10.0.0.22."
    }
  ];

  async function runScenario(sc) {
    setRunning(sc.id);
    setError("");
    try {
      const res = await apiFetch(`/api/sim/${sc.id}`, { method: "POST" });
      setLogs((prev) => [
        {
          id: `${sc.id}-${Date.now()}`,
          title: sc.title,
          steps: res.steps || [],
          at: new Date().toLocaleTimeString("fr-FR")
        },
        ...prev.slice(0, 5)
      ]);
      reloadOverview();
    } catch (err) {
      setError(err.message || "Erreur lors de l'exécution du scénario.");
    } finally {
      setRunning("");
    }
  }

  return (
    <>
      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Banc d’essai des règles de détection</h2>
            <p className="panel-subtitle">
              Visible uniquement en mode démonstration (<span className="mono">DEMO_MODE=true</span>). Chaque scénario écrit de vrais événements dans les bases.
            </p>
          </div>
        </div>

        {error && <div className="banner banner-crit" style={{ marginBottom: 14 }}>{error}</div>}

        <div className="sim-grid">
          {scenarios.map((sc) => (
            <div key={sc.id} className="sim-card">
              <div>
                <h3 style={{ margin: 0, fontSize: 15, fontWeight: 600 }}>{sc.title}</h3>
                <p style={{ margin: "8px 0 0", fontSize: 13, color: "var(--text-secondary)" }}>{sc.desc}</p>
              </div>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                style={{ alignSelf: "flex-start" }}
                disabled={Boolean(running)}
                onClick={() => runScenario(sc)}
              >
                {running === sc.id ? "Exécution…" : "Lancer le scénario"}
              </button>
            </div>
          ))}
        </div>
      </section>

      {logs.length > 0 && (
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Résultats d’exécution</h2>
            <button type="button" className="btn btn-sm btn-ghost" onClick={() => setLogs([])}>Effacer l’historique affiché</button>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {logs.map((entry) => (
              <div key={entry.id} style={{ padding: 14, background: "var(--bg-elevated)", borderRadius: 6, border: "1px solid var(--border)" }}>
                <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
                  <strong>{entry.title}</strong>
                  <span className="mono" style={{ color: "var(--text-muted)" }}>{entry.at}</span>
                </div>
                <pre className="json-box">{entry.steps.join("\n")}</pre>
              </div>
            ))}
          </div>
        </section>
      )}
    </>
  );
}

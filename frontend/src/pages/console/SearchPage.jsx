import { Fragment, useCallback, useEffect, useState } from "react";
import { apiFetch, fmtTime, fmtVolume } from "../../api";
import EventHistogram from "../../components/EventHistogram";
import { ActionTag, SeverityTag } from "../../components/SeverityTag";

const PRESETS = [
  { label: "Tous les logs", q: "index=assas" },
  { label: "Échecs de connexion", q: "index=assas action=login_fail" },
  { label: "Requêtes bloquées", q: "index=assas action=blocked_request" },
  { label: "Téléchargements", q: "index=assas action=download" },
  { label: "Compter par action", q: "index=assas | stats count by action" },
  { label: "Top adresses IP", q: "index=assas | top 10 ip" }
];

const FIELD_LABELS = {
  action: "Action",
  sourcetype: "Type de source",
  ip: "Adresse IP",
  user: "Utilisateur",
  severity: "Gravité",
  host: "Hôte",
  index: "Index"
};

export default function SearchPage() {
  const [query, setQuery] = useState("index=assas");
  const [hours, setHours] = useState(24);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [expanded, setExpanded] = useState(null);

  const runSearch = useCallback(async (qVal, hVal) => {
    setLoading(true);
    setError("");
    setExpanded(null);
    try {
      const qs = new URLSearchParams({ q: qVal, hours: String(hVal), limit: "150" });
      const data = await apiFetch(`/api/dashboard/search?${qs.toString()}`);
      setResult(data);
    } catch (err) {
      setError(err.message || "Requête refusée.");
      setResult(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    runSearch("index=assas", 24);
  }, [runSearch]);

  function addFilter(field, val) {
    if (!val || val === "(null)") return;
    const base = query.split("|")[0].trim();
    const pipe = query.includes("|") ? " | " + query.split("|").slice(1).join("|").trim() : "";
    const token = `${field}=${val}`;
    const next = base.includes(token) ? query : `${base} ${token}${pipe}`.trim();
    setQuery(next);
    runSearch(next, hours);
  }

  return (
    <>
      <section className="panel">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            runSearch(query, hours);
          }}
          className="search-bar"
        >
          <input
            className="input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Ex. : index=assas action=login_fail | stats count by ip"
            aria-label="Requête de recherche"
          />
          <select
            className="select"
            style={{ width: 185 }}
            value={hours}
            onChange={(e) => {
              const h = Number(e.target.value);
              setHours(h);
              runSearch(query, h);
            }}
            aria-label="Période de recherche"
          >
            <option value={1}>Dernière heure</option>
            <option value={24}>24 dernières heures</option>
            <option value={168}>7 derniers jours</option>
            <option value={0}>Tout l’historique</option>
          </select>
          <button type="submit" className="btn btn-primary" disabled={loading}>
            {loading ? "Recherche…" : "Rechercher"}
          </button>
        </form>

        <div className="chip-row">
          {PRESETS.map((p) => (
            <button
              key={p.q}
              type="button"
              className="chip"
              onClick={() => {
                setQuery(p.q);
                runSearch(p.q, hours);
              }}
            >
              {p.label}
            </button>
          ))}
        </div>
      </section>

      {error && (
        <div className="banner banner-crit" role="alert">
          <div>
            <strong>Requête refusée :</strong> {error}
            <div style={{ fontSize: 13, marginTop: 4 }}>
              Champs autorisés : index, host, sourcetype, severity, action, ip, user, volume_mo, fichier, categorie, cause, raison, route. Commandes : stats count, stats count by, top, head.
            </div>
          </div>
        </div>
      )}

      {result && (
        <>
          <section className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">
                  {result.total} événement(s) correspondant(s)
                  {result.truncated ? ` (aperçu limité aux ${result.scanned} plus récents)` : ""}
                </h2>
                <p className="panel-subtitle">
                  Filtres appliqués : {result.parsed?.filters?.length ? result.parsed.filters.join(" · ") : "aucun"}
                  {result.parsed?.pipes?.length ? ` | Commandes : ${result.parsed.pipes.join(" | ")}` : ""}
                </p>
              </div>
            </div>
            <EventHistogram data={result.timeline || []} />
          </section>

          {result.stats && (
            <section className="panel">
              <div className="panel-header">
                <h2 className="panel-title">
                  Agrégation par « {FIELD_LABELS[result.stats.field] || result.stats.field} » ({result.stats.total} événements analysés)
                </h2>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Valeur</th>
                      <th>Nombre</th>
                      <th>Part</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.stats.rows.map((r) => (
                      <tr key={r.value}>
                        <td className="mono">{r.value}</td>
                        <td><strong>{r.count}</strong></td>
                        <td style={{ width: 220 }}>
                          <div className="risk-meter">
                            <div className="risk-track">
                              <div className="risk-fill ok" style={{ width: `${Math.min(100, r.pct)}%` }} />
                            </div>
                            <span style={{ fontSize: 13, minWidth: 48, textAlign: "right" }}>{r.pct}%</span>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          <div className="search-layout">
            <aside className="facet-card" aria-label="Facettes de filtrage">
              <div className="panel-title" style={{ fontSize: 15 }}>Champs détectés</div>
              {(result.fields || []).map((f) => (
                <div key={f.name}>
                  <div className="facet-group-title">
                    <span>{FIELD_LABELS[f.name] || f.name}</span>
                    <span style={{ color: "var(--text-muted)", fontWeight: 500 }}>{f.distinct}</span>
                  </div>
                  {(f.top || []).slice(0, 5).map((item) => (
                    <button
                      key={`${f.name}-${item.value}`}
                      type="button"
                      className="facet-row"
                      onClick={() => addFilter(f.name, item.value)}
                    >
                      <span className="mono" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{item.value}</span>
                      <span style={{ color: "var(--text-muted)", flexShrink: 0 }}>{item.count}</span>
                    </button>
                  ))}
                </div>
              ))}
            </aside>

            <section className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Événements ({result.events?.length || 0} affichés)</h2>
                <span className="panel-subtitle">Cliquez sur une ligne pour afficher le journal brut</span>
              </div>

              {result.events?.length ? (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Date</th>
                        <th>Action</th>
                        <th>Gravité</th>
                        <th>IP source</th>
                        <th>Utilisateur</th>
                        <th>Volume</th>
                      </tr>
                    </thead>
                    <tbody>
                      {result.events.map((ev) => {
                        const isOpen = expanded === ev._id;
                        return (
                          <Fragment key={ev._id}>
                            <tr className="clickable" onClick={() => setExpanded(isOpen ? null : ev._id)}>
                              <td className="mono" style={{ whiteSpace: "nowrap" }}>{fmtTime(ev.date || ev.ts)}</td>
                              <td><ActionTag value={ev.action} /></td>
                              <td><SeverityTag value={ev.severity} /></td>
                              <td className="mono">{ev.ip || "—"}</td>
                              <td>{ev.user || "—"}</td>
                              <td className="mono">{fmtVolume(ev.volume_mo)}</td>
                            </tr>
                            {isOpen && (
                              <tr>
                                <td colSpan={6} style={{ background: "var(--bg-elevated)", padding: 14 }}>
                                  <div className="raw-log">{ev._raw}</div>
                                  <div className="kv-grid">
                                    <div className="kv-item"><span className="kv-key">ID MongoDB :</span><span className="mono">{ev._id}</span></div>
                                    <div className="kv-item"><span className="kv-key">Hôte :</span>{ev.host}</div>
                                    <div className="kv-item"><span className="kv-key">Volume :</span>{fmtVolume(ev.volume_mo)}</div>
                                    {Object.entries(ev.detail || {}).map(([dk, dv]) => (
                                      <div key={dk} className="kv-item">
                                        <span className="kv-key">{dk} :</span>
                                        <span className="mono">{typeof dv === "object" ? JSON.stringify(dv) : String(dv)}</span>
                                      </div>
                                    ))}
                                  </div>
                                </td>
                              </tr>
                            )}
                          </Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="empty-state">Aucun événement ne correspond à cette requête.</div>
              )}
            </section>
          </div>
        </>
      )}
    </>
  );
}

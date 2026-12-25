import { useCallback, useEffect, useMemo, useState } from "react";
import { useOutletContext } from "react-router-dom";
import { apiFetch, fmtTime } from "../../api";
import { IconRefresh } from "../../components/Icons";

const COLUMNS = [
  { type: "IP", title: "Adresses IP", x: 20 },
  { type: "Compte", title: "Comptes", x: 420 },
  { type: "Fichier", title: "Fichiers", x: 800 }
];
const BOX = { w: 220, h: 44, gap: 14, top: 44 };
const RELATIONS = {
  A_TENTE: { label: "a échoué à se connecter", color: "var(--high)", dash: "6 5" },
  CONNECTE_A: { label: "s’est connectée", color: "var(--info)", dash: "" },
  A_TELECHARGE: { label: "a téléchargé", color: "var(--text-muted)", dash: "" }
};

function keepSuspects(data) {
  const entries = new Set(data.fichiers_exposes.map((f) => `IP:${f.ip_entree}`));
  const badIps = new Set(data.liens.filter((l) => l.relation === "A_TENTE").map((l) => l.source));
  data.noeuds.forEach((n) => { if (n.bloquee) badIps.add(n.id); });
  entries.forEach((id) => badIps.add(id));
  return data.liens.filter((l) =>
    l.relation === "A_TELECHARGE" ? badIps.has(`IP:${l.depuis}`) : badIps.has(l.source)
  );
}

function layout(nodes, links) {
  const used = new Set(links.flatMap((l) => [l.source, l.cible]));
  const pos = {};
  let height = 160;
  COLUMNS.forEach((col) => {
    const list = nodes.filter((n) => n.type === col.type && used.has(n.id));
    const anchor = (n) => {
      const ys = links
        .filter((l) => l.cible === n.id || l.source === n.id)
        .map((l) => pos[l.cible === n.id ? l.source : l.cible]?.y)
        .filter((y) => y !== undefined);
      return ys.length ? ys.reduce((a, b) => a + b, 0) / ys.length : 0;
    };
    if (col.type === "IP") {
      const order = links.map((l) => l.cible);
      const target = (n) => order.indexOf(links.find((l) => l.source === n.id)?.cible);
      list.sort((a, b) => target(a) - target(b));
    } else {
      list.sort((a, b) => anchor(a) - anchor(b));
    }
    list.forEach((n, i) => {
      pos[n.id] = { x: col.x, y: BOX.top + i * (BOX.h + BOX.gap), node: n };
    });
    height = Math.max(height, BOX.top + list.length * (BOX.h + BOX.gap));
  });
  return { pos, height };
}

function short(text, max = 24) {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

export default function GraphPage() {
  const { overview } = useOutletContext();
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [onlySuspects, setOnlySuspects] = useState(true);
  const [selected, setSelected] = useState(null);

  const load = useCallback(async () => {
    try {
      setData(await apiFetch("/api/dashboard/graph"));
      setError("");
    } catch (err) {
      setError(err.message);
    }
  }, []);

  useEffect(() => { load(); }, [load, overview]);

  const links = useMemo(() => (!data ? [] : onlySuspects ? keepSuspects(data) : data.liens), [data, onlySuspects]);
  const { pos, height } = useMemo(() => layout(data?.noeuds || [], links), [data, links]);

  const path = useMemo(() => {
    if (!selected || !pos[selected]) return null;
    const nodes = new Set([selected]);
    links.forEach((l) => {
      if (l.source === selected || l.cible === selected) { nodes.add(l.source); nodes.add(l.cible); }
      if (selected === `IP:${l.depuis}`) { nodes.add(l.source); nodes.add(l.cible); }
    });
    return nodes;
  }, [selected, links, pos]);

  const isLit = (l) => !path || l.source === selected || l.cible === selected || selected === `IP:${l.depuis}`;

  if (error) return <div className="banner banner-crit" role="alert">{error}</div>;
  if (!data) return <div className="empty-state">Chargement de la carte…</div>;
  if (!data.enabled) {
    return (
      <section className="panel">
        <h2 className="panel-title">La carte est désactivée</h2>
        <p className="panel-subtitle" style={{ marginTop: 8 }}>
          Pour l’utiliser, mettez <span className="mono">NEO4J_ENABLED=true</span> et démarrez les 3 serveurs Neo4j.
        </p>
      </section>
    );
  }
  if (!data.disponible) {
    return (
      <section className="panel">
        <h2 className="panel-title">Neo4j ne répond pas</h2>
        <p className="panel-subtitle" style={{ marginTop: 8 }}>
          La détection et les blocages continuent de fonctionner. La carte reviendra dès que Neo4j sera de nouveau en ligne.
        </p>
        <button type="button" className="btn btn-sm" style={{ marginTop: 14 }} onClick={load}>
          <IconRefresh size={16} /> Réessayer
        </button>
      </section>
    );
  }

  const last = selected && links.find((l) => l.source === selected || l.cible === selected)?.dernier;

  return (
    <>
      <section className="split-grid">
        <div className="panel">
          <h2 className="panel-title">IP qui visent plusieurs comptes</h2>
          {data.ips_multi_comptes.length ? (
            <ul className="finding-list">
              {data.ips_multi_comptes.map((f) => (
                <li key={f.ip}>
                  <button type="button" className="finding" onClick={() => setSelected(`IP:${f.ip}`)}>
                    <strong className="mono">{f.ip}</strong>
                    <span>{f.echecs} échecs sur {f.comptes.length} comptes : {f.comptes.join(", ")}</span>
                  </button>
                </li>
              ))}
            </ul>
          ) : <p className="panel-subtitle" style={{ marginTop: 10 }}>Aucune pour le moment.</p>}
        </div>
        <div className="panel">
          <h2 className="panel-title">Fichiers peut-être volés</h2>
          {data.fichiers_exposes.length ? (
            <ul className="finding-list">
              {data.fichiers_exposes.map((f) => (
                <li key={`${f.compte}-${f.ip_entree}`}>
                  <button type="button" className="finding" onClick={() => setSelected(`IP:${f.ip_entree}`)}>
                    <strong>{f.fichiers.length} fichier(s) du compte {f.compte}</strong>
                    <span>Entrée par <span className="mono">{f.ip_entree}</span>, après des échecs depuis {f.ips_attaque.join(", ")}</span>
                  </button>
                </li>
              ))}
            </ul>
          ) : <p className="panel-subtitle" style={{ marginTop: 10 }}>Aucun pour le moment.</p>}
        </div>
      </section>

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Qui a touché quoi</h2>
            <p className="panel-subtitle">
              {selected && pos[selected]
                ? `Chemin de ${pos[selected].node.nom}${last ? `, dernière activité ${fmtTime(last)}` : ""}`
                : "Cliquez sur une case pour isoler son chemin"}
            </p>
          </div>
          <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
            <label className="check-line">
              <input type="checkbox" checked={onlySuspects} onChange={(e) => { setOnlySuspects(e.target.checked); setSelected(null); }} />
              Seulement les suspects
            </label>
            {selected && <button type="button" className="btn btn-sm" onClick={() => setSelected(null)}>Tout afficher</button>}
          </div>
        </div>

        <div className="hist-legend" style={{ marginBottom: 12 }}>
          {Object.entries(RELATIONS).map(([k, r]) => (
            <span key={k} className="hist-legend-item">
              <svg width="28" height="8" aria-hidden="true"><line x1="0" y1="4" x2="28" y2="4" stroke={r.color} strokeWidth="2.5" strokeDasharray={r.dash} /></svg>
              {k === "A_TENTE" ? "Échecs de connexion" : k === "CONNECTE_A" ? "Connexion réussie" : "Téléchargement"}
            </span>
          ))}
        </div>

        {links.length ? (
          <div className="graph-scroll">
            <svg viewBox={`0 0 1040 ${height}`} className="graph-svg" role="group" aria-label="Carte des liens entre les adresses IP, les comptes et les fichiers">
              {COLUMNS.map((c) => <text key={c.type} x={c.x} y={22} className="graph-col">{c.title}</text>)}
              {links.map((l, i) => {
                const a = pos[l.source];
                const b = pos[l.cible];
                if (!a || !b) return null;
                const r = RELATIONS[l.relation];
                const x1 = a.x + BOX.w;
                const shift = l.relation === "A_TENTE" ? -7 : l.relation === "CONNECTE_A" ? 7 : 0;
                const y1 = a.y + BOX.h / 2 + shift;
                const x2 = b.x;
                const y2 = b.y + BOX.h / 2 + shift;
                const mid = (x1 + x2) / 2;
                return (
                  <path
                    key={`${l.source}-${l.relation}-${l.cible}-${l.depuis || i}`}
                    d={`M${x1} ${y1} C${mid} ${y1} ${mid} ${y2} ${x2} ${y2}`}
                    fill="none"
                    stroke={r.color}
                    strokeWidth={Math.min(5, 1.5 + Math.log2(l.nombre || 1) * 0.8)}
                    strokeDasharray={r.dash}
                    opacity={isLit(l) ? 0.95 : 0.12}
                  >
                    <title>{`${pos[l.source].node.nom} ${r.label} : ${pos[l.cible].node.nom} (${l.nombre} fois)`}</title>
                  </path>
                );
              })}
              {Object.values(pos).map(({ x, y, node }) => {
                const bad = node.bloquee || node.suspendu;
                const dim = path && !path.has(node.id);
                return (
                  <g
                    key={node.id}
                    transform={`translate(${x} ${y})`}
                    className={`graph-node ${bad ? "bad" : ""} ${selected === node.id ? "on" : ""}`}
                    opacity={dim ? 0.25 : 1}
                    role="button"
                    tabIndex={0}
                    aria-pressed={selected === node.id}
                    aria-label={`${node.type} ${node.nom}${node.bloquee ? ", bloquée" : ""}${node.suspendu ? ", suspendu" : ""}`}
                    onClick={() => setSelected(selected === node.id ? null : node.id)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setSelected(selected === node.id ? null : node.id);
                      }
                    }}
                  >
                    <title>{node.nom}</title>
                    <rect width={BOX.w} height={BOX.h} rx="7" />
                    <text x="14" y={bad ? 19 : 27} className={node.type === "IP" ? "graph-ip" : ""}>{short(node.nom)}</text>
                    {bad && <text x="14" y="36" className="graph-state">{node.bloquee ? "Bloquée" : "Suspendu"}</text>}
                  </g>
                );
              })}
            </svg>
          </div>
        ) : (
          <div className="empty-state">
            {onlySuspects && data.liens.length ? "Aucune activité suspecte. Décochez la case pour voir l’activité normale." : "La carte est vide. Elle se remplit à chaque connexion et téléchargement."}
          </div>
        )}
      </section>
    </>
  );
}

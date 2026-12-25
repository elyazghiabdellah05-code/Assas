import { useState } from "react";

export default function EventHistogram({ data = [] }) {
  const [hovered, setHovered] = useState(null);

  if (!data.length) {
    return <div className="empty-state">Aucun événement sur la période sélectionnée.</div>;
  }

  const maxTotal = Math.max(1, ...data.map((d) => Number(d.total) || 0));
  const labelEvery = data.length > 14 ? 3 : data.length > 10 ? 2 : 1;

  return (
    <div className="hist-wrap">
      <div className="hist-legend">
        <span className="hist-legend-item"><span className="hist-swatch" style={{ background: "var(--accent)" }} />Connexions réussies</span>
        <span className="hist-legend-item"><span className="hist-swatch" style={{ background: "var(--info)" }} />Téléchargements</span>
        <span className="hist-legend-item"><span className="hist-swatch" style={{ background: "var(--warn)" }} />Échecs</span>
        <span className="hist-legend-item"><span className="hist-swatch" style={{ background: "var(--crit)" }} />Requêtes bloquées</span>
      </div>

      <div className="hist-plot" role="img" aria-label="Histogramme chronologique des événements">
        {data.map((slot, idx) => {
          const total = Number(slot.total) || 0;
          return (
            <div
              key={slot.key || idx}
              className="hist-col"
              onMouseEnter={() => setHovered(slot)}
              onMouseLeave={() => setHovered(null)}
              title={`${slot.hour} : ${total} événement(s)`}
            >
              <div className="hist-stack" style={{ height: `${Math.max(total > 0 ? 4 : 0, (total / maxTotal) * 100)}%` }}>
                {slot.ok > 0 && <div className="hist-seg-ok" style={{ flex: slot.ok, minHeight: 2 }} />}
                {slot.download > 0 && <div className="hist-seg-dl" style={{ flex: slot.download, minHeight: 2 }} />}
                {slot.fail > 0 && <div className="hist-seg-fail" style={{ flex: slot.fail, minHeight: 2 }} />}
                {slot.blocked > 0 && <div className="hist-seg-blk" style={{ flex: slot.blocked, minHeight: 2 }} />}
              </div>
            </div>
          );
        })}
      </div>

      <div className="hist-labels">
        {data.map((slot, idx) => (
          <div key={slot.key || idx} className="hist-label">
            {idx % labelEvery === 0 || idx === data.length - 1 ? slot.hour : ""}
          </div>
        ))}
      </div>

      <div className="hist-tooltip">
        {hovered ? (
          <>
            <strong style={{ color: "var(--text-primary)" }}>{hovered.hour}</strong>
            <span>Total : <strong>{hovered.total}</strong></span>
            <span style={{ color: "var(--accent)" }}>Connexions : {hovered.ok}</span>
            <span style={{ color: "var(--info-text)" }}>Téléchargements : {hovered.download}</span>
            <span style={{ color: "var(--warn-text)" }}>Échecs : {hovered.fail}</span>
            <span style={{ color: "var(--crit-text)" }}>Bloquées : {hovered.blocked}</span>
          </>
        ) : (
          <span>Survolez une barre pour afficher le détail par créneau.</span>
        )}
      </div>
    </div>
  );
}

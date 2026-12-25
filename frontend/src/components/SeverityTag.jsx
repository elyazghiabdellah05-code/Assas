import { actionLabel, severityLabel, statusLabel, userStatusLabel, verdictLabel } from "../ruleInfo";

export function SeverityTag({ value }) {
  const v = (value || "").toLowerCase();
  const cls =
    v === "critique"
      ? "tag-crit"
      : v === "haute" || v === "high"
      ? "tag-high"
      : v === "moyenne" || v === "warn"
      ? "tag-warn"
      : "tag-info";
  return <span className={`tag ${cls}`}>{severityLabel(value)}</span>;
}

export function StatusTag({ value }) {
  const cls = value === "ouvert" ? "tag-crit" : value === "en_cours" ? "tag-warn" : "tag-ok";
  return <span className={`tag ${cls}`}>{statusLabel(value)}</span>;
}

export function UserStatusTag({ value, protege }) {
  if (protege) return <span className="tag tag-info">Protégé</span>;
  const cls = value === "suspendu" ? "tag-crit" : "tag-ok";
  return <span className={`tag ${cls}`}>{userStatusLabel(value)}</span>;
}

export function VerdictTag({ value }) {
  const cls =
    value === "critique"
      ? "tag-crit"
      : value === "suspect"
      ? "tag-warn"
      : value === "normal"
      ? "tag-ok"
      : "";
  return <span className={`tag ${cls}`}>{verdictLabel(value)}</span>;
}

export function ActionTag({ value }) {
  const cls =
    value === "blocked_request" || value === "blocage_ip" || value === "suspension"
      ? "tag-crit"
      : value === "login_fail"
      ? "tag-warn"
      : value === "download"
      ? "tag-info"
      : "tag-ok";
  return <span className={`tag ${cls}`}>{actionLabel(value)}</span>;
}

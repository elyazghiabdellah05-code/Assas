export const RULE_LABELS = {
  brute_force: "Force brute",
  exces_requetes: "Excès de requêtes",
  password_spraying: "Pulvérisation de mot de passe",
  login_apres_echecs: "Connexion réussie après échecs",
  protection_compte_admin: "Protection du compte administrateur",
  exfiltration_nocturne: "Exfiltration nocturne",
  telechargement_rafale: "Téléchargements en rafale"
};

export const RULE_DESCRIPTIONS = {
  brute_force: "10 échecs de connexion en 1 minute depuis une même IP — blocage IP 15 min sans suspension du compte.",
  exces_requetes: "Dépassement de la limite de requêtes par minute depuis une même IP — blocage IP 15 min.",
  password_spraying: "Au moins 3 comptes distincts visés depuis la même IP en 5 minutes — blocage IP 15 min.",
  login_apres_echecs: "Connexion valide après au moins 5 échecs en 10 minutes — gravité critique, suspension et révocation de sessions.",
  protection_compte_admin: "Tentative de suspension d'un compte protégé — bloquée par la contrainte PostgreSQL.",
  exfiltration_nocturne: "Volume anormal de téléchargements hors horaires (03h00 UTC).",
  telechargement_rafale: "10 téléchargements ou plus en 2 minutes par le même utilisateur."
};

export const SEVERITY_LABELS = {
  critique: "Critique",
  haute: "Haute",
  high: "Haute",
  moyenne: "Moyenne",
  warn: "Avertissement",
  faible: "Faible",
  info: "Information"
};

export const STATUS_LABELS = {
  ouvert: "Ouvert",
  en_cours: "En cours",
  ferme: "Fermé"
};

export const USER_STATUS_LABELS = {
  actif: "Actif",
  suspendu: "Suspendu"
};

export const ROLE_LABELS = {
  admin: "Administrateur",
  analyste: "Analyste",
  client: "Client"
};

export const EVENT_ACTION_LABELS = {
  login_ok: "Connexion réussie",
  login_fail: "Échec de connexion",
  download: "Téléchargement",
  blocked_request: "Requête bloquée",
  blocage_ip: "Blocage IP",
  suspension: "Suspension",
  reactivation: "Réactivation",
  bascule: "Bascule"
};

export const VERDICT_LABELS = {
  critique: "Critique",
  suspect: "Suspect",
  normal: "Normal",
  indetermine: "Indéterminé"
};

export const SOURCETYPE_LABELS = {
  "auth:login": "Authentification",
  "web:download": "Téléchargements",
  "fw:block": "Blocage réseau",
  "app:event": "Application"
};

export function ruleLabel(code) {
  return RULE_LABELS[code] || code || "—";
}

export function severityLabel(code) {
  return SEVERITY_LABELS[(code || "").toLowerCase()] || code || "—";
}

export function statusLabel(code) {
  return STATUS_LABELS[code] || code || "—";
}

export function actionLabel(code) {
  return EVENT_ACTION_LABELS[code] || code || "—";
}

export function roleLabel(code) {
  return ROLE_LABELS[code] || code || "—";
}

export function userStatusLabel(code) {
  return USER_STATUS_LABELS[code] || code || "—";
}

export function verdictLabel(code) {
  return VERDICT_LABELS[code] || code || "—";
}

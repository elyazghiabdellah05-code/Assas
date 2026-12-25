const base = db.getSiblingDB("assas");

const lire = ["find"];
const droits = {
  site:      { ip_bloquees: lire },
  moteur:    { logs: ["find", "insert"], alertes: ["find", "insert"], ip_bloquees: ["find", "insert", "update"] },
  dashboard: { logs: lire, alertes: lire, ip_bloquees: lire },
  ia:        { logs: lire }
};
const mdp = {
  site: MONGO_SITE_PASSWORD, moteur: MONGO_MOTEUR_PASSWORD,
  dashboard: MONGO_DASHBOARD_PASSWORD, ia: MONGO_IA_PASSWORD
};

for (const nom in droits) {
  if (base.getUser("assas_" + nom)) { continue; }
  base.createRole({
    role: "role_" + nom,
    privileges: Object.entries(droits[nom]).map(([c, a]) =>
      ({ resource: { db: "assas", collection: c }, actions: a })),
    roles: []
  });
  base.createUser({ user: "assas_" + nom, pwd: mdp[nom], roles: ["role_" + nom] });
}

for (const nom in droits) {
  print("assas_" + nom);
  base.getRole("role_" + nom, { showPrivileges: true }).privileges.forEach(p =>
    print("    " + p.resource.collection.padEnd(12) + " : " + p.actions.join(", ")));
}

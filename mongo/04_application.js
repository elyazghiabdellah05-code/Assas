const base = db.getSiblingDB("assas");
const donner = (role, collection, actions) =>
  base.grantPrivilegesToRole(role, [{ resource: { db: "assas", collection: collection }, actions: actions }]);

donner("role_site", "logs", ["insert"]);
donner("role_dashboard", "alertes", ["find", "update"]);
donner("role_dashboard", "ip_bloquees", ["find", "update"]);
donner("role_ia", "ip_bloquees", ["find"]);

let suppression = false;
["site", "moteur", "dashboard", "ia"].forEach(nom => {
  print("assas_" + nom);
  base.getRole("role_" + nom, { showPrivileges: true }).privileges.forEach(p => {
    print("    " + p.resource.collection.padEnd(12) + " : " + p.actions.join(", "));
    if (p.actions.includes("remove")) suppression = true;
  });
});
print(suppression ? "ATTENTION : un compte peut supprimer" : "Aucun compte ne peut supprimer");

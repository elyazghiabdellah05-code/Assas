const base = db.getSiblingDB("assas");
base.auth("assas_dashboard", MONGO_DASHBOARD_PASSWORD);
print("Connecte avec le compte : assas_dashboard");
print("1. Lire les logs      -> OK, " + base.logs.countDocuments() + " logs");
try {
  base.logs.deleteOne({ user: "compte_test" });
  print("2. Supprimer un log   -> AUTORISE (probleme !)");
} catch (e) {
  print("2. Supprimer un log   -> REFUSE");
  print("   Erreur " + e.code + " " + e.codeName + " : " + e.message.split("{")[0]);
}

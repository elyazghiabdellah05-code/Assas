const base = db.getSiblingDB("assas");

if (base.getCollectionNames().includes("logs")) {
  print("Les collections existent deja.");
  quit();
}

base.createCollection("logs", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["user", "action", "ip", "date"],
    properties: {
      user:      { bsonType: "string" },
      action:    { bsonType: "string" },
      ip:        { bsonType: "string" },
      date:      { bsonType: "date" },
      volume_mo: { bsonType: "number" }
    }
  }}
});
base.createCollection("alertes");
base.createCollection("ip_bloquees");

base.logs.createIndex({ ip: 1, action: 1, date: -1 });
base.logs.createIndex({ user: 1, date: -1 });
base.logs.createIndex({ date: 1 }, { expireAfterSeconds: 30 * 24 * 3600 });
base.alertes.createIndex({ date: -1 });
base.ip_bloquees.createIndex({ ip: 1 }, { unique: true });
base.ip_bloquees.createIndex({ expire_le: 1 }, { expireAfterSeconds: 0 });

base.logs.insertMany([
  { user: "sara",    action: "login_ok",       ip: "10.0.0.21", date: new Date(), volume_mo: 0 },
  { user: "youssef", action: "login_echec",    ip: "10.0.0.22", date: new Date(), volume_mo: 0, navigateur: "Firefox" },
  { user: "sara",    action: "telechargement", ip: "10.0.0.21", date: new Date(), volume_mo: 2.5, fichier: "cours.pdf" }
]);

base.getCollectionNames().sort().forEach(c =>
  print(c + "  ->  " + base.getCollection(c).countDocuments() + " document(s)"));

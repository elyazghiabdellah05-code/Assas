db.getSiblingDB("admin").auth("root", MONGO_ROOT_PASSWORD);
print("--- Etat des serveurs");
rs.status().members.forEach(m => print(m.name + "  ->  " + m.stateStr));
const logs = db.getSiblingDB("assas").logs;
logs.insertOne({ user: "test_panne", action: "login_ok", ip: "10.0.0.99", date: new Date(), volume_mo: 0 });
print("--- Ecriture OK, nombre de logs : " + logs.countDocuments());

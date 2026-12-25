try {
  rs.status();
  print("Le groupe existe deja.");
} catch (e) {
  rs.initiate({
    _id: "rs0",
    members: [
      { _id: 0, host: "mongo1:27017", priority: 2 },
      { _id: 1, host: "mongo2:27017", priority: 1 },
      { _id: 2, host: "mongo3:27017", priority: 1 }
    ]
  });
  print("Groupe rs0 cree.");
}

for (let i = 0; i < 60; i++) {
  const prets = rs.status().members.filter(m => m.state === 1 || m.state === 2);
  if (prets.length === 3 && prets.some(m => m.state === 1)) break;
  sleep(1000);
}
rs.status().members.forEach(m => print(m.name + "  ->  " + m.stateStr));

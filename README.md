<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="frontend/public/brand/assas-logo-console.svg">
  <img src="frontend/public/brand/assas-logo-blanc.svg" alt="Assas" height="120">
</picture>

# Assas · عسّاس

**Un mini-SIEM qui surveille un site, détecte les attaques, réagit tout seul et continue quand un serveur tombe.**

Projet NoSQL et Big Data · Option B : Sécurité et Résilience · EMSI 4IIR

</div>

---

*Assas* veut dire « gardien » en darija. Il surveille Atlas Gestion, un site client fictif où l'on se connecte pour télécharger ses documents.

1. Un pirate essaie d'entrer sur le site.
2. Assas le repère, bloque son adresse IP ou suspend le compte.
3. L'analyste suit l'attaque en direct dans la console, puis réactive le compte du vrai client.

## Trois bases, trois rôles

| Base | Ce qu'elle garde | Pourquoi elle | Si un serveur tombe |
|---|---|---|---|
| **PostgreSQL 17** | Comptes, incidents, journal des actions | Transactions et contraintes : une suspension ne peut pas être faite à moitié | 1 chef + 1 copie, bascule en un clic |
| **MongoDB 8** | Logs, alertes, IP bloquées | Beaucoup d'écritures, format souple, expiration automatique | 3 serveurs, bascule automatique |
| **Neo4j 5** | Liens entre IP, comptes et fichiers | Suivre le chemin d'une attaque | 3 serveurs, bascule automatique |

## Architecture

```mermaid
flowchart LR
    C([Client]) --> W
    A([Analyste]) --> W
    W["assas-web<br/>nginx + React"] --> B["assas-backend<br/>FastAPI, règles, IA"]
    B --> P[("PostgreSQL<br/>1 chef + 1 copie")]
    B --> M[("MongoDB<br/>3 serveurs")]
    B --> N[("Neo4j<br/>3 serveurs")]
```

Le navigateur ne parle jamais directement aux bases. Tout passe par le backend.

## Ce qu'Assas détecte

| Règle | Seuil | Réaction |
|---|---|---|
| Force brute | 10 échecs en 1 min depuis une IP | IP bloquée 15 min |
| Pulvérisation de mot de passe | 3 comptes visés en 5 min depuis une IP | IP bloquée 15 min |
| Excès de requêtes | 20 requêtes en 1 min depuis une IP | IP bloquée 15 min |
| Connexion après échecs | Connexion réussie après 5 échecs en 10 min | Compte suspendu |
| Téléchargements en rafale | 10 fichiers en 2 min | Compte suspendu |

Le compte administrateur est protégé par une contrainte PostgreSQL : il ne peut pas être suspendu.

### L'IA complète les règles

Un pirate patient reste sous les seuils. Un modèle **Isolation Forest** apprend donc l'activité habituelle, puis signale ce qui en sort. Il alerte, mais ne bloque jamais : l'analyste décide.

| Détection | Attaques détectées | Fausses alertes |
|---|---|---|
| Règles seules | 46,7 % | 1 % des journées normales |
| IA seule | 82,7 % | 2,6 % |
| **Règles + IA** | **87 %** | **2,7 %** |

Mesuré sur 300 attaques et 764 journées normales (une journée = l'activité d'une IP pendant un jour), jamais vues pendant l'apprentissage. **Ces données sont simulées** : les chiffres seraient différents dans une vraie entreprise. Point faible connu : le vol lent de fichiers, détecté dans 23 % des cas par l'IA.

## Sécurité

- **Un compte par tâche.** Le site, le moteur, la console et l'IA ont chacun leur compte, limité à son travail. L'application n'utilise jamais un compte administrateur.
- **Aucune suppression.** Les comptes de l'application ne peuvent pas effacer les logs, les incidents ou le journal.
- **Mots de passe hachés** avec bcrypt.
- **Tout est tracé.** Chaque blocage, suspension, réactivation et bascule garde son auteur, sa date et son motif.
- **Accès local seulement.** Les ports sont ouverts sur la machine, pas sur le réseau.

## Démarrer

> [!IMPORTANT]
> Le fichier `.env`, qui garde les mots de passe, n'est pas dans le dépôt. [`.env.example`](.env.example) donne la liste des variables et une commande pour créer le vôtre. Sur une nouvelle machine, il faut aussi créer les comptes et les clusters. Les mots de passe des comptes PostgreSQL et la réplication ne sont pas encore dans un script : demandez le paquet d'installation à l'équipe.

Sur une machine déjà installée :

```bash
cd ~/assas
docker compose up -d
```

Selon la machine, il faut mettre `sudo` devant `docker`.

| Page | Adresse |
|---|---|
| Site surveillé | http://localhost:8000/site |
| Console Assas | http://localhost:8000/console |
| pgAdmin (PostgreSQL) | http://localhost:5050 |
| Mongo Express (MongoDB) | http://localhost:8081 |
| Neo4j Browser | http://localhost:7474 |

**Comptes de démonstration**, fictifs et volontairement publics :

| Rôle | Identifiant | Mot de passe |
|---|---|---|
| Analyste (console) | `analyste` | `Analyste-demo-2026` |
| Client (site) | `youssef` | `Youssef-demo-2026` |

> [!WARNING]
> N'utilisez jamais `docker compose down -v` : l'option `-v` efface toutes les données.

## La démo

**1. Repartir de zéro**

```bash
bash demo/remise_a_zero.sh
```

Puis, dans la console : **Banc d'essai > Historique normal**, pour que l'IA puisse apprendre.

**2. Attaquer.** Lancer **Banc d'essai > Vol discret de fichiers**. Le compte `youssef` est suspendu, et la **Carte des attaques** montre le chemin du pirate.

**3. Corriger.** Dans **Accès et blocages**, réactiver `youssef` avec un motif. Tout apparaît dans le journal des actions.

**4. Provoquer une panne.** Arrêter un serveur et suivre la page **Cluster et audit** :

| Panne | Ce qui se passe |
|---|---|
| Un serveur MongoDB ou Neo4j | Les deux autres élisent un chef, sans intervention |
| `assas-postgres` | Un bouton apparaît pour basculer sur la copie |

Après une bascule PostgreSQL, revenir à la normale sans perdre les nouvelles données :

```bash
bash postgres/retour.sh
```

Ne relancez pas `assas-postgres` à la main avant ce script.

## Organisation du dépôt

```
backend/            API FastAPI, règles de détection, IA et tests
frontend/           Site client et console (React, servis par nginx)
postgres/           Tables, comptes, bascule et retour à la normale
mongo/              Replica set, collections et comptes
neo4j/              Comptes et état du cluster
demo/               Remise à zéro de la démonstration
docker-compose.yml  Tous les conteneurs
.env.example        Modèle du fichier .env
```

## Limites

- La bascule PostgreSQL se confirme à la main. La copie est asynchrone : une écriture faite juste avant la panne peut être perdue.
- Tous les serveurs tournent sur une seule machine. Si elle tombe, tout s'arrête.
- Le cluster Neo4j utilise la version Enterprise en essai de 30 jours.
- Le mode démonstration permet de simuler des adresses IP. Il se désactive avec `DEMO_MODE=false`.

## Tests

Il y a 46 tests. 21 tournent sans base de données : la CI GitHub les lance à chaque push (liste dans [`ci.yml`](.github/workflows/ci.yml)). Les 25 autres vérifient les droits des comptes, les blocages et la sécurité des routes : ils ont besoin des conteneurs en marche.

## Équipe

| | GitHub |
|---|---|
| Abdellah El Yazghi | [@elyazghiabdellah05-code](https://github.com/elyazghiabdellah05-code) |
| Achraf Nasser-Eddine | [@achrafnassereddine](https://github.com/achrafnassereddine) |
| Bilal Dafir | [@bilaldafir](https://github.com/bilaldafir) |

Module encadré par Mme Houda Mouttalib.

## Licence

[MIT](LICENSE).

---

*Projet pédagogique. Les attaques simulées visent uniquement le site fictif fourni avec le projet.*

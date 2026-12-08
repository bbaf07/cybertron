# CyberTron (P2027-4) — agent IA de cybersécurité de laboratoire

[![Tests](https://github.com/bbaf07/cybertron/actions/workflows/tests.yml/badge.svg)](https://github.com/bbaf07/cybertron/actions/workflows/tests.yml)

Logiciel de cybersécurité **de laboratoire** piloté par un agent IA. ECE Paris, Master 1, groupe G2.4.

L'agent détecte les attaques (signatures + machine learning), choisit le playbook de réponse dans une table
fixe, explique sa décision en français (LLM local Ollama ou modèles de phrases de secours) et s'améliore
grâce aux retours de l'analyste. La supervision reste humaine : aucune quarantaine n'est exécutée sans
validation, et chaque décision est scellée dans un journal d'audit SHA-256.

> **Usage strictement limité au laboratoire.** Par défaut, les données sont simulées (adresses de
> documentation 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) et toutes les actions sont simulées : blocage
> d'IP, quarantaine et tickets sont seulement inscrits dans la base CyberTron. Pour les tests réels sur les
> machines du labo, voir [Tests réels (mode réel)](#tests-réels-mode-réel). Le logiciel refuse de démarrer si
> `lab.mode` n'est pas `lab` ou si le LLM configuré n'est pas local.

## Démarrage rapide (Windows, Python 3.10+)

```powershell
cd Documents\CyberTron\cybertron
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m cybertron demo          # simule, entraîne, mesure, réentraîne (≈ 15 s)
.venv\Scripts\python -m cybertron web           # interface web (Adminator) : http://localhost:8501
# 1re visite : « Créer un compte » (le premier compte est administrateur). Hors navigateur :
.venv\Scripts\python -m cybertron add-analyst votre.nom --admin
```

Dans le tableau de bord, ouvrez la barre latérale des réglages (flèche en haut à gauche), connectez-vous avec
votre compte analyste, puis activez **Lecture en direct** : la journée simulée défile toute seule et les attaques arrivent en temps
réel (ou cliquez sur **Tout ingérer**). Le rail de gauche passe d'une vue à l'autre : **Contrôle** (flux suspects,
journal brut, aperçu), **Enquête** (dossier d'un incident et validation humaine), **Analyse** (chronologie, mesures
avant / après, adaptation du modèle) et **Audit**. La file d'incidents reste visible partout ; les quarantaines à
valider y sont en tête, marquées en ambre. Un clic sur un incident ouvre son dossier.

**Comptes analystes.** Seul un analyste connecté peut valider une quarantaine, qualifier une alerte ou
réentraîner le modèle, et chaque décision est signée de son identifiant. Les mots de passe ne sont jamais
stockés : seulement une empreinte PBKDF2-SHA256 salée (600 000 itérations) dans `data/analysts.json`, hors
dépôt Git. Après 5 échecs, un compte est bloqué 5 minutes. Chaque tentative de connexion (réussie,
refusée ou bloquée) et chaque déconnexion est scellée dans le journal d'audit, sans le mot de passe.

Le tableau de bord reprend l'identité des rapports du projet (palette teal, Cambria et Calibri, motif de
circuits de la page de garde) en thème sombre, sur un fond animé (halos qui dérivent, grille de circuit qui
défile) ; l'ambre signale ce qui attend une décision humaine. Lancé depuis ce dossier,
il n'écoute que sur `localhost` (réglable dans `web:` de `config/settings.yaml`).

Explications par LLM (facultatif) : installez [Ollama](https://ollama.com), puis `ollama pull llama3.2:3b`
(environ 2 Go). Sans Ollama, les modèles de phrases prennent le relais automatiquement.

Mesure sur la journée rejouée (24 incidents), avec Ollama 0.40 sur GPU (NVIDIA RTX 5060 portable) :

| Modèle | Explications du LLM | Valeurs observées citées | Temps moyen | Réponse max |
|---|---|---|---|---|
| `llama3.2:1b` | 21 / 24 | 45 % | 0,6 s | 1,4 s |
| **`llama3.2:3b`** (par défaut) | **23 / 24** | **84 %** | 1,2 s | 2,8 s |

Les explications refusées par le contrôle anti-invention sont remplacées par les modèles de phrases. Le
3B est nettement plus factuel ; il lui arrive encore de confondre le seuil avec la valeur normale. Sur un
poste sans GPU, `llm.model: llama3.2:1b` dans `config/settings.yaml` laisse plus de marge de temps.

Comment le budget de temps est tenu :

* l'URL est `http://127.0.0.1:11434` : sous Windows, `localhost` essaie d'abord l'IPv6 `::1` et perd
  environ 2 s par appel ;
* la génération tourne dans un fil séparé ; à l'échéance, l'agent répond avec les modèles de phrases sans
  attendre. La requête n'est **jamais coupée** : Ollama 0.40 décharge le modèle quand un client se
  déconnecte, puis met plus de 10 s à le recharger ;
* une seule génération à la fois : si la précédente n'est pas finie, l'explication passe au secours
  (`fallback:occupé`) au lieu de faire la queue.

Sur ce poste, le serveur d'Ollama plante parfois avec « CUDA error: an illegal instruction » (pilote
NVIDIA récent, RTX 5060), surtout quand un prompt très différent a été envoyé juste avant. CyberTron
passe alors au secours le temps qu'Ollama recharge le modèle. Une mise à jour d'Ollama ou du pilote
NVIDIA devrait corriger ce défaut. Sur processeur seul, le modèle génère environ 7 fois moins vite et la
plupart des explications passent au secours.

## Utilisation du tableau de bord

Pas besoin d'être développeur : les commandes ci-dessous se tapent dans un terminal ouvert dans le
dossier du projet (sous Windows, précédez `python` de `.venv\Scripts\`).

1. **Lancer.** La première fois, `python -m cybertron demo` prépare le laboratoire (journaux simulés,
   modèle entraîné, mesures). Ensuite `python -m cybertron web`, puis ouvrez
   http://localhost:8501 dans le navigateur.
2. **Se connecter.** Créez une fois votre compte avec `python -m cybertron add-analyst votre.nom` (le mot
   de passe est demandé dans le terminal). Dans le tableau de bord, ouvrez la barre latérale (flèche en
   haut à gauche) et entrez votre identifiant et votre mot de passe. Sans connexion, on peut regarder,
   mais pas décider.
3. **Lecture en direct.** Dans la barre latérale, activez **Lecture en direct** : la journée simulée
   défile et les attaques apparaissent au fil de l'eau dans la file d'incidents (ou cliquez sur
   **Tout ingérer** pour tout charger d'un coup).
4. **Injecter une attaque.** Une fois connecté, le panneau **Injecter une attaque** de la barre latérale
   permet de déclencher vous-même une attaque simulée : choisissez le scénario (force brute, sudo en
   pleine nuit, exfiltration…), éventuellement une IP de laboratoire et un compte, l'intensité, puis
   **Injecter**. L'incident arrive dans la file quelques secondes plus tard.
5. **Valider.** Les incidents marqués en ambre attendent votre décision (quarantaine d'un compte,
   escalade d'un trafic anormal). Cliquez dessus : la vue **Enquête** montre l'explication, les journaux
   et les valeurs observées. Choisissez approuver, rejeter (faux positif) ou escalader, écrivez une
   justification et validez. Rien n'est exécuté pour de vrai : tout est simulé.
6. **Analyser.** La vue **Analyse** montre la chronologie, les mesures avant / après réentraînement, et
   permet de qualifier les alertes, de signaler une attaque manquée puis de **Réentraîner** le modèle.
   Le nouveau modèle n'est gardé que s'il fait au moins aussi bien que l'ancien.
7. **Audit.** La vue **Audit** liste tout ce qui s'est passé (détections, décisions, injections,
   connexions). **Vérifier l'intégrité** recalcule la chaîne de hash : la moindre modification est
   détectée. Le journal s'exporte en JSON ou CSV.

## Équipe (groupe G2.4, ECE Paris, M1)

* Boyekon Bafalak Alane Bryan
* Djuidje Martine Anouchka
* Kumela Nya Océane
* Momo Fouejio Epiphan
* Ngongang Noudji Fournier
* Tchapmo Kamini Guy Junior
* Wabo Mba Miguel
* Zegou Megnizon Loe

## Commandes

| Commande | Rôle |
|---|---|
| `python -m cybertron simulate` | génère les journaux simulés dans `data/` |
| `python -m cybertron train` | entraîne les modèles d'anomalies sur la base normale |
| `python -m cybertron evaluate` | mesure rappel, faux positifs, précision, temps de réponse |
| `python -m cybertron adapt [--scenario nouvelles]` | boucle d'adaptation avec promotion conditionnelle ; `nouvelles` : variantes jamais vues (P4) |
| `python -m cybertron run` | rejoue `live_stream.jsonl` dans l'agent (base persistante) |
| `python -m cybertron inject <scénario> [--ip …] [--user …] [--intensite …]` | injecte une attaque simulée dans l'agent (voir plus bas) |
| `python -m cybertron inject --fichier evenements.jsonl` | injecte un fichier JSONL d'événements personnalisés |
| `python -m cybertron ecouter [--suivre] [--collecter]` | connecteur de journaux réels (auth.log, rsyslog, Zeek) : analyse ou collecte du normal |
| `python -m cybertron train --depuis-reels` | réentraîne sur les journaux réels normaux collectés (promotion conditionnelle) |
| `python -m cybertron actions [--details]` / `annuler ACT-… --operateur <nom>` | actions réelles (mode réel) et leur annulation |
| `python -m cybertron bench` | débit (P5), temps d'entraînement (P9), mémoire (P10) |
| `python -m cybertron bilan` | rapport avant / après F17 dans `docs/rapports/` (après `demo` et `bench`) |
| `python -m cybertron verify-audit` | vérifie la chaîne SHA-256 du journal d'audit |
| `python -m cybertron report INC-…` | rapport post-incident Markdown |
| `python -m cybertron validate` | validation croisée des réglages du One-Class SVM (environ 12 min) |
| `python -m cybertron add-analyst <nom>` | crée un compte analyste (`--replace` pour changer le mot de passe) |
| `python -m cybertron list-analysts` / `remove-analyst <nom>` | liste ou supprime les comptes |
| `python -m cybertron reset --yes` | efface base, journal, modèles et rapports (pas les comptes) |
| `python -m pytest` | 142 tests unitaires et de bout en bout (lancés aussi par GitHub Actions à chaque envoi) |

La liste détaillée des changements apportés à la version de départ est dans [`CHANGEMENTS.md`](CHANGEMENTS.md).

## Injecter une attaque à la demande (tests et démonstration)

```bash
python -m cybertron inject --liste                                   # scénarios disponibles
python -m cybertron inject force-brute-rapide --ip 198.51.100.77 --intensite 2
python -m cybertron inject succes-apres-echecs --user emma           # R-BF-02 : escalade au responsable SOC
python -m cybertron inject sudo-hors-heures --user bob               # R-PA-01 : quarantaine à valider
python -m cybertron inject balayage-de-ports --sortie scan.jsonl     # écrit les événements sans les injecter
python -m cybertron inject --fichier scan.jsonl                      # injecte un fichier JSONL personnalisé
```

Scénarios fournis : `force-brute-rapide`, `force-brute-lente`, `succes-apres-echecs`, `sudo-hors-heures`,
`ajout-groupe-admin`, `exfiltration`, `balayage-de-ports`. Ils sont décrits dans `config/scenarios.yaml`
(un générateur, `auth_failures`, `privilege_commands` ou `network_flows`, et ses paramètres) : pour en
ajouter un, il suffit d'y écrire quelques lignes, sans toucher au code. Le fichier est validé au démarrage
(générateur, paramètre ou valeur inconnus : message clair). `--intensite` multiplie le nombre d'événements
(0,1 à 10), `--graine` rend l'injection reproductible.

Les événements suivent exactement le même chemin que le flux simulé (parseur, signatures, ML, playbook,
explication) et vont dans la base persistante : le tableau de bord les montre aussitôt. Chaque injection
est scellée dans le journal d'audit (type `injection`, avec son auteur).

Dans le tableau de bord, le panneau **Injecter une attaque** de la barre latérale n'apparaît qu'à un
analyste connecté : choix du scénario, IP et compte facultatifs, intensité, bouton **Injecter**. L'attaque
est datée juste après le dernier journal ingéré, pour s'inscrire dans la journée rejouée.

Garde-fou laboratoire : toute adresse IP (option `--ip`, champ du panneau ou ligne d'un fichier JSONL) doit
appartenir aux plages de documentation RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) ou au
réseau interne simulé 10.0.0.0/8. Les autres sont refusées (pour un fichier, ligne par ligne). Rien n'est
envoyé sur un réseau : l'injection n'écrit que dans l'agent.

## Tests réels (mode réel)

Pour les tests en direct, l'équipe prend trois rôles, sur trois machines virtuelles d'un réseau isolé (ou
sur une seule machine) : la **machine protégée** (client, serveur SSH), l'**attaquant** et **CyberTron**.
Utilisez de préférence un sous-réseau en 10.x.x.x (par exemple 10.10.10.0/24) : c'est celui qu'acceptent
aussi le panneau d'injection et la commande `inject`.

### 1. Brancher les vrais journaux (connecteur)

Dans `config/settings.yaml`, section `connector` : mettez `enabled: true` et indiquez les fichiers à lire.

| Type de source | Fichier | Ce qui est lu |
|---|---|---|
| `auth_log` | `/var/log/auth.log` (RHEL : `/var/log/secure`) | sshd : échecs et succès de connexion ; sudo : commandes accordées ou refusées ; su |
| `syslog` | par exemple `/var/log/cybertron/distant.log` | mêmes lignes, reçues d'une autre machine par rsyslog (formats classique, ISO et RFC 5424) |
| `zeek_conn` | `/opt/zeek/logs/current/conn.log` | connexions réseau vues par Zeek (TSV ou JSON) : adresses, port, octets envoyés |

Chaque ligne est traduite dans le même format que les journaux simulés : signatures, ML, playbooks,
explications et audit fonctionnent sans changement. Les lignes sans rapport (cron, systemd…) sont
ignorées, les lignes illisibles rejetées et comptées, sans arrêter le flux.

Pour recevoir les journaux de la machine protégée sur CyberTron avec rsyslog : sur la machine protégée,
une ligne `auth,authpriv.* @@IP_DE_CYBERTRON:514` dans `/etc/rsyslog.d/50-cybertron.conf` ; sur CyberTron,
un module `imtcp` sur le port 514 qui écrit dans `/var/log/cybertron/distant.log`. Zeek, s'il est
installé, observe l'interface réseau du labo.

```bash
python -m cybertron ecouter                  # lit les fichiers une fois et analyse
python -m cybertron ecouter --suivre         # suit les fichiers en continu (comme tail -F), Ctrl+C pour arrêter
python -m cybertron ecouter --suivre --depuis-fin --duree 600   # seulement les nouvelles lignes, 10 minutes
```

L'état du connecteur (fichiers présents, événements lus, lignes rejetées) s'affiche dans la barre
latérale du tableau de bord.

### 2. Apprendre le normal des vraies machines

Avant les attaques, laissez les machines vivre normalement (connexions, quelques `sudo`), puis :

```bash
python -m cybertron ecouter --collecter      # écrit les journaux normaux dans data/reels_normaux.jsonl (aucune détection)
python -m cybertron train --depuis-reels     # nouvelle version du modèle : base simulée + journaux réels
```

La nouvelle version passe par la **promotion conditionnelle** : elle n'est mise en service que si elle
fait au moins aussi bien que l'ancienne sur la journée de validation (sinon, retour à l'ancienne, tracé
dans l'audit). `--reels-seulement` n'utilise que les journaux réels ; `--fichier` lit un autre fichier.

### 3. Passer les réponses en mode réel

Section `response` de `config/settings.yaml` :

```yaml
response:
  mode: real                # simulated (défaut) | real
  dry_run: true             # commencez par l'essai à blanc : commandes construites et journalisées, pas exécutées
  firewall: auto            # nftables si présent, sinon iptables
  sudo: true                # si le compte utilisé n'est pas root
  target:
    host: 10.10.10.20       # « local » ou l'IP de la machine protégée (commandes envoyées par SSH)
    user: cybertron
    key_path: /home/cybertron/.ssh/id_labo   # clé SSH dédiée, jamais de mot de passe
  whitelist:
    ips: [10.10.10.10, 10.10.10.1]   # CyberTron, poste d'administration, passerelle : jamais bloqués
    users: [root, admin-labo]        # jamais verrouillés
```

Ce qui est exécuté :

* **blocage d'IP** : `nft add element inet cybertron bloques4 { IP }` (la table `inet cybertron` et sa
  règle de rejet sont créées au premier blocage), ou en secours `iptables -I INPUT -s IP -m comment
  --comment cybertron -j DROP` ;
* **quarantaine ou verrouillage de compte** : `usermod -L -e 1 compte` (l'expiration bloque aussi les
  connexions par clé SSH ; `lock_expire: false` pour `usermod -L` seul).

Sécurité :

* **validation humaine inchangée** : la quarantaine attend toujours la décision signée d'un analyste ; un
  rejet n'exécute rien. Pour exiger aussi une validation avant chaque blocage d'IP, ajoutez
  `requires_human: true` à l'étape `block_ip` dans `config/playbooks.yaml` ;
* **essai à blanc** (`dry_run: true`) : à utiliser pour la première répétition ;
* **réseau du laboratoire** : seule une IP de `lab.networks` peut être bloquée (par défaut, plages privées
  dont 10.0.0.0/8 et plages de documentation) ; une plage publique dans `lab.networks` ou une machine
  visée hors du labo empêchent CyberTron de démarrer ;
* **liste blanche** : la boucle locale, la machine visée et les IP de `whitelist.ips` ne sont jamais
  bloquées, `root` et les comptes de `whitelist.users` jamais verrouillés ;
* **délai maximal** par commande (`timeout_seconds`, 10 s par défaut) ;
* **audit** : chaque action (exécutée, à blanc, refusée, en échec) et chaque annulation est scellée dans le
  journal d'audit avec la commande exacte (types « Action réelle » et « Annulation d'action ») ;
* **annulation** : `python -m cybertron actions` liste les actions en place,
  `python -m cybertron annuler ACT-… --operateur votre.nom` débloque l'IP ou déverrouille le compte
  (`nft delete element …`, `iptables -D …`, `usermod -U -e "" …`). Dans le tableau de bord, la barre
  latérale montre le mode de réponse et les actions en place, avec un bouton **Annuler l'action** pour
  l'analyste connecté.

Les mesures (`evaluate`, `adapt`, `validate`, `bench`, `bilan`) restent toujours simulées, même en mode
réel : elles ne touchent jamais au pare-feu.

## Démonstration DVWA : attaques web et SOAR gradué

Pas à pas complet pour le jury : **[docs/guide_test_jury.md](docs/guide_test_jury.md)**.

* **Journaux web** : le journal d'accès Apache de DVWA (VM3), relayé par rsyslog dans
  `/var/log/cybertron/distant.log`, devient un événement `http` (source `syslog`, ou `apache_access` pour un
  `access.log` brut).
* **Signatures** : `R-WEB-SQLI` (injection SQL), `R-WEB-XSS` (XSS réfléchi), `R-WEB-BF` (force brute sur la
  page de connexion). Les motifs ne portent que sur les paramètres décodés et exigent une syntaxe complète :
  une apostrophe ou le mot « select » seuls ne déclenchent rien.
* **ML web** : `ecouter --collecter` puis `train --depuis-reels` apprennent la navigation normale ;
  `python -m cybertron score <journal>` montre le score, le seuil, la distance au normal et le risque de
  chaque requête. Un scan de répertoires ou une inclusion de fichier devient une `web_anomaly`.
* **Matrice de décision** (`config/playbooks.yaml`) : signature certaine ou risque ML ≥ 90/100 → blocage
  automatique (`PB-WEB-BLOCK`) ; risque modéré, compte d'administration ou sous-réseau sensible
  (`decision.high_impact`) → validation humaine. Le mode et sa raison sont affichés dans la console, le
  tableau de bord (carte Réponse) et le journal d'audit.
* **Explication** : délai strict (`llm.timeout_seconds`) ; sinon, phrases de secours par type d'attaque
  (danger, vecteur, IP, page, horodatage, action, décision), modifiables dans `settings.yaml` (`explanations`).
* **Répétition sans VM** : `python -m cybertron simulate --dvwa data/repetition`.

## Architecture

```
journaux JSON ─► parser ─► features ─► signatures (R-BF-01, R-BF-02) ┐
 (auth, privilege,   │      (fenêtres     ML One-Class SVM par source ─┤
  network)           │       glissantes)                              ▼
     lignes invalides                                  agent : incident, table de décision
     ignorées et comptées                                     │
                                       ┌──────────────────────┼─────────────────────┐
                                       ▼                      ▼                     ▼
                              playbook (simulé)      explication (Ollama     journal d'audit
                              alerte / quarantaine   ou phrases, ≤ 3 s,      SQLite + JSON,
                              / escalade             anti-invention)         hash SHA-256 chaîné
                                       └──────────────► tableau de bord Streamlit (4 vues)
```

| Module | Fichier | Exigences |
|---|---|---|
| Configuration et garde-fou labo | `cybertron/config.py`, `config/settings.yaml` | SNF-01, SNF-03 |
| Simulation des journaux | `cybertron/simulator.py` | SF-01, hypothèse A1 |
| Parsing et normalisation | `cybertron/parser.py` | §4.2, fiabilité §3.2 |
| Variables sur fenêtres glissantes | `cybertron/features.py` | §4.2 |
| Signatures | `cybertron/signatures.py` | SF-02, §5.1 |
| Anomalies ML | `cybertron/ml.py` | SF-02, §5.2 |
| Explication LLM + secours | `cybertron/explainer.py` | SF-03, §5.3 |
| Playbooks et table de décision | `cybertron/playbooks.py` | SF-04, §6.1 |
| Agent (orchestration, HITL, feedback) | `cybertron/agent.py` | SF-04 à SF-06, §7.2 |
| Base et journal d'audit | `cybertron/store.py` | SNF-02, §7.3 |
| Mesures et adaptation | `cybertron/pipeline.py` | §3.1, §6.2 |
| Validation croisée des réglages | `cybertron/validation.py` | §3.1 |
| Comptes analystes | `cybertron/auth.py` | SF-05, SNF-02 |
| Exports et rapport post-incident | `cybertron/report.py` | §7.4 |
| Interface web (Flask + Adminator) | `cybertron/web/` | SF-05, SNF-04, §7.1 |

### Détection

* **Signatures** (seuils dans `config/settings.yaml`, chacune désactivable) :
  * `R-BF-01` : au moins 5 échecs de connexion en 60 s depuis une même IP ;
  * `R-BF-02` : un succès après au moins 3 échecs en 5 min (compte peut-être compromis : escalade) ;
  * `R-PA-01` : élévation root hors heures ouvrées par un compte non autorisé ;
  * `R-PA-02` : ajout à un groupe admin, compte UID 0 ou modification des sudoers ;
  * `R-PA-03` : au moins 3 commandes à privilèges refusées en 1 h ;
  * `R-TR-01` : plus de 10 Mo/min sortants vers l'extérieur ;
  * `R-TR-02` : au moins 20 ports de destination distincts en 60 s (balayage).
* **ML** : un One-Class SVM par source, appris **uniquement sur le comportement normal** (10 jours
  ouvrés simulés). Les variables sont standardisées. Le seuil est le score le plus bas de la base
  normale. Les réglages `nu` et `gamma` de chaque source sont choisis par validation croisée (voir plus
  bas). Le type d'attaque découle de la source :
  * connexions → force brute (par exemple une pulvérisation lente que la signature ne voit pas) ;
  * privilèges → abus de privilèges ;
  * réseau → trafic anormal (exfiltration, balayage de ports).
* **Pourquoi pas Isolation Forest ?** Il reste disponible (`ml.algorithm: isolation_forest`), mais il
  n'extrapole pas. Une valeur très au-delà de tout ce qui a été appris (14 comptes visés depuis une IP)
  reçoit le même score que la valeur normale la plus extrême. Mesuré sur notre journée de test, il
  détectait 37,5 % des scénarios, contre 100 % pour le One-Class SVM.

### Table de décision (le LLM explique, il ne décide jamais)

Les playbooks et la table de décision sont dans `config/playbooks.yaml` (étapes composables : alerte,
blocage d'IP, quarantaine, verrouillage de compte, ticket, notification, escalade, rapport), modifiables
sans toucher au code. Par défaut :

| Attaque | Playbook | Exécution |
|---|---|---|
| Force brute | `PB-ALERT-BLOCK` : alerte + blocage simulé de l'IP | automatique |
| Succès après échecs (`R-BF-02`) | `PB-BF-COMPROMIS` : alerte, blocage, escalade au responsable SOC | automatique |
| Abus de privilèges | `PB-QUARANTINE` : isolation simulée du compte | verrouillée en `PENDING_HUMAN_VALIDATION` |
| Trafic anormal | `PB-ESCALATE` : alerte immédiate, puis ticket prioritaire + notification | escalade verrouillée en `PENDING_HUMAN_VALIDATION` |

L'analyste dispose de trois décisions, chacune avec une justification obligatoire, horodatée et scellée :

* **approuver** : la quarantaine passe à `EXECUTED` ;
* **rejeter** : le statut passe à `REJECTED` et l'exemple part dans le buffer de réentraînement ;
* **escalader** : le statut passe à `ESCALATED`, avec un ticket pour le responsable SOC.

### Boucle d'adaptation (§6.2)

1. L'analyste marque des incidents comme faux positifs, ou signale une attaque manquée en fournissant
   ses journaux.
2. **Réentraîner** ajoute les faux positifs à la base normale (la frontière s'élargit). Les attaques
   manquées remontent le seuil, dans une limite fixée.
3. **Promotion conditionnelle** : la version candidate est comparée à l'actuelle sur une journée de
   validation distincte ; elle n'est gardée que si le rappel ne baisse pas et que la précision ou le F1
   est au moins égal. Sinon l'ancienne version reste en service (décision scellée dans l'audit).
4. Chaque version, promue ou rejetée, est enregistrée (`data/models/registry.json`) avec la raison.
5. Les attaques manquées sont gardées dans une **mémoire d'attaques** : un événement très proche de l'une
   d'elles est signalé, sans jamais toucher un exemple normal connu.

La commande `adapt` simule l'analyste sur la journée `feedback_day`, puis mesure sur `test_day`, une
journée jamais utilisée pour apprendre.

## Validation croisée des réglages (`python -m cybertron validate`)

Les réglages du One-Class SVM avaient d'abord été choisis en observant la journée de test, ce qui pouvait
flatter les résultats. Ils sont désormais choisis sans jamais regarder les journées qui servent à juger :

1. 24 réglages candidats (`nu` × `gamma`) sont entraînés et mesurés dans **5 mondes simulés** indépendants
   (graines 1000 à 1004), chacun avec ses 10 journées d'apprentissage et sa journée de validation ;
2. chaque source est réglée séparément : rappel moyen ≥ 90 %, puis le moins de faux incidents ;
3. le réglage choisi est contrôlé sur **5 autres mondes** (graines 9000 à 9004), jamais utilisés pour choisir.

Résultat : les réglages actuels des privilèges et du réseau sont confirmés ; pour les connexions,
`nu 0,005, gamma 0,01` remplace `nu 0,01, gamma 0,05`.

| Mondes de contrôle (moyenne ; min-max) | Ancien réglage | Réglage validé |
|---|---|---|
| Rappel | 100 % | 100 % |
| Taux de faux positifs | 1,40 % (1,20-1,62) | 1,28 % (1,07-1,51) |
| Précision des alertes | 86,4 % (85,7-88,9) | 91,6 % (88,9-92,3) |
| Faux incidents par journée | 3,8 (3-4) | 2,2 (2-3) |

## Résultats mesurés (`python -m cybertron bilan`)

Chiffres du rapport F17 `docs/rapports/rapport_avant_apres.md` (et `.html`, `.json`), produit par
`python -m cybertron demo`, `bench` puis `bilan`. Chaque mesure se fait sur une journée jamais utilisée
pour apprendre ni pour décider la promotion.

**Attaques connues** (`test_day`, modèle v1 -> v2, candidate promue) :

| Indicateur | Avant | Après | Cible |
|---|---|---|---|
| Rappel (scénarios détectés) | 100 % (24/24) | 100 % (24/24) | ≥ 90 % |
| Taux de faux positifs (événements normaux) | 1,1 % | 0,1 % | ≤ 10 % |
| Précision des alertes | 92,3 % | 100 % | |
| F1 | 96,0 % | 100 % | |
| Incidents (dont faux) | 26 (2) | 24 (0) | |
| Temps de réponse moyen / max | 5,2 / 21,2 ms | 5,3 / 21,0 ms | < 5 s |

**Nouvelles attaques jamais vues** (P4 ; force brute très lente et exfiltration fractionnée, absentes de
l'apprentissage ; `novel_test_day`, modèle v2 -> v3, candidate promue) :

| Indicateur | Avant | Après | Cible |
|---|---|---|---|
| Rappel (scénarios détectés) | 87,5 % (28/32) | 100 % (32/32) | **+10 points** |
| dont force brute | 66,7 % | 100 % | |
| Taux de faux positifs (événements normaux) | 0,4 % | 0,4 % | ≤ 10 % |
| Précision des alertes | 100 % | 97,0 % | |
| F1 | 93,3 % | 98,5 % | |

**Gain de détection P4 : +12,5 points**, au-dessus de la cible de +10 points. Le prix est une fausse
alerte de plus (une passerelle VPN légitime ressemble à la force brute très lente).

**Robustesse sur 5 mondes simulés indépendants** (graines 9000 à 9004) : la candidate est promue
dans les 10 cas et le rappel ne baisse jamais.

| Moyenne sur 5 mondes | Rappel avant -> après | Précision avant -> après |
|---|---|---|
| Attaques connues | 100 % -> 100 % | 90,3 % -> 94,6 % |
| Nouvelles attaques | 87,5 % -> 100 % (+12,5 pts dans chaque monde) | 88,8 % -> 93,8 % |

**Signatures R-PA et R-TR** : elles n'ajoutent aucun faux incident et ne changent pas le taux de faux
positifs. Seules, sans ML, elles détectent 83,3 % des scénarios connus avec 0 faux incident : un filet de
sécurité explicable, indépendant du modèle.

**Performance** (`python -m cybertron bench`, Python 3.13, Linux, sans LLM) :

| Mesure | Valeur | Cible |
|---|---|---|
| Débit d'ingestion (P5) | ≈ 4 400 événements/s | ≥ 200 |
| Entraînement sur 10 jours, 53 781 événements (P9) | ≈ 2,6 s | ≤ 300 s |
| Mémoire, pic du processus hors LLM (P10) | ≈ 744 Mo (pic Python 124 Mo) | ≤ 2 048 Mo |

Limite à connaître : les données sont simulées par l'équipe, donc ces chiffres valent pour ce laboratoire.
Les valeurs exactes changent légèrement d'une machine à l'autre pour les temps et la mémoire.

## Docker (laboratoire isolé)

```bash
docker compose up --build                       # tableau de bord sur http://127.0.0.1:8501
docker compose --profile llm-setup run --rm ollama-pull   # une fois : télécharge le modèle Ollama
docker compose --profile llm up --build         # avec le LLM local (processeur)
docker compose -f docker-compose.yml -f docker-compose.gpu.yml --profile llm up --build   # LLM sur GPU NVIDIA
```

Architecture réseau, vérifiée avec Docker Desktop 4.99 :

* CyberTron et Ollama sont seuls sur le réseau `lab`, interne : ils n'ont **aucun accès à Internet** ;
* un relais nginx sans privilèges (`docker/nginx.conf`) est le seul conteneur relié au réseau publié ; il
  transmet le tableau de bord, WebSocket compris, sur `127.0.0.1:8501` et nulle part ailleurs ;
* les conteneurs CyberTron et nginx tournent sans privilèges, et le relais est en lecture seule.

Configuration dans Docker : le dossier `config/` est **copié dans l'image** au moment du build
(`COPY config/ config/` dans `docker/Dockerfile`), y compris `settings.yaml`, `playbooks.yaml` et
`scenarios.yaml`. Après une modification de ces fichiers, relancez `docker compose up --build`. Pour les
modifier sans reconstruire l'image, décommentez la ligne `./config:/app/config:ro` dans
`docker-compose.yml` (montage en lecture seule). Cette variante n'a pas été testée sous Docker.

Injecter une attaque dans le conteneur :

```bash
docker compose exec cybertron python -m cybertron inject force-brute-rapide
```

Créer un compte analyste dans le conteneur (le mot de passe est demandé dans le terminal) :

```bash
docker compose exec cybertron python -m cybertron add-analyst analyste.n1
```

Si le modèle est déjà installé sur le poste, il peut être copié dans le volume au lieu d'être retéléchargé
(PowerShell) :

```bash
docker run --rm --network none --entrypoint sh -v cybertron_ollama-models:/root/.ollama -v "$env:USERPROFILE\.ollama\models:/src:ro" ollama/ollama -c "mkdir -p /root/.ollama/models && cp -r /src/. /root/.ollama/models/"
```

Sur processeur seul, Ollama génère environ 20 jetons/s dans Docker et la plupart des explications passent
aux modèles de phrases. Avec `docker-compose.gpu.yml`, environ 130 jetons/s, comme sur le poste. Mesure
dans Docker avec le GPU sur la journée rejouée : 21 et 22 explications du LLM sur 24 avec `llama3.2:1b`
(0,7 s en moyenne), 21 sur 24 avec `llama3.2:3b` (1,5 s en moyenne, réponse complète 3,3 s au plus).

## Note Windows

Sur un PC avec Smart App Control, la première importation de scikit-learn peut être bloquée ou lente
pendant que Windows vérifie les fichiers ; elle passe ensuite. `pyarrow` peut rester bloqué : le tableau
de bord n'en dépend pas (tableaux rendus en HTML).

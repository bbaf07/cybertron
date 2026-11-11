# CyberTron (P2027-4) — prototype

[![Tests](https://github.com/bbaf07/cybertron/actions/workflows/tests.yml/badge.svg)](https://github.com/bbaf07/cybertron/actions/workflows/tests.yml)

Logiciel de cybersécurité **de laboratoire** piloté par un agent IA. ECE Paris, Master 1, groupe G4.

L'agent détecte les attaques (signatures + machine learning), choisit le playbook de réponse dans une table
fixe, explique sa décision en français (LLM local Ollama ou modèles de phrases de secours) et s'améliore
grâce aux retours de l'analyste. La supervision reste humaine : aucune quarantaine n'est exécutée sans
validation, et chaque décision est scellée dans un journal d'audit SHA-256.

> **Usage strictement limité au laboratoire.** Toutes les données sont simulées (adresses de documentation
> 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) et toutes les actions sont simulées : blocage d'IP,
> quarantaine et tickets sont seulement inscrits dans la base CyberTron. Le logiciel refuse de démarrer si
> `lab.mode` n'est pas `lab` ou si le LLM configuré n'est pas local.

## Démarrage rapide (Windows, Python 3.10+)

```powershell
cd Documents\CyberTron\cybertron
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m cybertron demo          # simule, entraîne, mesure, réentraîne (~20 s)
.venv\Scripts\streamlit run dashboard\app.py    # tableau de bord : http://localhost:8501
```

Dans le tableau de bord, ouvrez la barre latérale des réglages (flèche en haut à gauche), renseignez un identifiant
analyste, puis activez **Lecture en direct** : la journée simulée défile toute seule et les attaques arrivent en temps
réel (ou cliquez sur **Tout ingérer**). Le rail de gauche passe d'une vue à l'autre : **Contrôle** (flux suspects,
journal brut, aperçu), **Enquête** (dossier d'un incident et validation humaine), **Analyse** (chronologie, mesures
avant / après, adaptation du modèle) et **Audit**. La file d'incidents reste visible partout ; les quarantaines à
valider y sont en tête, marquées en ambre. Un clic sur un incident ouvre son dossier.

Le tableau de bord reprend l'identité des rapports du projet (palette teal, Cambria et Calibri, motif de
circuits de la page de garde) en thème sombre, sur un fond animé (halos qui dérivent, grille de circuit qui
défile) ; l'ambre signale ce qui attend une décision humaine. Lancé depuis ce dossier,
il lit `.streamlit/config.toml` et n'écoute que sur `localhost`.

Explications par LLM (facultatif) : installez [Ollama](https://ollama.com), puis `ollama pull llama3.2:1b`.
Sans Ollama, les modèles de phrases prennent le relais automatiquement.

Mesure sur la journée rejouée, avec Ollama 0.40 et `llama3.2:1b` sur GPU (NVIDIA RTX 5060 portable).
Sur 24 incidents :

* 18 explications sont rédigées par le LLM, en 1,7 s en moyenne ;
* 3 passent au secours parce que le LLM dépasse le temps restant ;
* 3 sont rejetées par le contrôle anti-invention (nombre absent des faits fournis).

La réponse complète reste sous 5 s (3,8 s au plus). L'appel au LLM se fait en flux et la connexion est fermée
dès que le budget est épuisé : Ollama arrête alors la génération et reste libre pour l'incident suivant. Le
premier appel charge le modèle en mémoire (jusqu'à une minute) ; il y reste ensuite 30 minutes. Sur
processeur seul, le modèle génère environ 7 fois moins vite et la plupart des explications passent au secours.

## Commandes

| Commande | Rôle |
|---|---|
| `python -m cybertron simulate` | génère les journaux simulés dans `data/` |
| `python -m cybertron train` | entraîne les modèles d'anomalies sur la base normale |
| `python -m cybertron evaluate` | mesure rappel, faux positifs, précision, temps de réponse |
| `python -m cybertron adapt` | boucle d'adaptation : retours, réentraînement, rapport avant / après |
| `python -m cybertron run` | rejoue `live_stream.jsonl` dans l'agent (base persistante) |
| `python -m cybertron verify-audit` | vérifie la chaîne SHA-256 du journal d'audit |
| `python -m cybertron report INC-…` | rapport post-incident Markdown |
| `python -m cybertron reset --yes` | efface base, journal, modèles et rapports |
| `python -m pytest` | 35 tests unitaires et de bout en bout (lancés aussi par GitHub Actions à chaque envoi) |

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
                                       └──────────────► tableau de bord Streamlit (5 vues)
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
| Exports et rapport post-incident | `cybertron/report.py` | §7.4 |
| Tableau de bord | `dashboard/app.py` | SF-05, SNF-04, §7.1 |

### Détection

* **Signatures** (seuils dans `config/settings.yaml`) :
  * `R-BF-01` : au moins 5 échecs de connexion en 60 s depuis une même IP ;
  * `R-BF-02` : un succès après au moins 3 échecs en 5 min.
* **ML** : un One-Class SVM par source, appris **uniquement sur le comportement normal** (10 jours
  ouvrés simulés). Les variables sont standardisées. Le seuil est le score le plus bas de la base
  normale. Le type d'attaque découle de la source :
  * connexions → force brute (par exemple une pulvérisation lente que la signature ne voit pas) ;
  * privilèges → abus de privilèges ;
  * réseau → trafic anormal (exfiltration, balayage de ports).
* **Pourquoi pas Isolation Forest ?** Il reste disponible (`ml.algorithm: isolation_forest`), mais il
  n'extrapole pas. Une valeur très au-delà de tout ce qui a été appris (14 comptes visés depuis une IP)
  reçoit le même score que la valeur normale la plus extrême. Mesuré sur notre journée de test, il
  détectait 37,5 % des scénarios, contre 100 % pour le One-Class SVM.

### Table de décision (le LLM explique, il ne décide jamais)

| Attaque | Playbook | Exécution |
|---|---|---|
| Force brute | `PB-ALERT-BLOCK` : alerte + blocage simulé de l'IP | automatique |
| Abus de privilèges | `PB-QUARANTINE` : isolation simulée du compte | verrouillée en `PENDING_HUMAN_VALIDATION` |
| Trafic anormal | `PB-ESCALATE` : ticket prioritaire + notification | automatique |

L'analyste dispose de trois décisions, chacune avec une justification obligatoire, horodatée et scellée :

* **approuver** : la quarantaine passe à `EXECUTED` ;
* **rejeter** : le statut passe à `REJECTED` et l'exemple part dans le buffer de réentraînement ;
* **escalader** : le statut passe à `ESCALATED`, avec un ticket pour le responsable SOC.

### Boucle d'adaptation (§6.2)

1. L'analyste marque des incidents comme faux positifs, ou signale une attaque manquée en fournissant
   ses journaux.
2. **Réentraîner** ajoute les faux positifs à la base normale (la frontière s'élargit). Les attaques
   manquées remontent le seuil, dans une limite fixée.
3. Chaque version est enregistrée (`data/models/registry.json`) et mesurée avant et après.

La commande `adapt` simule l'analyste sur la journée `feedback_day`, puis mesure sur `test_day`, une
journée jamais utilisée pour apprendre.

## Résultats mesurés (`python -m cybertron adapt`)

| Indicateur | Avant | Après | Cible |
|---|---|---|---|
| Rappel (scénarios détectés) | 100 % (24/24) | 100 % (24/24) | ≥ 90 % |
| Taux de faux positifs (événements normaux) | 1,2 % | 0,1 % | ≤ 10 % |
| Précision des alertes | 85,7 % | 100 % | +10 points |
| Temps de réponse (ingestion → playbook) | ≈ 12 ms, max 35 ms | idem | < 5 s |

**Gain de précision : +14,3 points.**

Contrôle sur trois autres journées jamais vues (graines différentes) :

* le rappel reste à 100 % ;
* le taux de faux positifs passe d'environ 2 % à environ 0,25 % ;
* le gain de précision vaut +17,2, +5,7 et +11,8 points.

L'objectif de +10 points est donc atteint sur la plupart des journées, mais pas toutes. Il dépend de la
quantité de retours fournis.

Limites à connaître :

* les données sont simulées par l'équipe, donc ces chiffres valent pour ce laboratoire ;
* les réglages du One-Class SVM (`nu`, `gamma` par source) ont été choisis en observant la journée de test.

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

Si le modèle est déjà installé sur le poste, il peut être copié dans le volume au lieu d'être retéléchargé
(PowerShell) :

```bash
docker run --rm --network none --entrypoint sh -v cybertron_ollama-models:/root/.ollama -v "$env:USERPROFILE\.ollama\models:/src:ro" ollama/ollama -c "mkdir -p /root/.ollama/models && cp -r /src/. /root/.ollama/models/"
```

Sur processeur seul, Ollama génère environ 20 jetons/s dans Docker et la plupart des explications passent
aux modèles de phrases. Avec `docker-compose.gpu.yml`, environ 130 jetons/s : 5 explications LLM sur 5 au
test, en 1 s environ.

## Note Windows

Sur un PC avec Smart App Control, la première importation de scikit-learn peut être bloquée ou lente
pendant que Windows vérifie les fichiers ; elle passe ensuite. `pyarrow` peut rester bloqué : le tableau
de bord n'en dépend pas (tableaux rendus en HTML).

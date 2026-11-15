# CyberTron (P2027-4) - Rapport avant / après réentraînement (F17)

Groupe G2.4, ECE Paris, M1. Généré le 2026-11-15 18:41:37 UTC par `python -m cybertron bilan`. Données 100 % simulées par l'équipe : ces chiffres valent pour ce laboratoire.

## En bref

- **Attaques connues** : le rappel est déjà de 100,0 % ; l'adaptation retire les fausses alertes (précision 92,3 % -> 100,0 %, +7,7 pts).
- **Nouvelles attaques jamais vues** (P4, cible +10 points de détection) : rappel 87,5 % -> 100,0 %, soit **+12,5 pts** après les retours de l'analyste.
- Chaque modèle réentraîné passe par la **promotion conditionnelle** : il n'est gardé que s'il fait au moins aussi bien sur une journée de validation distincte.
- Performance : 4432.9 événements/s (cible ≥ 200), entraînement 2.615 s (cible ≤ 300 s), mémoire 123.8 Mo de pic Python, 744.2 Mo pour le processus (cible ≤ 2 048 Mo).

## Méthode

- Apprentissage : 10 journées ouvrées normales (`train_normal.jsonl`), sans attaque ni dérive.
- Retours : un analyste simulé (il connaît la vérité terrain du labo) confirme les faux positifs et signale les attaques manquées d'une journée « retours ».
- Décision : la version candidate est comparée à l'actuelle sur une journée de validation. Règle : rappel non dégradé et précision ou F1 au moins égal ; sinon retour à l'ancien modèle.
- Mesure : sur une troisième journée, jamais vue. Le gain ne peut donc pas venir d'un apprentissage par cœur.
- Nouvelles variantes (doc. technique §5.4) : **force brute très lente** (une tentative toutes les 100 à 160 s, un compte différent à chaque fois, sous les seuils de R-BF-01 et R-BF-02) et **exfiltration fractionnée** (morceaux de 1,5 à 4 Mo, sous le seuil de R-TR-01). Absentes de l'apprentissage.

## 1. Attaques connues

Journée de test : `test_day.jsonl` (jamais utilisée pour apprendre ni pour décider). Retours : `feedback_day.jsonl`. Promotion décidée sur `validation_day.jsonl`. Modèle v1 -> v2.

| Indicateur | Avant | Après | Écart |
|---|---|---|---|
| Rappel (scénarios détectés) | 100,0 % (24/24) | 100,0 % (24/24) | +0,0 pts |
| Taux de faux positifs (événements normaux) | 1,1 % | 0,1 % | -1,0 pts |
| Précision des alertes | 92,3 % | 100,0 % | +7,7 pts |
| F1 | 96,0 % | 100,0 % | +4,0 pts |
| Incidents (dont faux) | 26 (2) | 24 (0) |  |
| Temps de réponse moyen / max | 5.21 / 21.22 ms | 5.29 / 21.03 ms |  |

| Type d'attaque | Rappel avant | Rappel après |
|---|---|---|
| abnormal_traffic | 100,0 % | 100,0 % |
| brute_force | 100,0 % | 100,0 % |
| privilege_abuse | 100,0 % | 100,0 % |

**Promotion conditionnelle** : promu : rappel 100.0 % -> 100.0 %, précision 88.9 % -> 96.0 %, F1 94.1 % -> 98.0 % (journée de validation). Version en service : v2.

Retours intégrés : 3 incident(s) faux positif(s) (71 exemples normaux), 0 scénario(s) manqué(s) (0 exemples d'attaque, 0 retenu(s) dans la mémoire d'attaques).

## 2. Nouvelles attaques jamais vues (mesure de P4)

Journée de test : `novel_test_day.jsonl` (jamais utilisée pour apprendre ni pour décider). Retours : `novel_feedback_day.jsonl`. Promotion décidée sur `novel_validation_day.jsonl`. Modèle v2 -> v3.

| Indicateur | Avant | Après | Écart |
|---|---|---|---|
| Rappel (scénarios détectés) | 87,5 % (28/32) | 100,0 % (32/32) | +12,5 pts |
| Taux de faux positifs (événements normaux) | 0,4 % | 0,4 % | +0,0 pts |
| Précision des alertes | 100,0 % | 97,0 % | -3,0 pts |
| F1 | 93,3 % | 98,5 % | +5,1 pts |
| Incidents (dont faux) | 28 (0) | 33 (1) |  |
| Temps de réponse moyen / max | 5.46 / 25.33 ms | 6.41 / 25.7 ms |  |

| Type d'attaque | Rappel avant | Rappel après |
|---|---|---|
| abnormal_traffic | 100,0 % | 100,0 % |
| brute_force | 66,7 % | 100,0 % |
| privilege_abuse | 100,0 % | 100,0 % |

**Promotion conditionnelle** : promu : rappel 87.5 % -> 100.0 %, précision 93.1 % -> 93.9 %, F1 90.2 % -> 96.9 % (journée de validation). Version en service : v3.

Retours intégrés : 2 incident(s) faux positif(s) (3 exemples normaux), 4 scénario(s) manqué(s) (40 exemples d'attaque, 2 retenu(s) dans la mémoire d'attaques).

Lecture : le One-Class SVM détecte déjà l'exfiltration fractionnée (les volumes sortent de tout ce qu'il a appris), mais pas la force brute très lente : un échec par minute sur 2 ou 3 comptes ressemble aux fautes de frappe. Une fois les exemples signalés, la **mémoire d'attaques** reconnaît ce motif sur une autre journée. Le prix : une passerelle VPN légitime qui cumule des échecs sur plusieurs comptes peut ressembler au même motif (fausse alerte possible, visible dans le tableau ci-dessus).

## 3. Robustesse, attaques connues (5 mondes indépendants)

| Monde | Rappel avant | Rappel après | Précision avant | Précision après | Faux incidents | Candidate |
|---|---|---|---|---|---|---|
| 9000 | 100,0 % | 100,0 % | 92,3 % | 96,0 % | 2 -> 1 | promue |
| 9001 | 100,0 % | 100,0 % | 88,9 % | 100,0 % | 3 -> 0 | promue |
| 9002 | 100,0 % | 100,0 % | 92,3 % | 92,3 % | 2 -> 2 | promue |
| 9003 | 100,0 % | 100,0 % | 88,9 % | 92,3 % | 3 -> 2 | promue |
| 9004 | 100,0 % | 100,0 % | 88,9 % | 92,3 % | 3 -> 2 | promue |

Moyenne : rappel 100,0 % -> 100,0 % (+0,0 pts), précision 90,3 % -> 94,6 %.

## 3. Robustesse, nouvelles attaques (5 mondes indépendants)

| Monde | Rappel avant | Rappel après | Précision avant | Précision après | Faux incidents | Candidate |
|---|---|---|---|---|---|---|
| 9000 | 87,5 % | 100,0 % | 93,3 % | 100,0 % | 2 -> 0 | promue |
| 9001 | 87,5 % | 100,0 % | 90,3 % | 94,1 % | 3 -> 2 | promue |
| 9002 | 87,5 % | 100,0 % | 87,5 % | 91,4 % | 4 -> 3 | promue |
| 9003 | 87,5 % | 100,0 % | 90,3 % | 97,0 % | 3 -> 1 | promue |
| 9004 | 87,5 % | 100,0 % | 82,3 % | 86,5 % | 6 -> 5 | promue |

Moyenne : rappel 87,5 % -> 100,0 % (+12,5 pts), précision 88,8 % -> 93,8 %.

## 4. Signatures R-PA et R-TR à côté du One-Class SVM

Même modèle (v1, sans retours), même journée ; seules les règles changent.

Journée `test_day.jsonl` :

| Configuration | Rappel | Faux positifs (événements) | Incidents (dont faux) | Ouverts par une signature |
|---|---|---|---|---|
| One-Class SVM + R-BF (version d'origine) | 100,0 % | 1,1 % | 26 (2) | 4 |
| One-Class SVM + toutes les signatures | 100,0 % | 1,1 % | 26 (2) | 20 |
| Signatures seules (sans ML) | 83,3 % | 0,1 % | 20 (0) | 20 |

Journée `novel_test_day.jsonl` :

| Configuration | Rappel | Faux positifs (événements) | Incidents (dont faux) | Ouverts par une signature |
|---|---|---|---|---|
| One-Class SVM + R-BF (version d'origine) | 87,5 % | 1,8 % | 31 (3) | 4 |
| One-Class SVM + toutes les signatures | 87,5 % | 1,8 % | 31 (3) | 20 |
| Signatures seules (sans ML) | 62,5 % | 0,3 % | 20 (0) | 20 |

Lecture : les nouvelles règles n'ajoutent **aucun faux incident** et ne changent pas le taux de faux positifs. Elles n'augmentent pas non plus le rappel, déjà à 100 % grâce au ML sur ces attaques. Leur apport : une détection explicable par une règle simple, et un filet de sécurité indépendant du modèle (seules, elles détectent 100 % des abus de privilèges et du trafic anormal connus).

## 5. Performance (`python -m cybertron bench`)

| Mesure | Valeur | Cible |
|---|---|---|
| Débit d'ingestion (P5) | 4432.9 événements/s | ≥ 200 |
| Entraînement sur 10 jours (P9) | 2.615 s (53781 événements) | ≤ 300 s |
| Mémoire, pic Python (P10) | 123.8 Mo | ≤ 2 048 Mo |
| Mémoire, pic du processus (P10) | 744.2 Mo | ≤ 2 048 Mo |

Mesuré avec Python 3.13.5 (linux), sans LLM (modèles de phrases), base SQLite en mémoire, `tracemalloc` actif (ce qui ralentit un peu : les débits sont donc prudents). Le LLM Ollama, processus séparé, n'est pas compté dans la mémoire.

## Limites

- Données simulées par l'équipe : les variantes « nouvelles » sont décrites dans le document technique, mais leurs paramètres ont été choisis par nous.
- La mémoire d'attaques reconnaît des épisodes proches de ceux signalés ; elle ne généralise pas à une attaque d'une autre forme. Un épisode lent sur un seul compte (un échec de temps en temps) reste indiscernable d'une faute de frappe avec les variables actuelles.
- L'analyste est simulé : dans le tableau de bord, ce sont de vrais retours, qui peuvent être faux ; la promotion conditionnelle protège justement contre un réentraînement qui dégraderait le modèle.

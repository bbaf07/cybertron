# CyberTron (P2027-4) - Changements par rapport à la version de départ

Version de départ : dépôt de Bryan (commit `58f5e6b`). Chaque point ci-dessous est un commit séparé, avec
ses tests. Tout reste en mode laboratoire : données et actions simulées, adresses de documentation.

## Point 1 - Trafic anormal : escalade sous supervision humaine
- `PB-ESCALATE` : l'alerte est immédiate, mais le ticket prioritaire et la notification de l'analyste SOC
  attendent une validation humaine (`PENDING_HUMAN_VALIDATION`), comme la quarantaine.
- Notifications simulées (table `notifications`), affichées dans le dossier de l'incident.
- Libellés de décision propres à chaque playbook dans le tableau de bord.

## Point 8 - Playbooks configurables (`config/playbooks.yaml`)
- Playbooks composés d'étapes (alerte, blocage d'IP, quarantaine, verrouillage de compte, ticket,
  notification, escalade, rapport) et table de sélection (type d'attaque, règle, détecteur, gravité,
  confiance minimale, type d'entité), modifiables sans toucher au code.
- Fichier validé au démarrage, avec des messages d'erreur clairs.

## Point 2 - Force brute réussie (`R-BF-02`)
- Nouveau playbook `PB-BF-COMPROMIS` : alerte, blocage et escalade au responsable SOC (ticket P1 +
  notification) quand un succès suit une rafale d'échecs.
- Un incident déjà ouvert passe au playbook plus fort sans rejouer les étapes déjà faites
  (entrée `playbook_update` dans l'audit).

## Point 3 - Nouvelles signatures, à côté du One-Class SVM
- `R-PA-01` (root hors heures, compte non autorisé), `R-PA-02` (groupe admin, UID 0, sudoers),
  `R-PA-03` (commandes refusées à répétition), `R-TR-01` (volume sortant), `R-TR-02` (balayage de ports).
- Seuils et activation dans `config/settings.yaml` ; aucune fausse alerte sur les journées normales.

## Point 4 - Promotion conditionnelle et mesure P4
- Un modèle réentraîné n'est promu que s'il fait au moins aussi bien sur une journée de validation
  distincte (rappel non dégradé, précision ou F1 au moins égal) ; sinon retour à l'ancien (scellé).
- Mémoire d'attaques pour les attaques manquées signalées par l'analyste.
- `adapt --scenario nouvelles` : variantes jamais vues (force brute très lente, exfiltration
  fractionnée). Gain de rappel mesuré : +12,5 points (cible P4 : +10).

## Point 5 - Performance (`python -m cybertron bench`)
- Débit (P5, environ 4 400 événements/s pour une cible de 200), temps d'entraînement (P9, environ 3 s
  pour 5 min), mémoire (P10, environ 0,7 Go de processus pour 2 Go).

## Point 6 - Rapport F17 (`python -m cybertron bilan`)
- `docs/rapports/rapport_avant_apres.md`, `.html` et `.json` : attaques connues, nouvelles attaques,
  robustesse sur 5 mondes indépendants, apport des signatures, performance.

## Point 9 - Injection d'attaques à la demande
- `python -m cybertron inject <scénario> [--ip …] [--user …] [--intensite …]` : force brute rapide ou
  lente, succès après échecs, sudo hors heures, ajout au groupe admin, exfiltration, balayage de ports.
  Options `--liste`, `--sortie` (écrire sans injecter), `--graine`, `--operateur`, `--no-llm`.
- `python -m cybertron inject --fichier evenements.jsonl` : fichier d'événements personnalisés.
- Scénarios dans `config/scenarios.yaml` (générateurs `auth_failures`, `privilege_commands`,
  `network_flows`) : on en ajoute sans code ; le fichier est validé au démarrage.
- Tableau de bord : panneau « Injecter une attaque » dans la barre latérale, visible seulement par un
  analyste connecté (scénario, IP, compte, intensité). Le design n'est pas modifié.
- Garde-fou : adresses de documentation RFC 5737 ou réseau interne simulé 10.0.0.0/8, toute autre
  adresse est refusée. Chaque injection est scellée dans l'audit (type `injection`, avec son auteur).
- `CYBERTRON_CONFIG` permet de lancer le tableau de bord sur un autre fichier de configuration (tests).
- Tests : `tests/test_injection.py` (chaque scénario déclenche sa règle et son playbook, paramètres,
  refus des adresses hors labo, YAML invalide, scénario ajouté sans code, fichier JSONL, commande CLI,
  panneau du tableau de bord).

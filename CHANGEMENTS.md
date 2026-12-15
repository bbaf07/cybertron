# CyberTron (P2027-4) - Changements par rapport à la version de départ

Version de départ : dépôt de Bryan (commit `58f5e6b`). Chaque point ci-dessous est un commit séparé, avec
ses tests. Tout reste en mode laboratoire : par défaut, données et actions simulées, adresses de documentation ;
le mode réel (point 10) ne s'active que par configuration, sur le réseau du labo.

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

## Point 10 - Tests réels : journaux réels et réponses réelles
- Connecteur de journaux réels (`cybertron/connector.py`, `python -m cybertron ecouter`) : `auth.log`
  (sshd, sudo, su), lignes reçues par rsyslog (formats classique, ISO et RFC 5424), `conn.log` de Zeek
  (TSV ou JSON). Lecture complète ou suivi en continu (`--suivre`, reprise après rotation), traduction
  dans le schéma du pipeline, état écrit dans `data/connector_status.json`. Section `connector` de
  `config/settings.yaml`.
- Réponses réelles (`cybertron/response.py`) avec `response.mode: simulated | real` (défaut simulated) :
  blocage d'IP par nftables (secours iptables), verrouillage de compte par `usermod -L`, en local ou par
  SSH sur la machine protégée. Essai à blanc (`dry_run`), liste blanche d'IP et de comptes, garde-fou
  réseau du labo (`lab.networks`, plages publiques refusées au démarrage), délai maximal, annulation
  (`python -m cybertron actions` / `annuler`), chaque action scellée dans l'audit (`real_action`,
  `real_rollback`). La validation humaine des playbooks est inchangée ; les mesures restent simulées.
- `python -m cybertron ecouter --collecter` puis `train --depuis-reels` : apprentissage sur les journaux
  réels normaux (avec la base simulée, ou `--reels-seulement`), soumis à la promotion conditionnelle.
- `lab.internal_networks` : réseau « interne » réglable pour la variable `dst_is_external` (labo réel tout
  en adresses privées).
- Tableau de bord : mode de réponse, état du connecteur, actions réelles en place et bouton
  **Annuler l'action** (analyste connecté) dans la barre latérale ; nouveaux types dans la vue Audit.
- Tests : `tests/test_reel.py` (42 tests : parseurs sur des extraits réels dans `tests/fixtures`,
  commandes exactes nftables, iptables et SSH avec exécution simulée, essai à blanc, refus liste blanche
  et hors labo, délai dépassé, annulation, audit, playbooks avec validation humaine, CLI, tableau de bord).

## Interface web Adminator (remplace le tableau de bord Streamlit)
- Frontend du template **Adminator** (barre latérale, barre du haut, cartes, thème clair / sombre) servi par Flask
  (`cybertron/web/`, lancement `python -m cybertron web`, production : gunicorn, un seul worker). Les vues Contrôle,
  Enquête, Analyse et Audit gardent leurs fonctions ; s'ajoutent Rapports, État du système et Administration.
- **Responsive** : menu latéral en tiroir sur mobile, tableaux défilants, grilles qui s'empilent, cartes KPI en colonne.
- **Boutons du haut et cartes cliquables** : chaque bouton ou carte mène à sa section (`#incidents`, `#inject`,
  `/investigation?f=pending`, `/reports`, `/analysis#mesures`...) ; la cloche liste les validations en attente.
- **Inscription simplifiée** : identifiant + mot de passe (10 caractères minimum, œil pour vérifier), connexion
  automatique ensuite. Le premier compte est administrateur ; `web.allow_signup: false` ferme l'inscription libre.
- **Rôles** `user` / `analyst` / `admin` : l'administrateur décide qui est analyste (page Utilisateurs et rôles,
  ou `python -m cybertron set-role`). Seuls analystes et administrateurs signent les décisions, qualifient les alertes,
  injectent des attaques, réentraînent et annulent des actions. Dernier admin protégé ; changements scellés dans l'audit.
  Les comptes d'avant les rôles restent analystes.
- **Export PDF** (reportlab) : rapport post-incident, synthèse globale, journal d'audit (filtrable), rapports de mesures ;
  `python -m cybertron report INC-... --pdf` en ligne de commande.
- **Autocomplétion** sur les barres de recherche : palette Ctrl K (pages, incidents, IP, comptes) et champs
  incident / IP / compte des tables, de l'audit, des rapports et de l'administration.
- Sécurité : jeton CSRF sur toute écriture, cookies HttpOnly / SameSite, en-têtes CSP, rôle relu à chaque requête.
- Accueil du Contrôle façon Adminator (date en français, « Bon retour, <nom> », résumé chiffré) ; transitions de page,
  barre de chargement, compteurs animés ; dans Enquête, un clic sur un incident (ou l'enregistrement d'une décision)
  met à jour le seul dossier de droite, sans rechargement, et la liste reste en place avec son filtre.

## Tableau de bord : identité visuelle, graphiques et schéma animé
- **Couleurs CyberTron** (bleu-vert, menthe, orange de la présentation) dans les deux thèmes : fond teinté au lieu
  du blanc, barre latérale sombre, bandeau d'accueil en dégradé avec grille et « radar » animé, cartes arrondies.
- **Schéma animé « Comment CyberTron protège le serveur »** : trafic entrant, signatures (Suricata), IA (One-Class SVM),
  décision, riposte, serveur DVWA protégé et audit scellé, avec les chiffres de la journée en direct ; des paquets
  verts traversent jusqu'au serveur, des rouges sont arrêtés à la riposte.
- **Graphiques** : courbe des incidents par heure (tous et graves), anneau de gravité, barres par type d'attaque,
  anneau des décisions de l'agent, précision / rappel / faux positifs avant et après adaptation.
- Tout est en SVG ou HTML généré par `cybertron/web/present.py` : aucune bibliothèque JavaScript, fonctionne hors ligne.
- **Animations** : cartes qui apparaissent en cascade, courbes qui se tracent, anneaux qui se remplissent, compteurs
  qui défilent ; seulement au premier affichage (l'actualisation en direct ne les rejoue pas) et désactivées si le
  système demande moins d'animations.
- **Thème uniforme** : en mode clair, barre latérale et bandeau d'accueil sont clairs ; en mode sombre, tout est sombre.
- **Responsive** vérifié sur smartphone (375 px), tablette portrait (768 px) et paysage (1024 px) pour toutes les pages :
  aucun débordement ; sur tablette, les petits graphiques passent deux par deux et le schéma défile horizontalement.
- **Style sobre inspiré du modèle Dastone** : cartes blanches à bordure fine sans ombre, coins de 4 px, en-têtes de carte
  séparés par un filet, petites tailles de texte, boutons « doux », barre latérale blanche (clair) ou bleu nuit (sombre),
  page de connexion unie. Animations limitées aux transitions de couleur, au tracé des graphiques au premier affichage
  et au trajet des requêtes dans le schéma ; plus d'effets décoratifs (halo, radar, lueur, ondulation).
- **Fusion des deux modèles Dastone** : barre latérale en aplat bleu-vert profond (comme le menu « navy »), page
  quasi blanche, titre de page posé sur le fond sans encadré, libellés des indicateurs en petites capitales, barres des
  types d'attaque d'une seule teinte. Chargement de toutes les pages : fine barre de progression en haut (aussi pendant
  la navigation), apparition des blocs en cascade, chiffres qui montent ; moins d'une seconde, une seule fois.
- **Menu réductible** : bouton dans la barre du haut (ordinateur) qui réduit le menu à une colonne d'icônes ; le choix
  est mémorisé. Tablette : colonne d'icônes ; smartphone : tiroir.
- **Tableau de bord réorganisé** : sous les indicateurs viennent directement la courbe des incidents et la répartition,
  puis types d'attaque, décisions et performance ; viennent ensuite les flux, la file d'incidents, la journée simulée,
  le schéma de protection et le journal. Les boutons d'action sont à droite du titre.
- Smartphone : les boutons du bandeau passent à la ligne au lieu d'être coupés.

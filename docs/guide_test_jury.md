# CyberTron — Guide de test pas à pas pour le jury

**Projet P2027-4 · Groupe G2.4 · ECE Paris, M1**
Équipe : Tchapmo Kamini Guy Junior, Momo Fouejio Epiphan, Kumela Nya Océane, Djuidje Martine Anouchka,
Wabo Mba Miguel, Ngongang Noudji Fournier, Boyekon Bafalak Alane Bryan, Zegou Megnizon Loe.

Ce guide montre, dans l'ordre : les attaques qui réussissent **sans** CyberTron, l'apprentissage du
comportement normal par le modèle, puis CyberTron qui détecte, explique et bloque trois attaques connues
et une attaque inconnue, avec le choix entre blocage automatique et validation humaine, et le secours
quand le LLM est coupé ou lent.

> **Déploiement sur les VM** : commandes exactes, phase par phase, dans
> [plan_execution_lundi.md](plan_execution_lundi.md). Trafic légitime de la collecte :
> [`scripts/trafic_normal_dvwa.sh`](../scripts/trafic_normal_dvwa.sh). Démo sans VM1 : panneau
> « Démo DVWA » du tableau de bord (analyste connecté).

> **Cadre.** Tout se passe dans le laboratoire isolé de l'équipe : VM1 (attaquant), VM2 (collectrice,
> CyberTron, `192.168.20.1`), VM3 (DVWA, `192.168.20.2`). Les attaques visent uniquement DVWA, application
> volontairement vulnérable installée par l'équipe. CyberTron refuse de démarrer hors du mode `lab`, ne bloque
> que des adresses de `lab.networks` et jamais celles de la liste blanche.

---

## 0. Ce qui est vérifié, en un coup d'œil

| Étape | Commande clé | Résultat attendu |
|---|---|---|
| 1. Sans CyberTron | attaques depuis VM1 | les 3 attaques réussissent |
| 2. Apprentissage | `ecouter --collecter`, `train --depuis-reels`, `score` | modèle web entraîné, requêtes normales jugées normales |
| 3. Avec CyberTron | `ecouter --suivre` + attaques | SQLi, XSS, force brute : **blocage automatique**, IP de VM1 bloquée sur VM3 |
| 4. Attaque inconnue | scan de répertoires, LFI, charge atypique | scan et LFI bloqués (risque ≥ 90/100), charge atypique **en attente** d'un analyste |
| 5. Automatique / humain | tableau de bord, onglet Enquête | « Mode de décision » et sa raison pour chaque incident |
| 6. Secours LLM | `--no-llm`, Ollama arrêté, délai court | explication complète par les phrases de secours, jamais vide |

---

## 1. Préparation (une seule fois)

### 1.1 VM3 (DVWA) : envoyer les journaux à VM2

`/etc/rsyslog.d/60-cybertron.conf` sur VM3 :

```
module(load="imfile")
input(type="imfile" File="/var/log/apache2/access.log" Tag="apache-access:" Facility="local6" Severity="info")
local6.*                @@192.168.20.1:514
auth,authpriv.*         @@192.168.20.1:514
```

```bash
sudo systemctl restart rsyslog
```

DVWA : niveau de sécurité **low** (menu *DVWA Security*), pour que les trois attaques réussissent sans CyberTron.

### 1.2 VM2 (CyberTron) : recevoir les journaux

`/etc/rsyslog.d/10-cybertron.conf` sur VM2 (si ce n'est pas déjà en place) :

```
module(load="imtcp")
input(type="imtcp" port="514")
if $fromhost-ip == '192.168.20.2' then {
    action(type="omfile" file="/var/log/cybertron/distant.log" template="RSYSLOG_FileFormat")
    stop
}
```

```bash
sudo mkdir -p /var/log/cybertron && sudo systemctl restart rsyslog
tail -f /var/log/cybertron/distant.log      # une visite de DVWA doit y apparaître : « … dvwa apache-access: … »
```

### 1.3 Configuration de CyberTron (`config/settings.yaml` sur VM2)

```yaml
lab:
  mode: lab
  networks: [192.168.20.0/24]
connector:
  enabled: true
  sources:
    auth:    {type: auth_log, path: /var/log/auth.log, enabled: false}
    distant: {type: syslog, path: /var/log/cybertron/distant.log, enabled: true}
response:
  mode: simulated            # étape 4 : real (voir 1.4)
  whitelist:
    ips: [192.168.20.1, 192.168.20.50]   # VM2 et poste de l'administrateur : jamais bloqués
```

### 1.4 Blocage réel sur VM3 (seulement si le Product Owner l'accepte)

1. Sur VM2, créer une clé dédiée : `ssh-keygen -t ed25519 -f ~/.ssh/cybertron_vm3 -N ""`, puis la copier sur VM3
   pour le compte `cybertron` (`ssh-copy-id -i ~/.ssh/cybertron_vm3 cybertron@192.168.20.2`).
2. Sur VM3, n'autoriser que le pare-feu : `cybertron ALL=(root) NOPASSWD: /usr/sbin/nft, /usr/sbin/iptables`
   (`sudo visudo -f /etc/sudoers.d/cybertron`).
3. Dans `settings.yaml` :

```yaml
response:
  mode: real
  dry_run: true              # 1er passage : commandes journalisées mais pas lancées ; ensuite false
  sudo: true
  firewall: nftables
  target: {host: 192.168.20.2, user: cybertron, key_path: /home/cybertron/.ssh/cybertron_vm3, port: 22}
  whitelist: {ips: [192.168.20.1, 192.168.20.50], users: [root]}
```

CyberTron vérifie au démarrage que VM3 est dans `lab.networks` et que la clé est indiquée. Chaque blocage
est scellé dans le journal d'audit et peut être annulé (`python3 -m cybertron annuler ACT-…`).

---

## 2. Test 1 — Sans CyberTron : les trois attaques réussissent

CyberTron est arrêté. Depuis VM1, connecté à DVWA (cookie `PHPSESSID`, sécurité `low`) :

| Attaque | Depuis VM1 | Preuve de réussite |
|---|---|---|
| Injection SQL | `curl -b "PHPSESSID=…; security=low" "http://192.168.20.2/dvwa/vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271&Submit=Submit"` | la page liste **tous** les utilisateurs |
| XSS réfléchi | ouvrir `http://192.168.20.2/dvwa/vulnerabilities/xss_r/?name=<script>alert(document.cookie)</script>` | une fenêtre affiche le cookie |
| Force brute | `hydra -l admin -P mots.txt 192.168.20.2 http-get-form "/dvwa/vulnerabilities/brute/:username=^USER^&password=^PASS^&Login=Login:incorrect:H=Cookie: PHPSESSID=…; security=low"` | hydra trouve le mot de passe |

À dire au jury : sans supervision, rien n'arrête l'attaquant, et personne n'est prévenu.

---

## 3. Test 2 — Apprentissage du comportement normal (ML)

Le modèle web (One-Class SVM) n'apprend **que le normal** : il ne connaît aucune attaque à l'avance.

1. Sur VM2, lancer la collecte (aucune détection, aucune action) :

   ```bash
   python3 -m cybertron ecouter --collecter --suivre --duree 900
   ```

2. Pendant ce temps, depuis le poste d'administration (`192.168.20.50`), **naviguer normalement** dans DVWA :
   se connecter, ouvrir les pages, utiliser les modules avec des valeurs normales (`id=1` à `5`, un prénom
   dans XSS, `file1.php` dans *File Inclusion*), se déconnecter et recommencer. Une dizaine de minutes suffit.

3. Entraîner, puis montrer le seuil et les scores :

   ```bash
   python3 -m cybertron train --depuis-reels
   python3 -m cybertron score /var/log/cybertron/distant.log --toutes | tail -20
   ```

   Sortie attendue : « Modèle v… : N requêtes normales apprises, seuil … », puis chaque requête avec son score,
   sa **distance au normal appris le plus proche** et son verdict (`normal`). À expliquer : un score sous le seuil
   signale une anomalie ; le **risque** (0 à 100) croît avec la distance au normal ; à partir de **90/100**,
   le blocage est automatique.

> Répétition sans les VM : `python3 -m cybertron simulate --dvwa data/repetition` écrit
> `dvwa_normal.log` et `dvwa_attaques.log` (même format que `distant.log`). Pointez la source `distant`
> sur ces fichiers pour répéter toute la démonstration sur un portable.

---

## 4. Test 3 — Avec CyberTron : les trois attaques connues sont bloquées

1. Sur VM2 :

   ```bash
   python3 -m cybertron ecouter --suivre --depuis-fin   # console : incidents, décision, explication
   streamlit run dashboard/app.py                        # tableau de bord (autre terminal)
   ```

2. Rejouer depuis VM1 les trois attaques du test 1. Attendu, pour chacune :

   | Attaque | Règle | Gravité | Playbook | Décision |
   |---|---|---|---|---|
   | Injection SQL | `R-WEB-SQLI` | Critique | `PB-WEB-BLOCK` | **automatique** : signature certaine, blocage immédiat |
   | XSS réfléchi | `R-WEB-XSS` | Élevé | `PB-WEB-BLOCK` | **automatique** |
   | Force brute (≥ 10 essais en 60 s) | `R-WEB-BF` | Élevé | `PB-WEB-BLOCK` | **automatique**, avant que hydra trouve le mot de passe |

   La console affiche par exemple :

   ```
   INC-…  sql_injection  Critique  192.168.20.10  R-WEB-SQLI  PB-WEB-BLOCK -> AUTO_EXECUTED : alerte affichée + IP 192.168.20.10 bloquée (réel, nftables) …
         décision automatique : signature certaine d'injection SQL (R-WEB-SQLI) : menace critique et rapide, blocage immédiat sans attente humaine
         explication (…) : Incident « injection SQL » détecté le … source 192.168.20.10 : …
   ```

3. Preuve du blocage : depuis VM1, `curl -m 5 http://192.168.20.2/dvwa/` échoue (délai dépassé). Sur VM3 :
   `sudo nft list set inet cybertron bloques4` contient `192.168.20.10`. Côté CyberTron :
   `python3 -m cybertron actions --details`.

4. **Entre deux attaques**, débloquer VM1 pour montrer la suivante :
   `python3 -m cybertron annuler ACT-XXXXXXXX --operateur <nom>` (ou bouton « Annuler l'action » du tableau de bord).

5. Liste blanche : rejouer l'injection SQL depuis `192.168.20.50` → l'incident est créé, mais l'action est
   **refusée** (« … est sur la liste blanche : blocage refusé ») : on ne coupe jamais l'administration.

En mode `simulated`, les mêmes étapes s'affichent avec « IP … bloquée (simulation) » : rien n'est envoyé à VM3.

---

## 5. Test 4 — Une attaque inconnue : détection par le ML

Aucune signature ne décrit ces attaques : c'est le modèle web qui les signale.

| Attaque depuis VM1 | Exemple | Risque attendu | Décision |
|---|---|---|---|
| Scan de répertoires | `gobuster dir -u http://192.168.20.2/dvwa/ -w /usr/share/wordlists/dirb/common.txt` | ≥ 90/100 | **blocage automatique** |
| Inclusion de fichier (LFI) | `curl -b … "http://192.168.20.2/dvwa/vulnerabilities/fi/?page=../../../../../../etc/passwd"` | ≥ 90/100 | **blocage automatique** |
| Charge atypique | `curl -b … "http://192.168.20.2/dvwa/vulnerabilities/fi/?page=....//....//etc/hosts%2500"` | 70 à 90/100 | **validation humaine** |

Dans le tableau de bord, l'incident `web_anomaly` montre le score, le seuil, la jauge « Où se place cet
épisode pour le modèle », les variables observées (pages introuvables en 60 s, remontées `../`, distance au
normal) et l'explication. Les valeurs exactes dépendent de la navigation apprise : les mesurer à la répétition.

---

## 6. Test 5 — Blocage automatique ou validation humaine

Onglet **Enquête** du tableau de bord, carte **Réponse** : la ligne **Mode de décision** dit pourquoi.

* **Automatique** : signature certaine (SQLi, XSS, force brute) ou anomalie ML ≥ 90/100. L'IP est bloquée
  tout de suite ; l'analyste voit l'alerte et peut annuler.
* **Validation humaine** : anomalie ML modérée (< 90/100), ou action à **fort impact** (compte
  d'administration, IP d'un sous-réseau sensible). L'incident est en `PENDING_HUMAN_VALIDATION` et rien n'est
  bloqué ; l'analyste connecté choisit « Valider », « Rejeter, faux positif » ou « Escalader », avec une
  justification obligatoire ; sa décision est signée et scellée dans l'audit.

Démonstration du fort impact : dans `settings.yaml`, `decision.high_impact.networks: [192.168.20.0/28]`
(VM1 y figure), relancer `ecouter`, rejouer l'injection SQL → « fort impact : 192.168.20.10 appartient à un
sous-réseau sensible, un humain valide le blocage ».

Les règles et leurs raisons sont dans `config/playbooks.yaml` (section `selection`) : elles se modifient sans
toucher au code, et le fichier est vérifié au démarrage.

---

## 7. Test 6 — Secours quand le LLM est absent ou lent

L'explication ne retarde jamais la réponse et n'est jamais vide.

| Cas | Comment le provoquer | `explanation_mode` attendu |
|---|---|---|
| LLM désactivé | `python3 -m cybertron ecouter --suivre --no-llm` | `fallback:désactivé` |
| Service arrêté | `sudo systemctl stop ollama` | `fallback:indisponible` (ou `fallback:délai`) |
| LLM trop lent | `llm.timeout_seconds: 0.5` dans `settings.yaml` | `fallback:délai` |
| Réponse inventée | contrôle anti-invention (chiffre ou IP absente des faits) | `fallback:rejetée` |

L'explication de secours garde tout le contexte : type d'attaque, horodatage, IP source, page visée,
paramètre suspect, danger, vecteur, règle ou score, action exécutée et décision. Les phrases par type
d'attaque se changent dans `settings.yaml`, section `explanations`.

---

## 8. Vérifications finales

```bash
python3 -m cybertron verify-audit     # chaîne SHA-256 du journal d'audit intacte
python3 -m cybertron actions          # blocages, essais à blanc, refus et annulations
python3 -m pytest -q                  # tests automatiques (parseurs, règles, matrice, secours, playbooks)
```

## 9. Dépannage

| Symptôme | Cause probable | Correction |
|---|---|---|
| Aucun événement web | `distant.log` sans lignes `apache-access:` | vérifier imfile sur VM3 (`Tag`) et le port 514 |
| Lignes rejetées dans l'état du connecteur | format Apache personnalisé | garder le format `combined` d'Apache |
| « Aucun modèle web » | pas d'apprentissage | étape 3 (`ecouter --collecter`, `train --depuis-reels`) |
| Trop d'alertes sur la navigation normale | apprentissage trop court | collecter plus longtemps, ré-entraîner |
| Blocage « échec ssh » | clé, compte ou sudoers | `ssh -i … cybertron@192.168.20.2 sudo -n nft list ruleset` |

## 10. Écart avec la charte (à présenter honnêtement)

La règle d'or de la charte prévoit des **actions simulées**. Le blocage réel sur VM3 est une extension
**désactivée par défaut** (`response.mode: simulated`), qui ne s'active que par configuration explicite,
dans le seul réseau du laboratoire, avec liste blanche, essai à blanc, annulation et audit. Le Product
Owner a validé son activation dans le laboratoire, avec une liste blanche stricte (VM2 `192.168.20.1` et
son IP d'administration).

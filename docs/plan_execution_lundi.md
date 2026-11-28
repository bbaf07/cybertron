# CyberTron — Plan d'exécution sur les 3 VM (lundi)

**Projet P2027-4 · Groupe G2.4** · Validé par le Product Owner : blocage réel autorisé dans le laboratoire,
avec liste blanche stricte (`192.168.20.1` = VM2 et l'IP d'administration du PO).

| Machine | Rôle | Adresse |
|---|---|---|
| VM1 | attaquant **et** visiteur légitime (collecte ML) | `<IP_VM1>`, à relever en phase 0 |
| VM2 | CyberTron, réception rsyslog, tableau de bord | `192.168.20.1` |
| VM3 | DVWA (Apache, natif ou Docker) | `192.168.20.2` |

Conventions : `<IP_ADMIN>` est l'IP d'administration du PO ; `~/projets/cybertron` est le dossier de
CyberTron sur VM2. Chaque phase se termine par un **contrôle** : on ne passe pas à la suivante tant qu'il
échoue. **Retour arrière à tout moment** : `sudo nft delete table inet cybertron` sur VM3 lève tous les
blocages ; les snapshots restaurent le reste.

---

## Phase 0 — Snapshots et relevé (10 min)

1. Snapshot des 3 VM (fait par le PO).
2. Sur chaque VM : `hostname; ip -4 -brief a`. Noter `<IP_VM1>`.
3. Depuis VM1 : `ping -c2 192.168.20.2 && curl -sI http://192.168.20.2/dvwa/login.php | head -1`.
4. **Contrôle** : `<IP_VM1>` est dans `192.168.20.0/24`. Sinon, ajouter son sous-réseau à `lab.networks`
   (phase 3) : CyberTron refuse de bloquer une adresse hors du laboratoire.
   `<IP_VM1>` ne doit **pas** être dans la liste blanche.

## Phase 1 — VM3 : DVWA natif ou Docker ?

```bash
systemctl is-active apache2 2>/dev/null; ls -l /var/log/apache2/access.log 2>/dev/null
command -v docker && sudo docker ps --format '{{.Names}}  {{.Image}}  {{.Ports}}'
sudo ss -ltnp | grep -E ':(80|8080)\b'
```

* **Natif** : `apache2` est `active`, `access.log` grandit quand on visite DVWA (`sudo tail -f /var/log/apache2/access.log`).
* **Docker** : un conteneur DVWA publie le port 80 ; il n'y a pas d'`access.log` sur l'hôte. Noter son nom (`<CONTENEUR>`).

### 1.a Envoi des journaux à VM2 (natif)

`/etc/rsyslog.d/60-cybertron.conf` :

```
module(load="imfile")
input(type="imfile" File="/var/log/apache2/access.log" Tag="apache-access:" Facility="local6" Severity="info")
local6.*                @@192.168.20.1:514
auth,authpriv.*         @@192.168.20.1:514
```

```bash
sudo systemctl restart rsyslog
```

### 1.b Envoi des journaux à VM2 (Docker)

D'abord, voir où le conteneur écrit son journal d'accès (visiter DVWA juste avant) :

```bash
sudo docker logs --tail 5 <CONTENEUR>                                   # lignes « GET /… HTTP/1.1" 200 » ?
sudo docker exec <CONTENEUR> tail -n 3 /var/log/apache2/access.log      # sinon, ici ?
```

Si les lignes sortent par `docker logs`, on les relaie par `logger`, qui les donne à rsyslog avec le même
tag. Si elles ne sont que dans le conteneur, remplacer dans le service ci-dessous `docker logs -f --since 0s
<CONTENEUR> 2>&1` par `docker exec <CONTENEUR> tail -n 0 -F /var/log/apache2/access.log`.
`/etc/systemd/system/cybertron-dvwa-logs.service` :

```ini
[Unit]
Description=Relais des journaux Apache de DVWA vers rsyslog (CyberTron)
After=docker.service
[Service]
ExecStart=/bin/sh -c 'docker logs -f --since 0s <CONTENEUR> 2>&1 | logger -t apache-access -p local6.info'
Restart=always
[Install]
WantedBy=multi-user.target
```

Garder `local6.*` et `auth,authpriv.*` vers `@@192.168.20.1:514` dans `/etc/rsyslog.d/60-cybertron.conf`
(sans le bloc imfile), puis :

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now cybertron-dvwa-logs && sudo systemctl restart rsyslog
```

Le blocage fonctionne dans les deux cas : la table `inet cybertron` filtre `input` (Apache natif) **et**
`forward` (trafic vers un conteneur).

### 1.c Pare-feu et compte de réponse sur VM3

```bash
command -v nft || sudo apt-get install -y nftables
sudo useradd -m -s /bin/bash cybertron 2>/dev/null || true
echo 'cybertron ALL=(root) NOPASSWD: /usr/sbin/nft, /usr/sbin/iptables' | sudo tee /etc/sudoers.d/cybertron
sudo chmod 440 /etc/sudoers.d/cybertron && sudo visudo -cf /etc/sudoers.d/cybertron
```

DVWA : sécurité **low** (*DVWA Security*), compte du labo noté pour le script de trafic.

## Phase 2 — VM2 : réception, code et clé SSH

### 2.a rsyslog

`/etc/rsyslog.d/10-cybertron.conf` :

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
sudo usermod -aG adm "$USER"          # lire distant.log sans sudo ; se reconnecter ensuite
```

**Contrôle** : visiter DVWA depuis VM1, puis `grep -c 'apache-access:' /var/log/cybertron/distant.log` est supérieur à 0.

### 2.b Code de CyberTron

Récupérer la branche `claude/amelioration-momo-7cec42` (après le push autorisé par Bryan), puis :

```bash
cd ~/projets/cybertron && git fetch && git checkout claude/amelioration-momo-7cec42
python3 -m pip install -r requirements.txt
python3 -m pytest -q                 # tout doit passer avant de toucher aux VM
python3 -m cybertron add-analyst <nom>   # compte analyste du tableau de bord
```

Si un ancien fichier de collecte existe, le mettre de côté (il ne doit contenir que du trafic normal) :
`mv data/reels_normaux.jsonl data/reels_normaux.ancien.jsonl 2>/dev/null || true`

### 2.c Clé SSH dédiée

```bash
ssh-keygen -t ed25519 -f ~/.ssh/cybertron_vm3 -N "" -C cybertron-vm2
ssh-copy-id -i ~/.ssh/cybertron_vm3.pub cybertron@192.168.20.2
ssh -i ~/.ssh/cybertron_vm3 -o BatchMode=yes cybertron@192.168.20.2 sudo -n nft list ruleset >/dev/null && echo "SSH + sudo OK"
```

Le tableau de bord exécute lui aussi des blocages (validation humaine, démo) : lancer `ecouter` **et**
`streamlit` sous ce même utilisateur, qui lit la clé.

## Phase 3 — `config/settings.yaml` sur VM2

Modifier ces sections (le reste du fichier ne change pas) :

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
  mode: simulated               # phase 5 : real
  dry_run: true
  sudo: true
  firewall: nftables
  timeout_seconds: 10
  target: {host: 192.168.20.2, user: cybertron, key_path: /home/<UTILISATEUR_VM2>/.ssh/cybertron_vm3, port: 22}
  whitelist:
    ips: [192.168.20.1, <IP_ADMIN>]
    users: [root]
decision:
  high_impact: {users: [admin, administrator, root], networks: []}
```

**Contrôle** : `python3 -m cybertron ecouter --duree 3 --suivre --depuis-fin` démarre sans erreur et affiche
« Réponses : simulées ». Une erreur de configuration arrête CyberTron avec un message clair.

## Phase 4 — Collecte du trafic normal et entraînement du ML (25 min)

> Le test « sans CyberTron » (attaques qui réussissent) peut être fait **avant** cette phase : grâce à
> `--depuis-fin`, ses lignes ne sont pas collectées comme du normal.

1. VM2 (aucune détection, aucune action) :
   ```bash
   python3 -m cybertron ecouter --collecter --suivre --duree 900 --depuis-fin
   ```
2. VM1, en même temps (copier `scripts/trafic_normal_dvwa.sh` du dépôt) :
   ```bash
   DUREE=900 DVWA_USER=admin DVWA_PASS='<mot de passe DVWA du labo>' bash trafic_normal_dvwa.sh
   ```
   Le PO peut aussi naviguer à la main depuis `<IP_ADMIN>`. **Aucune attaque pendant ces 15 minutes.**
3. VM2 :
   ```bash
   wc -l data/reels_normaux.jsonl                    # plusieurs centaines de lignes « http »
   python3 -m cybertron train --depuis-reels          # « premier modèle » ou « promu : … »
   python3 -m cybertron score /var/log/cybertron/distant.log | tail
   ```
4. **Contrôle** : `score` (sans `--toutes`) n'affiche que peu de lignes (quelques pour cent au plus),
   toutes sous 90/100. S'il y en a trop, refaire une collecte plus longue et ré-entraîner.
   Si `train` répond « Journée de validation absente » (un ancien modèle existe) : `python3 -m cybertron simulate`, puis relancer `train --depuis-reels`.

## Phase 5 — Essai à blanc (`dry_run: true`)

1. `settings.yaml` : `response.mode: real`, `dry_run: true`.
2. VM2, deux terminaux :
   ```bash
   python3 -m cybertron ecouter --suivre --depuis-fin
   streamlit run dashboard/app.py --server.address 192.168.20.1 --server.port 8501
   ```
   Tableau de bord ouvert depuis `<IP_ADMIN>` : `http://192.168.20.1:8501`. « Suivre les nouvelles alertes » est activé tout seul.
3. VM1 — injection SQL :
   ```bash
   curl -s -b "PHPSESSID=<cookie>; security=low" "http://192.168.20.2/dvwa/vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271&Submit=Submit" | grep -c 'First name'
   ```
4. **Contrôle** : la console montre `sql_injection … PB-WEB-BLOCK … essai à blanc` et
   « décision automatique : signature certaine… ». `python3 -m cybertron actions --details` montre la commande
   `ssh … sudo -n nft … add element inet cybertron bloques4 { <IP_VM1> }` avec le statut `dry_run`. VM1 atteint encore DVWA.
5. Annuler l'essai : `python3 -m cybertron annuler ACT-… --operateur <nom>`.

## Phase 6 — Blocage réel (`dry_run: false`) et déblocage

`settings.yaml` : `dry_run: false`, puis relancer `ecouter` et `streamlit`. Pour chaque attaque :
**attaque → contrôle du blocage → déblocage → contrôle de l'accès**.

| # | Attaque depuis VM1 | Attendu dans CyberTron |
|---|---|---|
| 1 | injection SQL (commande de la phase 5) | `R-WEB-SQLI`, Critique, blocage automatique |
| 2 | `curl -s -b … "http://192.168.20.2/dvwa/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E"` | `R-WEB-XSS`, blocage automatique |
| 3 | `hydra -l admin -P mots.txt 192.168.20.2 http-get-form "/dvwa/vulnerabilities/brute/:username=^USER^&password=^PASS^&Login=Login:incorrect:H=Cookie: PHPSESSID=<cookie>; security=low"` | `R-WEB-BF`, blocage avant la fin de hydra |
| 4 | `gobuster dir -u http://192.168.20.2/dvwa/ -w /usr/share/wordlists/dirb/common.txt -q` | `web_anomaly`, risque ≥ 90, blocage automatique |
| 5 | `curl -s -b … "http://192.168.20.2/dvwa/vulnerabilities/fi/?page=../../../../../../etc/passwd"` | `web_anomaly`, blocage automatique |
| 6 | `curl -s -b … "http://192.168.20.2/dvwa/vulnerabilities/fi/?page=....//....//etc/hosts%2500"` | `web_anomaly` **en attente** : valider dans l'onglet Enquête → blocage |
| 7 | injection SQL depuis `<IP_ADMIN>` | incident créé, blocage **refusé** (liste blanche) |

Contrôle du blocage :

```bash
# VM3
sudo nft list set inet cybertron bloques4          # contient <IP_VM1>
# VM1
curl -m 5 -sI http://192.168.20.2/dvwa/login.php || echo "BLOQUÉ"
```

Déblocage (console ou bouton « Annuler l'action » du tableau de bord), puis contrôle de l'accès :

```bash
# VM2
python3 -m cybertron actions
python3 -m cybertron annuler ACT-XXXXXXXX --operateur <nom>
# VM1
curl -m 5 -sI http://192.168.20.2/dvwa/login.php | head -1      # HTTP/1.1 200
```

Remarques :
- Un incident regroupe les détections d'une même IP et d'un même type pendant 10 minutes
  (`incidents.cooldown_seconds`). Pour rejouer la même attaque comme un nouvel incident, attendre ou baisser ce réglage.
- Les résultats des attaques 4 à 6 dépendent du trafic appris : les relever et ajuster si besoin
  `ml.risk_scale.http` ou le seuil `min_confidence: 0.9` dans `config/playbooks.yaml`.

## Phase 7 — Secours du LLM

```bash
python3 -m cybertron ecouter --suivre --depuis-fin --no-llm    # explanation_mode : fallback:désactivé
sudo systemctl stop ollama                                     # sans --no-llm : fallback:indisponible ou délai
```

Rejouer une attaque (débloquer avant) : l'explication reste complète (IP, page, horodatage, danger, action, décision).

## Phase 8 — Démo depuis le tableau de bord, clôture

1. Panneau « Démo DVWA » (analyste connecté) → « Démo complète » : SQLi, XSS, force brute et LFI rejoués,
   incidents ouverts, blocage réel si `mode: real`. Débloquer ensuite.
2. Clôture :
   ```bash
   python3 -m cybertron verify-audit
   python3 -m cybertron actions                     # aucune action « exécutée » restante
   ssh -i ~/.ssh/cybertron_vm3 cybertron@192.168.20.2 sudo -n nft list set inet cybertron bloques4
   ```
3. Repasser `dry_run: true` (ou `mode: simulated`) en dehors des démonstrations. Snapshot « prêt pour le jury ».

## Résultats à noter pendant la journée

| Mesure | Valeur relevée |
|---|---|
| Requêtes normales collectées / faux positifs `score` | |
| Risque relevé : scan / LFI / charge atypique | |
| Délai attaque → blocage (console, `latency_ms`) | |
| Blocage et déblocage vérifiés (oui/non, par attaque) | |

#!/usr/bin/env bash
# CyberTron (G2.4) - trafic web LÉGITIME vers DVWA, pour la phase de collecte du modèle ML.
#
# À lancer sur VM1 pendant que VM2 exécute :
#   python3 -m cybertron ecouter --collecter --suivre --duree 900 --depuis-fin
#
# Ce script n'envoie AUCUNE attaque : connexion normale (jeton CSRF de DVWA), visite des pages, ressources
# statiques et valeurs ordinaires dans les modules (id 1 à 5, prénoms, file1.php…), avec des pauses de
# lecture comme un vrai visiteur. Le modèle apprendra cette navigation comme « la norme ».
#
# Variables : CIBLE (défaut http://192.168.20.2/dvwa), DVWA_USER / DVWA_PASS (compte DVWA du labo,
# défaut admin / password), DUREE en secondes (défaut 900).
set -euo pipefail

CIBLE="${CIBLE:-http://192.168.20.2/dvwa}"
U="${DVWA_USER:-admin}"
P="${DVWA_PASS:-password}"
DUREE="${DUREE:-900}"
JAR="$(mktemp)"
trap 'rm -f "$JAR"' EXIT
UA="Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
REQ=0

get() {   # get <chemin> : une page et 1 à 3 ressources statiques, comme un navigateur
  curl -s -o /dev/null -A "$UA" -b "$JAR" -c "$JAR" "$CIBLE/$1" || true
  REQ=$((REQ + 1))
  for r in $(printf '%s\n' dvwa/css/main.css dvwa/js/dvwaPage.js dvwa/images/logo.png favicon.ico | shuf -n "$((RANDOM % 3 + 1))"); do
    curl -s -o /dev/null -A "$UA" -b "$JAR" -c "$JAR" "$CIBLE/$r" || true
    REQ=$((REQ + 1))
  done
}

pause() { sleep "$((RANDOM % 14 + 3))"; }   # 3 à 16 s de lecture

login() {
  local token
  token="$(curl -s -A "$UA" -b "$JAR" -c "$JAR" "$CIBLE/login.php" | grep -oP "user_token' value='\K[0-9a-f]+" || true)"
  curl -s -o /dev/null -A "$UA" -b "$JAR" -c "$JAR" \
       --data-urlencode "username=$U" --data-urlencode "password=$P" \
       --data-urlencode "Login=Login" --data-urlencode "user_token=$token" "$CIBLE/login.php"
  REQ=$((REQ + 2))
}

PRENOMS=(alice bob charlie Marie jean+pierre Lucie Karim test)
PAGES=(index.php instructions.php about.php security.php vulnerabilities/exec/ vulnerabilities/brute/)
fin=$((SECONDS + DUREE))
echo "Trafic légitime vers $CIBLE pendant $DUREE s (aucune attaque)…"
while [ "$SECONDS" -lt "$fin" ]; do
  login; pause
  for _ in $(seq "$((RANDOM % 8 + 4))"); do
    [ "$SECONDS" -ge "$fin" ] && break
    case "$((RANDOM % 5))" in
      0) get "vulnerabilities/sqli/?id=$((RANDOM % 5 + 1))&Submit=Submit" ;;
      1) get "vulnerabilities/xss_r/?name=${PRENOMS[RANDOM % ${#PRENOMS[@]}]}" ;;
      2) get "vulnerabilities/fi/?page=file$((RANDOM % 3 + 1)).php" ;;
      *) get "${PAGES[RANDOM % ${#PAGES[@]}]}" ;;
    esac
    pause
  done
  get "logout.php"; sleep "$((RANDOM % 30 + 10))"
done
echo "Terminé : $REQ requêtes légitimes envoyées."

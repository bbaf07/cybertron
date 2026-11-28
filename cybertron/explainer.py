"""Module 3 : moteur d'explicabilité (LLM local Ollama + modèles de phrases de secours, §5.3).

Règles appliquées :
  * Entrée : un objet JSON avec la règle ou le score déclencheur, les variables clés et leur
    valeur normale, et le playbook retenu.
  * Consigne : français, trois phrases au plus, uniquement les faits fournis, température 0,2.
  * Contrôle anti-invention : les nombres, adresses IP et noms d'utilisateur cités dans la
    réponse doivent figurer dans l'entrée ; sinon la réponse est rejetée.
  * Secours : indisponibilité, délai > 3 s ou réponse rejetée -> modèles de phrases.

Le LLM explique mais ne décide jamais : il reçoit une décision déjà prise par l'agent.
"""

from __future__ import annotations

import json
import re
import threading
import time

import requests

from .features import FEATURE_LABELS

ATTACK_LABELS = {"brute_force": "force brute", "privilege_abuse": "abus de privilèges",
                 "abnormal_traffic": "trafic anormal", "sql_injection": "injection SQL",
                 "xss_reflected": "XSS réfléchi", "web_anomaly": "anomalie web (attaque inconnue)"}

_NUM = re.compile(r"(?<![\w.])\d+(?:[.,]\d+)?(?![\w])")
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SENTENCE = re.compile(r"(?<=[.!?])\s+")


def _norm_number(text: str) -> str:
    value = float(text.replace(",", "."))
    return str(int(value)) if value == int(value) else f"{value:g}"


# Phrases de secours par défaut (remplaçables dans settings.yaml, section « explanations »). Pas de chiffres :
# un chiffre absent de l'incident passerait pour une donnée inventée.
DEFAULT_TEXTS = {
    "sql_injection": {
        "danger": "une injection SQL détourne la requête envoyée à la base de données ; l'attaquant peut lire "
                  "les comptes et mots de passe, modifier ou effacer des données",
        "vecteur": "le paramètre de la page {endpoint}, transmis sans contrôle à la base de données"},
    "xss_reflected": {
        "danger": "un XSS réfléchi fait exécuter du JavaScript dans le navigateur de la victime ; il sert à voler "
                  "le cookie de session et à agir à sa place",
        "vecteur": "le paramètre de la page {endpoint}, renvoyé tel quel dans la page HTML"},
    "brute_force": {
        "danger": "une force brute essaie des mots de passe à la chaîne jusqu'à trouver le bon ; un compte trouvé "
                  "donne un accès complet à l'application",
        "vecteur": "le service d'authentification {endpoint}"},
    "web_anomaly": {
        "danger": "le comportement web s'écarte fortement de la navigation normale apprise par le modèle ; c'est "
                  "souvent une attaque inconnue des signatures (scan de répertoires, inclusion de fichier, charge "
                  "atypique)",
        "vecteur": "la page {endpoint}"},
    "privilege_abuse": {
        "danger": "un abus de privilèges donne à un compte des droits d'administration qu'il ne devrait pas avoir",
        "vecteur": "les commandes à privilèges (sudo, su, groupes d'administration)"},
    "abnormal_traffic": {
        "danger": "un trafic anormal peut signaler une exfiltration de données ou un balayage du réseau",
        "vecteur": "les connexions réseau de la machine"},
    "default": {
        "danger": "le comportement observé sort de la normale du laboratoire",
        "vecteur": "{endpoint}"},
}


class _Ctx(dict):
    def __missing__(self, key):
        return "" if key == "endpoint" else "?"


def _when(ts: str | None) -> str:
    """2026-11-28T09:00:40.000Z -> « le 2026-11-28 à 09:00:40 UTC »."""
    if not ts or "T" not in str(ts):
        return ""
    day, rest = str(ts).split("T", 1)
    return f" le {day} à {rest[:8]} UTC"


def build_payload(incident: dict, detection, playbook_name: str, action: str) -> dict:
    """Objet JSON transmis au LLM : uniquement des faits issus de la détection."""
    variables = []
    for name, v in detection.key_vars.items():
        if name in ("user", "endpoint", "payload"):
            continue
        variables.append({"variable": FEATURE_LABELS.get(name, name), "valeur": v["value"],
                          "valeur_normale": v.get("normal")})
    if detection.source == "signature":
        trigger = f"règle de signature {detection.trigger}"
    else:
        trigger = f"score d'anomalie {detection.score} sous le seuil {detection.threshold} ({detection.trigger})"
    # Les variables qui s'écartent de la normale d'abord : ce sont elles qui expliquent la décision
    variables.sort(key=lambda v: v["valeur_normale"] is not None and str(v["valeur"]) == str(v["valeur_normale"]))
    payload = {
        "type_attaque": ATTACK_LABELS.get(detection.attack_type, detection.attack_type),
        "entite": incident["entity"],
        "declencheur": trigger,
        "confiance": round(detection.confidence, 2),
        "variables": variables,
        "playbook": playbook_name,
        "action": action,
    }
    user = detection.key_vars.get("user", {}).get("value")
    if user:
        payload["compte_vise"] = user
    # Contexte pour une explication concrète : quand, quelle page, quel paramètre, pourquoi cette décision
    payload["categorie"] = detection.attack_type
    if incident.get("first_event_ts"):
        payload["horodatage"] = incident["first_event_ts"]
    for key, name in (("endpoint", "endpoint"), ("payload", "parametre")):
        value = (detection.key_vars.get(key) or {}).get("value")
        if value:
            payload[name] = value
    if incident.get("decision_mode"):
        payload["decision"] = f"{incident['decision_mode']} ({incident.get('decision_reason') or ''})"
    return payload


class Explainer:
    def __init__(self, cfg: dict, known_users: set[str] | None = None):
        llm = cfg.get("llm", {})
        self.enabled = bool(llm.get("enabled", True))
        self.url = llm.get("url", "http://127.0.0.1:11434").rstrip("/")
        self.model = llm.get("model", "llama3.2:3b")
        self.temperature = float(llm.get("temperature", 0.2))
        self.timeout = float(llm.get("timeout_seconds", 3))
        self.max_sentences = int(llm.get("max_sentences", 3))
        self.known_users = known_users if known_users is not None else set()
        self.texts = cfg.get("explanations") or {}
        self._down_until = 0.0  # évite de réessayer en boucle un LLM injoignable
        self._busy = threading.Lock()  # une seule génération à la fois : pas de file d'attente chez Ollama

    # ----------------------------------------------------------------- API
    def explain(self, payload: dict, budget_seconds: float | None = None) -> tuple[str, str, dict]:
        """Retourne (texte, mode, métadonnées). ``mode`` vaut ``llm`` ou ``fallback:<raison>``.

        Jamais d'exception ni de texte vide : toute erreur imprévue donne les phrases de secours."""
        try:
            text, mode, meta = self._explain(payload, budget_seconds)
        except Exception as exc:  # noqa: BLE001 - l'explication ne doit jamais arrêter l'agent
            return self.fallback(payload), "fallback:erreur", {"model": self.model, "error": type(exc).__name__}
        if not (text or "").strip():
            return self.fallback(payload), "fallback:rejetée", meta
        return text, mode, meta

    def _explain(self, payload: dict, budget_seconds: float | None) -> tuple[str, str, dict]:
        meta: dict = {"model": self.model, "temperature": self.temperature}
        timeout = self.timeout if budget_seconds is None else max(0.0, min(self.timeout, budget_seconds))
        if not self.enabled:
            return self.fallback(payload), "fallback:désactivé", meta
        if time.monotonic() < self._down_until:
            return self.fallback(payload), "fallback:indisponible", meta
        if timeout <= 0.05:
            return self.fallback(payload), "fallback:délai", meta

        if not self._busy.acquire(blocking=False):
            # La génération précédente n'est pas finie : on n'empile pas les requêtes chez Ollama
            return self.fallback(payload), "fallback:occupé", meta
        prompt = self.prompt(payload)
        meta["prompt"] = prompt
        start = time.monotonic()
        box: dict = {}
        worker = threading.Thread(target=self._generate, args=(prompt, box), daemon=True, name="cybertron-llm")
        worker.start()
        worker.join(timeout)
        if worker.is_alive():
            # Budget épuisé : on répond tout de suite avec les modèles de phrases. La génération n'est pas
            # interrompue (couper la connexion fait décharger le modèle par Ollama, puis recharger en ~10 s) ;
            # elle se termine en arrière-plan et libère le verrou.
            meta["latency_s"] = round(time.monotonic() - start, 3)
            return self.fallback(payload), "fallback:délai", meta
        exc = box.get("error")
        if exc is not None:
            if isinstance(exc, requests.Timeout):
                meta["latency_s"] = round(time.monotonic() - start, 3)
                return self.fallback(payload), "fallback:délai", meta
            self._down_until = time.monotonic() + 30
            meta["error"] = type(exc).__name__
            return self.fallback(payload), "fallback:indisponible", meta
        text = box.get("text", "")

        meta["latency_s"] = round(time.monotonic() - start, 3)
        meta["llm_response"] = text
        text = self._limit_sentences(text)
        ok, reason = self.validate(text, payload)
        if not ok:
            meta["rejection"] = reason
            return self.fallback(payload), "fallback:rejetée", meta
        return text, "llm", meta

    def _generate(self, prompt: str, box: dict) -> None:
        """Appel au LLM, exécuté dans un fil séparé ; libère le verrou une fois la réponse reçue."""
        try:
            resp = requests.post(f"{self.url}/api/generate", timeout=(0.5, 60), json={
                "model": self.model, "prompt": prompt, "stream": False, "keep_alive": "30m",
                "options": {"temperature": self.temperature, "num_predict": 160},
            })
            resp.raise_for_status()
            box["text"] = (resp.json().get("response") or "").strip()
        except (requests.RequestException, ValueError) as exc:
            box["error"] = exc
        finally:
            self._busy.release()

    def prompt(self, payload: dict) -> str:
        # Le petit modèle local a tendance aux généralités : on lui dit quels faits citer. Aucun chiffre
        # dans les consignes (il les recopie, et le contrôle anti-invention rejette alors la réponse).
        return (
            "Tu es le module d'explication de CyberTron, un outil de cybersécurité de laboratoire. "
            "La décision ci-dessous a déjà été prise par l'agent ; tu dois seulement l'expliquer à un analyste. "
            "Rédige en français, en trois phrases au plus, sans titre, sans liste et sans phrase d'introduction. "
            "Utilise uniquement les faits du JSON : n'invente aucun nombre, aucune adresse IP, aucun nom "
            "d'utilisateur. Cite l'entité, les valeurs observées les plus anormales avec leur valeur normale, "
            "le déclencheur, puis la réponse choisie. Aucune généralité sur les attaques, aucune supposition.\n"
            f"JSON : {json.dumps(payload, ensure_ascii=False)}"
        )

    # ------------------------------------------------------- anti-invention
    def validate(self, text: str, payload: dict) -> tuple[bool, str]:
        if not text:
            return False, "réponse vide"
        source = json.dumps(payload, ensure_ascii=False)
        allowed_ips = set(_IP.findall(source))
        for ip in _IP.findall(text):
            if ip not in allowed_ips:
                return False, f"adresse IP inventée : {ip}"
        text_wo_ips = _IP.sub(" ", text)
        allowed_numbers = {_norm_number(n) for n in _NUM.findall(_IP.sub(" ", source))}
        for number in _NUM.findall(text_wo_ips):
            if _norm_number(number) not in allowed_numbers:
                return False, f"nombre inventé : {number}"
        words = set(re.findall(r"[a-z0-9_]+", text.lower()))
        allowed_words = set(re.findall(r"[a-z0-9_]+", source.lower()))
        for user in self.known_users:
            if user in words and user not in allowed_words:
                return False, f"utilisateur inventé : {user}"
        return True, "ok"

    def _limit_sentences(self, text: str) -> str:
        sentences = [s for s in _SENTENCE.split(text.replace("\n", " ").strip()) if s]
        return " ".join(sentences[: self.max_sentences])

    # -------------------------------------------------------------- secours
    def fallback(self, p: dict) -> str:
        """Modèles de phrases pédagogiques par type d'attaque, enrichis du contexte (aucune donnée inventée :
        tout vient de l'entrée). Un modèle mal écrit dans la configuration n'empêche jamais l'explication."""
        try:
            return self._compose(p)
        except Exception:  # noqa: BLE001
            return (f"Incident {p.get('type_attaque', 'de sécurité')} détecté depuis {p.get('entite', '?')} ; "
                    f"action : {p.get('action', 'aucune')}.")

    def _texts(self, category: str) -> dict:
        base = DEFAULT_TEXTS.get(category) or DEFAULT_TEXTS["default"]
        custom = self.texts.get(category) or (self.texts.get("default") if category not in DEFAULT_TEXTS else None)
        return {**base, **(custom or {})}

    def _compose(self, p: dict) -> str:
        variables = p.get("variables", [])
        facts = ", ".join(
            f"{v['variable']} = {v['valeur']}" + (f" (normal : {v['valeur_normale']})" if v.get("valeur_normale") is not None else "")
            for v in variables[:3]
        )
        ctx = _Ctx({k: v for k, v in (("endpoint", p.get("endpoint")), ("entite", p.get("entite")),
                                       ("parametre", p.get("parametre")), ("compte", p.get("compte_vise"))) if v})
        t = self._texts(p.get("categorie", ""))
        danger = str(t.get("danger") or "").format_map(ctx).strip().rstrip(".")
        vecteur = str(t.get("vecteur") or "").format_map(ctx).strip().rstrip(".")
        target = f" sur le compte {p['compte_vise']}" if p.get("compte_vise") else ""
        param = f" (paramètre suspect : {p['parametre']})" if p.get("parametre") else ""
        s1 = f"Incident « {p['type_attaque']} » détecté{_when(p.get('horodatage'))}, source {p['entite']}{target}" \
             + (f" : {danger}." if danger else ".")
        parts = [f"vecteur visé : {vecteur}{param}"] if vecteur else []
        parts.append(f"déclencheur : {p['declencheur']}")
        if facts:
            parts.append(f"valeurs observées : {facts}")
        s2 = " ; ".join(parts)
        s2 = s2[0].upper() + s2[1:] + "."
        s3 = f"Action exécutée : {p['action']} (playbook {p['playbook']})" \
             + (f", décision {p['decision']}" if p.get("decision") else "") + "."
        return " ".join([s1, s2, s3])

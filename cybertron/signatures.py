"""Module 1 : détection par signatures (règles déterministes, doc. technique §5.1).

Les seuils viennent de ``config/settings.yaml`` (section ``signatures``). Les signatures coexistent
avec le One-Class SVM : elles reconnaissent les attaques connues avec une explication simple, le ML
garde la détection de ce qu'aucune règle ne décrit.

| Règle   | Attaque            | Condition                                                         |
|---------|--------------------|-------------------------------------------------------------------|
| R-BF-01 | force brute        | au moins N échecs de connexion en 60 s depuis une même IP          |
| R-BF-02 | force brute        | un succès après au moins N échecs en 5 min                         |
| R-PA-01 | abus de privilèges | commande root hors heures ouvrées, compte non autorisé             |
| R-PA-02 | abus de privilèges | ajout à un groupe admin, compte UID 0, sudoers (motifs réglables)   |
| R-PA-03 | abus de privilèges | au moins N commandes à privilèges refusées en 1 h                   |
| R-TR-01 | trafic anormal     | volume sortant vers l'extérieur ≥ seuil en 1 min                    |
| R-TR-02 | trafic anormal     | au moins N ports de destination distincts en 60 s (balayage)        |
| R-WEB-SQLI | injection SQL   | syntaxe SQL complète dans un paramètre décodé (tautologie, UNION…)  |
| R-WEB-XSS  | XSS réfléchi    | balise ou gestionnaire d'événement HTML dans un paramètre décodé    |
| R-WEB-BF   | force brute web | au moins N tentatives sur la page de connexion en 60 s, même IP     |

Faux positifs web : les motifs ne portent que sur les paramètres (pas sur le chemin) et exigent une
structure complète. Une apostrophe seule (« O'Brien »), le mot « select » ou un « < » isolé ne suffisent pas.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Motifs par défaut (remplaçables par « patterns » dans settings.yaml), appliqués en minuscules
SQLI_PATTERNS = [
    r"'\s*(or|and|\|\||&&)\s+'?[\w]*'?\s*(=|<|>|like\b)\s*'?\w",   # ' or 1=1, ' or 'a'='a
    r"\b(or|and)\s+\d+\s*=\s*\d+",                                  # 1 or 1=1
    r"\bunion\b(\s+all|\s+distinct)?\s+select\b",
    r"\bselect\b[\s\w*,@().`]+\bfrom\b\s*[\w.`(]",
    r"'\s*(--|#|/\*)",                                              # admin'--
    r"'\s*;\s*(drop|delete|insert|update|select|shutdown)\b",
    r"\b(sleep|benchmark|pg_sleep|extractvalue|updatexml)\s*\(",
    r"\bwaitfor\s+delay\b",
    r"\binformation_schema\b|@@version|\bload_file\s*\(|\binto\s+(out|dump)file\b",
]
XSS_PATTERNS = [
    r"<\s*/?\s*script\b",
    r"<[^>]*\bon[a-z]{3,20}\s*=",                                   # <img src=x onerror=…>, <svg onload=…>
    r"<\s*(iframe|object|embed|svg|img|body|details|video|audio|marquee)\b[^>]*>",
    r"\bjavascript\s*:",
    r"\bdocument\s*\.\s*(cookie|location|domain)\b",
]
LFI_PATTERNS = [
    r"\.\./",                              # traversee de repertoire ../
    r"\.\.(%2f|%5c)",                      # ../ encode
    r"/etc/(passwd|shadow|hosts)\b",        # fichiers systeme sensibles
    r"\betc/passwd\b",
    r"\b(boot\.ini|win\.ini)\b",
    r"\bphp://(filter|input)\b",           # wrappers PHP
    r"\bdata://",
]
DEFAULT_LOGIN_ATTEMPTS = 10


@dataclass
class Detection:
    """Résultat d'un détecteur (signature ou ML) pour un événement."""

    source: str                 # "signature" ou "ml"
    attack_type: str            # brute_force | privilege_abuse | abnormal_traffic
    confidence: float           # 0 à 1
    trigger: str                # identifiant de règle ou nom de l'algorithme ML
    key_vars: dict = field(default_factory=dict)   # variable -> {"value": ..., "normal": ...}
    score: float | None = None  # score d'anomalie (ML)
    threshold: float | None = None


LEVEL_RANK = {"user": 1, "admin": 2, "root": 3}


class SignatureEngine:
    def __init__(self, cfg: dict):
        rules = cfg.get("signatures", {})
        self.bf01 = rules.get("R-BF-01", {})
        self.bf02 = rules.get("R-BF-02", {})
        self.pa01 = rules.get("R-PA-01", {})
        self.pa02 = rules.get("R-PA-02", {})
        self.pa03 = rules.get("R-PA-03", {})
        self.tr01 = rules.get("R-TR-01", {})
        self.tr02 = rules.get("R-TR-02", {})
        self.pa02_patterns = [re.compile(p, re.IGNORECASE) for p in self.pa02.get("patterns", [])]
        self.pa01_allowed = {str(u).lower() for u in self.pa01.get("authorized_off_hours_accounts", [])}
        self.sqli = rules.get("R-WEB-SQLI", {"enabled": True})
        self.xss = rules.get("R-WEB-XSS", {"enabled": True})
        self.wbf = rules.get("R-WEB-BF", {"enabled": True})
        self.sqli_patterns = [re.compile(p, re.IGNORECASE) for p in self.sqli.get("patterns") or SQLI_PATTERNS]
        self.xss_patterns = [re.compile(p, re.IGNORECASE) for p in self.xss.get("patterns") or XSS_PATTERNS]
        self.lfi = rules.get("R-WEB-LFI", {"enabled": True})
        self.lfi_patterns = [re.compile(p, re.IGNORECASE) for p in self.lfi.get("patterns") or LFI_PATTERNS]

    @staticmethod
    def _on(rule: dict) -> bool:
        return bool(rule) and rule.get("enabled", True)

    def evaluate(self, kind: str, features: dict) -> list[Detection]:
        if kind == "auth":
            return self._auth(features)
        if kind == "privilege":
            return self._privilege(features)
        if kind == "network":
            return self._network(features)
        if kind == "http":
            return self._web(features)
        return []

    # -------------------------------------------------------------------- web
    @staticmethod
    def _values(query: str) -> list[str]:
        """Valeurs des paramètres (le nom du paramètre n'est jamais une charge utile)."""
        out = []
        for part in re.split(r"[&;]", query or ""):
            name, sep, value = part.partition("=")
            out.append(value if sep else name)
        return [v for v in out if v]

    def _web(self, f: dict) -> list[Detection]:
        found: list[Detection] = []
        values = self._values(f.get("query", ""))
        endpoint = f.get("endpoint", "")
        for rule, attack, patterns, conf, cfg_rule in (("R-WEB-SQLI", "sql_injection", self.sqli_patterns, 0.97, self.sqli),
                                             ("R-WEB-XSS", "xss_reflected", self.xss_patterns, 0.95, self.xss),
                                             ("R-WEB-LFI", "file_inclusion", self.lfi_patterns, 0.96, self.lfi)):
            if not self._on(cfg_rule):
                continue
            hit = next(((v, p) for v in values for p in patterns if p.search(v)), None)
            if hit:
                found.append(Detection(
                    source="signature", attack_type=attack, trigger=rule, confidence=conf,
                    key_vars={"endpoint": {"value": endpoint, "normal": None},
                              "payload": {"value": hit[0][:160], "normal": None},
                              "special_chars": {"value": f["special_chars"], "normal": None}}))
        limit = int(self.wbf.get("attempts_60s", DEFAULT_LOGIN_ATTEMPTS))
        n = f.get("login_attempts_60s", 0)
        if self._on(self.wbf) and n >= limit and n and f.get("endpoint") is not None:
            user = re.search(r"(?:^|&)(?:username|user|login)=([^&]*)", f.get("query", ""), re.IGNORECASE)
            kv = {"login_attempts_60s": {"value": n, "normal": f"< {limit}"},
                  "endpoint": {"value": endpoint, "normal": None}}
            if user and user.group(1):
                kv["user"] = {"value": user.group(1)[:64], "normal": None}
            found.append(Detection(source="signature", attack_type="brute_force", trigger="R-WEB-BF",
                                   confidence=min(0.99, 0.9 + 0.01 * (n - limit)), key_vars=kv))
        found.sort(key=lambda d: -d.confidence)
        return found

    # ------------------------------------------------------------- connexions
    def _auth(self, features: dict) -> list[Detection]:
        found: list[Detection] = []
        limit = int(self.bf01.get("failed_logins_60s", 5))
        if self.bf01.get("enabled", True) and features["status"] == "failure" \
                and features["failed_logins_60s"] >= limit:
            found.append(Detection(
                source="signature", attack_type="brute_force", trigger="R-BF-01",
                confidence=min(0.99, 0.85 + 0.02 * (features["failed_logins_60s"] - limit)),
                key_vars={"failed_logins_60s": {"value": features["failed_logins_60s"], "normal": f"< {limit}"},
                          "user": {"value": features["user"], "normal": None}},
            ))
        minimum = int(self.bf02.get("min_failures_before_success", 3))
        if self.bf02.get("enabled", True) and features["status"] == "success" \
                and features["failures_before_success"] >= minimum:
            found.append(Detection(
                source="signature", attack_type="brute_force", trigger="R-BF-02", confidence=0.97,
                key_vars={"failures_5min": {"value": features["failures_before_success"], "normal": f"< {minimum}"},
                          "success_after_fail": {"value": 1, "normal": 0},
                          "user": {"value": features["user"], "normal": None}},
            ))
        return found

    # ------------------------------------------------------------- privilèges
    def _privilege(self, f: dict) -> list[Detection]:
        found: list[Detection] = []
        user = str(f["entity"])
        if self._on(self.pa02) and any(p.search(f.get("command") or "") for p in self.pa02_patterns):
            found.append(Detection(
                source="signature", attack_type="privilege_abuse", trigger="R-PA-02", confidence=0.95,
                key_vars={"command": {"value": f.get("command"), "normal": None},
                          "required_level": {"value": f["required_level"], "normal": None}}))
        level = LEVEL_RANK.get(str(self.pa01.get("required_level", "root")), 3)
        if self._on(self.pa01) and f["off_hours_privilege"] and f["required_level"] >= level \
                and user.lower() not in self.pa01_allowed:
            found.append(Detection(
                source="signature", attack_type="privilege_abuse", trigger="R-PA-01", confidence=0.85,
                key_vars={"off_hours_privilege": {"value": 1, "normal": 0},
                          "required_level": {"value": f["required_level"], "normal": None},
                          "authorized_off_hours": {"value": "non", "normal": None}}))
        limit = int(self.pa03.get("denied_cmds_per_hour", 3))
        if self._on(self.pa03) and not f.get("granted", True) and f.get("denied_cmds_per_hour", 0) >= limit:
            found.append(Detection(
                source="signature", attack_type="privilege_abuse", trigger="R-PA-03",
                confidence=min(0.97, 0.85 + 0.03 * (f["denied_cmds_per_hour"] - limit)),
                key_vars={"denied_cmds_per_hour": {"value": f["denied_cmds_per_hour"], "normal": f"< {limit}"},
                          "priv_cmds_per_hour": {"value": f["priv_cmds_per_hour"], "normal": None}}))
        found.sort(key=lambda d: -d.confidence)
        return found

    # ----------------------------------------------------------------- réseau
    def _network(self, f: dict) -> list[Detection]:
        found: list[Detection] = []
        limit = int(self.tr01.get("bytes_out_per_min", 10_000_000))
        if self._on(self.tr01) and f["dst_is_external"] and f["bytes_out_per_min"] >= limit:
            found.append(Detection(
                source="signature", attack_type="abnormal_traffic", trigger="R-TR-01",
                confidence=min(0.97, 0.85 + 0.03 * (f["bytes_out_per_min"] / limit - 1)),
                key_vars={"bytes_out_per_min": {"value": f["bytes_out_per_min"], "normal": f"< {limit}"},
                          "dst_is_external": {"value": 1, "normal": None}}))
        ports = int(self.tr02.get("distinct_dst_ports_60s", 20))
        if self._on(self.tr02) and f["distinct_dst_ports_60s"] >= ports:
            found.append(Detection(
                source="signature", attack_type="abnormal_traffic", trigger="R-TR-02",
                confidence=min(0.97, 0.85 + 0.002 * (f["distinct_dst_ports_60s"] - ports)),
                key_vars={"distinct_dst_ports_60s": {"value": f["distinct_dst_ports_60s"], "normal": f"< {ports}"},
                          "requests_per_min": {"value": f["requests_per_min"], "normal": None}}))
        found.sort(key=lambda d: -d.confidence)
        return found

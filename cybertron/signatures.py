"""Module 1 : détection par signatures (règles déterministes, doc. technique §5.1).

Les seuils viennent de ``config/settings.yaml`` (section ``signatures``).
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Detection:
    """Résultat d'un détecteur (signature ou ML) pour un événement."""

    source: str                 # "signature" ou "ml"
    attack_type: str            # brute_force | privilege_abuse | abnormal_traffic
    confidence: float           # 0 à 1
    trigger: str                # identifiant de règle ou "IsolationForest"
    key_vars: dict = field(default_factory=dict)   # variable -> {"value": ..., "normal": ...}
    score: float | None = None  # score d'anomalie (ML)
    threshold: float | None = None


class SignatureEngine:
    def __init__(self, cfg: dict):
        rules = cfg.get("signatures", {})
        self.bf01 = rules.get("R-BF-01", {})
        self.bf02 = rules.get("R-BF-02", {})

    def evaluate(self, kind: str, features: dict) -> list[Detection]:
        if kind != "auth":
            return []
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

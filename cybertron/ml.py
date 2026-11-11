"""Module 2 : détection d'anomalies par machine learning (doc. technique §5.2).

Un modèle par source (auth, privilege, network) apprend uniquement le comportement normal.
Un événement dont le score passe sous le seuil est une anomalie ; son type d'attaque découle de
la source (table de décision du §6.1).

Algorithme par défaut : One-Class SVM (scikit-learn, noyau RBF) sur variables standardisées.
L'Isolation Forest reste disponible (``ml.algorithm: isolation_forest``) mais il n'extrapole pas :
une valeur bien au-delà de tout ce qui a été vu en apprentissage (ex. 14 comptes visés depuis une
IP) reçoit le même score que la valeur normale la plus extrême. Mesuré sur nos journées de test,
il manquait la pulvérisation de mots de passe ; le One-Class SVM détecte tous les scénarios.

Seuil : le plus bas score obtenu par la base normale d'apprentissage (aucun comportement normal
appris n'est signalé). Boucle d'adaptation (SF-06) : les faux positifs confirmés rejoignent la
base d'apprentissage ; les attaques manquées remontent le seuil, dans une limite fixée.
"""

from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

from .features import ML_FEATURES
from .signatures import Detection

ATTACK_BY_SOURCE = {"auth": "brute_force", "privilege": "privilege_abuse", "network": "abnormal_traffic"}
ALGO_LABELS = {"ocsvm": "One-Class SVM", "isolation_forest": "Isolation Forest"}


class SourceModel:
    def __init__(self, source: str, algorithm: str, params: dict):
        self.source = source
        self.algorithm = algorithm
        self.params = params
        self.scaler: StandardScaler | None = None
        self.model = None
        self.threshold = 0.0
        self.scale = 1.0
        self.normals: dict[str, float] = {}
        self.n_samples = 0
        self.n_unique = 0

    def fit(self, base: np.ndarray, extra: np.ndarray | None = None, attacks: np.ndarray | None = None):
        rows = base if extra is None or not len(extra) else np.vstack([base, extra])
        self.n_samples = int(len(rows))
        self.normals = {name: float(np.median(base[:, i])) for i, name in enumerate(ML_FEATURES[self.source])}
        if self.algorithm == "isolation_forest":
            self.model = IsolationForest(n_estimators=int(self.params.get("n_estimators", 200)),
                                         random_state=int(self.params.get("random_state", 42)), n_jobs=1).fit(rows)
            train_scores = self.model.score_samples(rows)
            threshold = float(np.quantile(train_scores, float(self.params.get("if_quantile", 0.005))))
            base_scores = train_scores
        else:
            unique = np.unique(rows, axis=0)
            self.n_unique = int(len(unique))
            self.scaler = StandardScaler().fit(unique)
            gamma = self.params.get("gamma", "scale")
            if isinstance(gamma, dict):  # réglage par source
                gamma = gamma.get(self.source, "scale")
            gamma = gamma if gamma == "scale" else float(gamma)
            nu = self.params.get("nu", 0.01)
            if isinstance(nu, dict):  # réglage par source, comme gamma
                nu = nu.get(self.source, 0.01)
            self.model = OneClassSVM(nu=float(nu), gamma=gamma).fit(
                self.scaler.transform(unique))
            # Seuil : score minimal de la base normale d'origine (les exemples ajoutés par
            # retour analyste élargissent la frontière sans abaisser ce seuil).
            base_scores = self.scores(np.unique(base, axis=0))
            threshold = min(0.0, float(base_scores.min())) - 1e-6
        if attacks is not None and len(attacks):
            ceiling = float(np.quantile(base_scores, 0.005))
            needed = float(np.max(self.scores(attacks))) + 1e-6
            threshold = max(threshold, min(needed, ceiling))
        self.threshold = threshold
        self.scale = float(np.std(base_scores)) or 1.0
        return self

    def scores(self, X: np.ndarray) -> np.ndarray:
        if self.algorithm == "isolation_forest":
            return self.model.score_samples(X)
        return self.model.decision_function(self.scaler.transform(X))


class AnomalyDetector:
    """Ensemble des modèles par source, avec registre de versions."""

    def __init__(self, cfg: dict):
        self.params = dict(cfg.get("ml", {}))
        self.algorithm = self.params.get("algorithm", "ocsvm")
        if self.algorithm not in ALGO_LABELS:
            raise ValueError(f"algorithme ML inconnu : {self.algorithm}")
        self.models: dict[str, SourceModel] = {}
        self.version = 0
        self.trained_at: str | None = None
        self._base: dict[str, list[list[float]]] = {}
        self.extra_normals: dict[str, list[list[float]]] = {s: [] for s in ML_FEATURES}
        self.attack_examples: dict[str, list[list[float]]] = {s: [] for s in ML_FEATURES}

    @property
    def ready(self) -> bool:
        return bool(self.models)

    @property
    def label(self) -> str:
        return ALGO_LABELS[self.algorithm]

    # ---------------------------------------------------------- apprentissage
    def fit(self, base_vectors: dict[str, list[list[float]]]) -> None:
        self._base = {s: [list(map(float, v)) for v in vs] for s, vs in base_vectors.items()}
        self._refit()

    def add_feedback(self, source: str, vector: list[float], is_attack: bool) -> None:
        target = self.attack_examples if is_attack else self.extra_normals
        target[source].append([float(x) for x in vector])

    def retrain(self) -> None:
        self._refit()

    def _refit(self) -> None:
        for source in ML_FEATURES:
            if not self._base.get(source):
                continue
            base = np.asarray(self._base[source], dtype=float)
            extra = np.asarray(self.extra_normals[source], dtype=float) if self.extra_normals[source] else None
            attacks = np.asarray(self.attack_examples[source], dtype=float) if self.attack_examples[source] else None
            self.models[source] = SourceModel(source, self.algorithm, self.params).fit(base, extra, attacks)
        self.version += 1
        self.trained_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    # ------------------------------------------------------------- détection
    def score_batch(self, source: str, vectors: list[list[float]]) -> np.ndarray:
        if source not in self.models or not vectors:
            return np.zeros(len(vectors))
        return self.models[source].scores(np.asarray(vectors, dtype=float))

    def detection(self, source: str, features: dict, score: float) -> Detection | None:
        model = self.models.get(source)
        if model is None or score >= model.threshold:
            return None
        gap = (model.threshold - score) / model.scale
        confidence = 0.6 + 0.39 * (1 - math.exp(-gap))
        key_vars = {}
        for name in ML_FEATURES[source]:
            value, normal = features[name], model.normals.get(name)
            if name == "log_bytes_out_per_min":
                name, value = "bytes_out_per_min", features["bytes_out_per_min"]
                normal = round(10 ** normal - 1) if normal is not None else None
            key_vars[name] = {"value": value, "normal": _fmt(normal)}
        if source == "auth":
            key_vars["user"] = {"value": features["user"], "normal": None}
        return Detection(source="ml", attack_type=ATTACK_BY_SOURCE[source], confidence=round(confidence, 3),
                         trigger=self.label, key_vars=key_vars, score=round(float(score), 4),
                         threshold=round(model.threshold, 4))

    # ---------------------------------------------------------- persistance
    def save(self, models_dir: str | Path) -> Path:
        models_dir = Path(models_dir)
        models_dir.mkdir(parents=True, exist_ok=True)
        path = models_dir / f"anomaly_v{self.version}.joblib"
        joblib.dump(self, path)
        joblib.dump(self, models_dir / "anomaly_current.joblib")
        registry_path = models_dir / "registry.json"
        registry = json.loads(registry_path.read_text(encoding="utf-8")) if registry_path.exists() else []
        registry.append({
            "version": self.version, "trained_at": self.trained_at, "file": path.name,
            "algorithm": self.label,
            "samples": {s: m.n_samples for s, m in self.models.items()},
            "thresholds": {s: round(m.threshold, 4) for s, m in self.models.items()},
            "feedback_normals": {s: len(v) for s, v in self.extra_normals.items()},
            "feedback_attacks": {s: len(v) for s, v in self.attack_examples.items()},
        })
        registry_path.write_text(json.dumps(registry, indent=2, ensure_ascii=False), encoding="utf-8")
        return path

    @staticmethod
    def load(models_dir: str | Path) -> "AnomalyDetector | None":
        # joblib (pickle) n'est sûr que pour des fichiers de confiance : on ne charge que le
        # modèle produit par CyberTron lui-même dans data/models, jamais un fichier reçu de l'extérieur.
        path = Path(models_dir) / "anomaly_current.joblib"
        return joblib.load(path) if path.exists() else None


def _fmt(value):
    if value is None:
        return None
    return int(round(value)) if abs(value - round(value)) < 1e-9 or abs(value) >= 10 else round(value, 2)

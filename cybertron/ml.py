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

Mémoire d'attaques (ajout G2.4) : un One-Class SVM n'apprend que le normal, il ne peut donc pas
« apprendre » une attaque qu'il a laissée passer. Les attaques manquées signalées par l'analyste sont
gardées comme exemples : un événement très proche de l'un d'eux (variables standardisées) est
signalé. Le rayon de chaque exemple vaut une fraction de sa distance au comportement normal connu le
plus proche : aucun exemple normal d'apprentissage ne peut tomber dans la mémoire, et un exemple
indiscernable du normal (distance nulle) est ignoré au lieu de créer des faux positifs.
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

from .features import ML_FEATURES, vector
from .signatures import Detection

ATTACK_BY_SOURCE = {"auth": "brute_force", "privilege": "privilege_abuse", "network": "abnormal_traffic",
                    "http": "web_anomaly"}     # attaque web inconnue : scan de répertoires, LFI, charge atypique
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
        self.memory_centers: np.ndarray | None = None   # exemples d'attaque retenus (espace standardisé)
        self.memory_radii: np.ndarray | None = None
        self.memory_ignored = 0
        self.known: np.ndarray | None = None            # normal appris (standardisé) : score de risque par distance
        self.risk_scale: float | None = None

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
        reported = attacks
        if attacks is not None and len(attacks):
            attacks = self._separable(rows, attacks)
        if attacks is not None and len(attacks):
            # Plafond : jamais au-dessus du score d'un exemple normal connu (sinon un comportement normal
            # appris serait signalé ; avec peu de valeurs distinctes, le quantile 0,5 % y conduisait).
            ceiling = min(float(np.quantile(base_scores, 0.005)), float(base_scores.min()) - 1e-6)
            needed = float(np.max(self.scores(attacks))) + 1e-6
            threshold = max(threshold, min(needed, ceiling))
        self.threshold = threshold
        self.scale = float(np.std(base_scores)) or 1.0
        self._fit_memory(rows, reported)
        rs = self.params.get("risk_scale") or {}
        rs = rs.get(self.source) if isinstance(rs, dict) else None
        if rs and self.scaler is not None:
            self.risk_scale = float(rs)
            self.known = self.scaler.transform(np.unique(rows, axis=0))
        return self

    def normal_distance(self, vector: list[float]) -> float | None:
        """Distance (variables standardisées) au comportement normal appris le plus proche."""
        if getattr(self, "known", None) is None:
            return None
        return _min_distance(self.scaler.transform(np.asarray([vector], dtype=float))[0], self.known)

    def _separable(self, normals: np.ndarray, attacks: np.ndarray) -> np.ndarray | None:
        """Exemples d'attaque qui se distinguent du normal connu (ajout G2.4).

        Une attaque lente commence souvent par des événements identiques à l'activité normale (un
        seul échec de connexion, par exemple). Remonter le seuil pour les couvrir ferait signaler le
        normal identique : ces exemples sont écartés, comme dans la mémoire d'attaques."""
        if self.scaler is None:
            return attacks
        cfg = self.params.get("attack_memory") or {}
        gap = float(cfg.get("min_radius", 0.2)) / max(float(cfg.get("radius_factor", 0.5)), 1e-9)
        known = self.scaler.transform(np.unique(normals, axis=0))
        keep = [a for a, sa in zip(attacks, self.scaler.transform(attacks)) if _min_distance(sa, known) >= gap]
        return np.asarray(keep) if keep else None

    def _fit_memory(self, normals: np.ndarray, attacks: np.ndarray | None) -> None:
        cfg = self.params.get("attack_memory") or {}
        self.memory_centers = self.memory_radii = None
        self.memory_ignored = 0
        if attacks is None or not len(attacks) or not cfg.get("enabled", True) or self.scaler is None:
            return
        factor = float(cfg.get("radius_factor", 0.5))
        r_min, r_max = float(cfg.get("min_radius", 0.2)), float(cfg.get("max_radius", 1.5))
        known = self.scaler.transform(np.unique(normals, axis=0))
        centers = self.scaler.transform(np.unique(attacks, axis=0))
        nearest = np.array([_min_distance(c, known) for c in centers])
        radii = np.minimum(factor * nearest, r_max)
        keep = radii >= r_min
        self.memory_ignored = int((~keep).sum())
        if keep.any():
            self.memory_centers, self.memory_radii = centers[keep], radii[keep]

    @property
    def memory_size(self) -> int:
        return 0 if self.memory_centers is None else int(len(self.memory_centers))

    def memory_hits(self, X: np.ndarray) -> np.ndarray:
        """Vrai pour les événements qui tombent dans le rayon d'une attaque déjà signalée."""
        if getattr(self, "memory_centers", None) is None or not len(X):
            return np.zeros(len(X), dtype=bool)
        xs = self.scaler.transform(X)
        d = np.sqrt(((xs[:, None, :] - self.memory_centers[None, :, :]) ** 2).sum(-1))
        return (d <= self.memory_radii[None, :]).any(axis=1)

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
        target.setdefault(source, []).append([float(x) for x in vector])

    def retrain(self) -> None:
        self._refit()

    def _refit(self) -> None:
        for source in ML_FEATURES:
            if not self._base.get(source):
                continue
            base = np.asarray(self._base[source], dtype=float)
            # .get : un modèle enregistré avant l'ajout de la source http n'a pas ces listes
            extra = np.asarray(self.extra_normals[source], dtype=float) if self.extra_normals.get(source) else None
            attacks = np.asarray(self.attack_examples[source], dtype=float) if self.attack_examples.get(source) \
                else None
            self.models[source] = SourceModel(source, self.algorithm, self.params).fit(base, extra, attacks)
        self.version += 1
        self.trained_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    # ------------------------------------------------------------- détection
    def memory_batch(self, source: str, vectors: list[list[float]]) -> np.ndarray:
        model = self.models.get(source)
        if model is None or not vectors:
            return np.zeros(len(vectors), dtype=bool)
        return model.memory_hits(np.asarray(vectors, dtype=float))

    def score_batch(self, source: str, vectors: list[list[float]]) -> np.ndarray:
        if source not in self.models or not vectors:
            return np.zeros(len(vectors))
        return self.models[source].scores(np.asarray(vectors, dtype=float))

    def detection(self, source: str, features: dict, score: float, memory_hit: bool = False) -> Detection | None:
        model = self.models.get(source)
        if model is None or (score >= model.threshold and not memory_hit):
            return None
        distance = None
        if score < model.threshold:
            gap = (model.threshold - score) / model.scale
            confidence = 0.6 + 0.39 * (1 - math.exp(-gap))
            trigger = self.label
            if getattr(model, "risk_scale", None):
                # Score de risque gradué (source http) : plus l'événement est loin de tout normal appris, plus
                # il est sûr. Un léger écart (navigation inhabituelle) reste modéré et passe par un humain.
                distance = model.normal_distance(vector(source, features))
                confidence = 0.6 + 0.39 * (1 - math.exp(-distance / model.risk_scale))
        else:   # dans la frontière du normal, mais tout près d'une attaque signalée par l'analyste
            confidence, trigger = 0.8, f"{self.label} + mémoire d'attaques"
        key_vars = {}
        for name in ML_FEATURES[source]:
            value, normal = features[name], model.normals.get(name)
            if name == "log_bytes_out_per_min":
                name, value = "bytes_out_per_min", features["bytes_out_per_min"]
                normal = round(10 ** normal - 1) if normal is not None else None
            key_vars[name] = {"value": value, "normal": _fmt(normal)}
        if source == "auth":
            key_vars["user"] = {"value": features["user"], "normal": None}
        if source == "http":
            if distance is not None:
                key_vars["normal_distance"] = {"value": round(distance, 2), "normal": None}
            key_vars["endpoint"] = {"value": features["endpoint"], "normal": None}
            if features.get("query"):
                key_vars["payload"] = {"value": features["query"][:160], "normal": None}
        return Detection(source="ml", attack_type=ATTACK_BY_SOURCE[source], confidence=round(confidence, 3),
                         trigger=trigger, key_vars=key_vars, score=round(float(score), 4),
                         threshold=round(model.threshold, 4))

    # ---------------------------------------------------------- persistance
    def save(self, models_dir: str | Path, promoted: bool = True, decision: dict | None = None) -> Path:
        """Enregistre la version et l'inscrit au registre.

        ``promoted=False`` (promotion conditionnelle refusée) : le fichier de la version candidate est
        gardé pour la traçabilité, mais ``anomaly_current.joblib`` reste l'ancien modèle."""
        models_dir = Path(models_dir)
        models_dir.mkdir(parents=True, exist_ok=True)
        path = models_dir / f"anomaly_v{self.version}.joblib"
        joblib.dump(self, path)
        if promoted:
            joblib.dump(self, models_dir / "anomaly_current.joblib")
        registry = read_registry(models_dir)
        entry = {
            "version": self.version, "trained_at": self.trained_at, "file": path.name,
            "algorithm": self.label,
            "status": ("promu" if decision else "initial") if promoted else "rejeté",
            "samples": {s: m.n_samples for s, m in self.models.items()},
            "thresholds": {s: round(m.threshold, 4) for s, m in self.models.items()},
            "feedback_normals": {s: len(v) for s, v in self.extra_normals.items()},
            "feedback_attacks": {s: len(v) for s, v in self.attack_examples.items()},
            "attack_memory": {s: getattr(m, "memory_size", 0) for s, m in self.models.items()},
        }
        if decision:
            entry["promotion"] = decision
        registry.append(entry)
        (models_dir / "registry.json").write_text(json.dumps(registry, indent=2, ensure_ascii=False), encoding="utf-8")
        return path

    @staticmethod
    def next_version(models_dir: str | Path, current: int = 0) -> int:
        """Numéro libre : une version candidate rejetée garde son numéro dans le registre."""
        versions = [r.get("version", 0) for r in read_registry(models_dir)]
        return max([current, *versions]) + 1

    @staticmethod
    def load(models_dir: str | Path) -> "AnomalyDetector | None":
        # joblib (pickle) n'est sûr que pour des fichiers de confiance : on ne charge que le
        # modèle produit par CyberTron lui-même dans data/models, jamais un fichier reçu de l'extérieur.
        path = Path(models_dir) / "anomaly_current.joblib"
        return joblib.load(path) if path.exists() else None


def read_registry(models_dir: str | Path) -> list[dict]:
    path = Path(models_dir) / "registry.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []


def _min_distance(point: np.ndarray, others: np.ndarray, chunk: int = 50_000) -> float:
    best = math.inf
    for i in range(0, len(others), chunk):
        best = min(best, float(np.sqrt(((others[i:i + chunk] - point) ** 2).sum(1)).min()))
    return best


def _fmt(value):
    if value is None:
        return None
    return int(round(value)) if abs(value - round(value)) < 1e-9 or abs(value) >= 10 else round(value, 2)

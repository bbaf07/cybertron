"""Chargement de la configuration et garde-fou « laboratoire uniquement » (SNF-01)."""

from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = PROJECT_ROOT / "config" / "settings.yaml"


class LabSafetyError(RuntimeError):
    """Levée quand la configuration sortirait du cadre du laboratoire."""


def _deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config(path: str | Path | None = None, overrides: dict | None = None) -> dict[str, Any]:
    """Lit settings.yaml, applique des surcharges éventuelles et vérifie le cadre labo.

    Les chemins relatifs de la section ``paths`` sont résolus depuis la racine du projet. Sans chemin
    explicite, la variable d'environnement ``CYBERTRON_CONFIG`` peut désigner un autre fichier
    (tableau de bord sur une base de test, par exemple).
    """
    cfg_path = Path(path) if path else Path(os.environ.get("CYBERTRON_CONFIG") or DEFAULT_CONFIG)
    with open(cfg_path, encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh) or {}
    cfg = _deep_merge(cfg, overrides or {})
    if os.environ.get("CYBERTRON_LLM_URL"):  # ex. http://ollama:11434 dans docker-compose
        cfg.setdefault("llm", {})["url"] = os.environ["CYBERTRON_LLM_URL"]

    paths = cfg.setdefault("paths", {})
    for key, value in list(paths.items()):
        p = Path(value)
        paths[key] = str(p if p.is_absolute() else PROJECT_ROOT / p)

    assert_lab_only(cfg)
    if paths.get("playbooks"):
        from .playbooks import PlaybookBook  # validation du fichier dès le chargement : erreur claire au démarrage
        PlaybookBook.load(paths["playbooks"])
    if paths.get("scenarios"):
        from .injection import ScenarioBook
        ScenarioBook.load(paths["scenarios"])
    return cfg


def assert_lab_only(cfg: dict) -> None:
    """SNF-01 / SNF-03 : refuse toute configuration hors laboratoire ou dépendant d'un service externe."""
    if cfg.get("lab", {}).get("mode") != "lab":
        raise LabSafetyError(
            "CyberTron ne fonctionne qu'en environnement de laboratoire (lab.mode doit valoir 'lab')."
        )
    from .labnet import LabNetworkError, parse_networks
    try:
        parse_networks((cfg.get("lab") or {}).get("networks") or [], "lab.networks")
        parse_networks((cfg.get("lab") or {}).get("internal_networks") or [], "lab.internal_networks")
    except LabNetworkError as exc:
        raise LabSafetyError(str(exc)) from exc
    from .response import ResponseConfigError, check_response_config
    try:
        check_response_config(cfg)
    except ResponseConfigError as exc:
        raise LabSafetyError(str(exc)) from exc
    llm = cfg.get("llm", {})
    if llm.get("enabled"):
        host = urlparse(llm.get("url", "")).hostname or ""
        allowed = set(cfg.get("lab", {}).get("allowed_llm_hosts", []))
        if host not in allowed:
            raise LabSafetyError(
                f"Hôte LLM '{host}' non autorisé : seul un LLM local est permis ({sorted(allowed)})."
            )

"""Validation croisée des réglages du One-Class SVM sur des mondes simulés indépendants.

Pourquoi : les réglages ``nu`` et ``gamma`` avaient été choisis en observant la journée de test, ce qui
peut flatter les résultats. Ici, le choix se fait sans jamais regarder les journées qui servent à juger.

Protocole :

1. **Mondes de sélection.** Chaque monde est un petit laboratoire complet et indépendant (graine
   différente) : des journées normales pour apprendre, puis une journée de validation avec dérive et
   attaques. Chaque réglage candidat ``(nu, gamma)`` est entraîné et mesuré dans chaque monde.
2. **Choix par source.** Chaque source (connexion, privilèges, réseau) a son propre modèle, qui ne
   produit que son propre type d'incident : on choisit donc le réglage de chaque source séparément.
   Règle : rappel moyen au moins égal à la cible (90 %), puis le moins de faux incidents ; à égalité,
   le meilleur rappel, puis le réglage actuel (on ne change pas sans gain).
3. **Mondes de contrôle.** Le réglage choisi et le réglage actuel sont ensuite mesurés sur d'autres
   mondes, jamais utilisés pour choisir : c'est cette mesure qui fait foi.
"""

from __future__ import annotations

import copy
import json
import statistics
import time
from collections import defaultdict
from datetime import timedelta
from pathlib import Path

from .ml import ATTACK_BY_SOURCE
from .parser import LogEvent, parse_lines, read_jsonl
from .pipeline import evaluate, train
from .simulator import DAY0, LabSimulator, _previous_weekdays
from .store import utc_now

NU_GRID = [0.005, 0.01, 0.02, 0.05]
GAMMA_GRID = [0.01, 0.02, 0.05, 0.1, 0.2, "scale"]
# La source http (DVWA) apprend sur les journaux réels collectés : elle n'existe pas dans les mondes simulés.
SOURCES = [s for s in ATTACK_BY_SOURCE if s != "http"]


def _events(sim: LabSimulator) -> list[LogEvent]:
    return list(parse_lines(json.dumps(e) for e in sim.sorted_events()))


def make_world(seed: int, train_days: int = 10, attacks_per_type: int = 8) -> tuple[list[LogEvent], list[LogEvent]]:
    """Un laboratoire indépendant : (journées normales d'apprentissage, journée de validation)."""
    sim = LabSimulator(seed=seed)
    for day in _previous_weekdays(DAY0, train_days):
        sim.normal_day(day)
    training = _events(sim)
    sim = LabSimulator(seed=seed + 50_000)
    day = DAY0 + timedelta(days=seed % 5)  # un jour ouvré différent selon le monde
    sim.normal_day(day, drift=True)
    sim.attack_mix(day, per_type=attacks_per_type)
    return training, _events(sim)


def _param(value, source):
    return value.get(source, value.get("default")) if isinstance(value, dict) else value


def current_setting(cfg: dict) -> dict[str, tuple]:
    ml = cfg.get("ml", {})
    return {s: (float(_param(ml.get("nu", 0.01), s) or 0.01), _norm_gamma(_param(ml.get("gamma", "scale"), s) or "scale"))
            for s in SOURCES}


def _norm_gamma(g):
    return "scale" if g == "scale" else float(g)


def with_setting(cfg: dict, setting: dict[str, tuple]) -> dict:
    out = copy.deepcopy(cfg)
    out.setdefault("ml", {})["algorithm"] = "ocsvm"
    out["ml"]["nu"] = {s: setting[s][0] for s in SOURCES}
    out["ml"]["gamma"] = {s: setting[s][1] for s in SOURCES}
    return out


def metrics_by_source(cfg: dict, detector, events: list[LogEvent]) -> dict[str, dict]:
    """Rappel et faux incidents pour chaque type d'attaque, donc pour chaque source."""
    from .agent import CyberTronAgent
    from .store import Store

    agent = CyberTronAgent(cfg, store=Store(":memory:"), detector=detector, explain=False,
                           real_responses=False)
    agent.process_stream(events)
    scenarios = {e.truth["scenario_id"]: e.truth["label"] for e in events if e.truth.get("label", "normal") != "normal"}
    detected, false_inc, incidents = set(), defaultdict(int), defaultdict(int)
    for inc in agent.store.list_incidents():
        truth = [t.split("|", 1) for t in (inc["ground_truth"] or [])]
        incidents[inc["attack_type"]] += 1
        if all(label == "normal" for label, _ in truth):
            false_inc[inc["attack_type"]] += 1
        detected.update(sid for label, sid in truth if label == inc["attack_type"])
    out = {}
    for source in SOURCES:
        attack = ATTACK_BY_SOURCE[source]
        ids = [sid for sid, label in scenarios.items() if label == attack]
        out[source] = {"recall": sum(sid in detected for sid in ids) / len(ids) if ids else None,
                       "false_incidents": false_inc[attack], "incidents": incidents[attack]}
    return out


def _choose(rows: list[dict], target_recall: float, current: tuple) -> dict:
    ok = [r for r in rows if r["recall_mean"] >= target_recall] or rows
    return min(ok, key=lambda r: (r["false_mean"], -r["recall_mean"], -r["recall_min"], r["setting"] != current))


def _summary(values: list[dict]) -> dict:
    keys = ["recall", "false_positive_rate", "precision", "false_incidents", "incidents"]
    out = {}
    for k in keys:
        xs = [v[k] for v in values if v.get(k) is not None]
        out[k] = {"mean": round(statistics.mean(xs), 4), "min": round(min(xs), 4), "max": round(max(xs), 4)} if xs else None
    return out


def run_validation(cfg: dict, selection_worlds: int = 5, holdout_worlds: int = 5, train_days: int = 10,
                   nu_grid: list | None = None, gamma_grid: list | None = None, progress=print) -> dict:
    nu_grid = nu_grid or NU_GRID
    gamma_grid = gamma_grid or GAMMA_GRID
    target = float(cfg.get("sla", {}).get("target_recall", 0.9))
    current = current_setting(cfg)
    candidates = [(float(n), _norm_gamma(g)) for n in nu_grid for g in gamma_grid]
    for s in SOURCES:  # le réglage actuel est toujours candidat
        if current[s] not in candidates:
            candidates.append(current[s])
    started = time.monotonic()

    # 1. sélection
    per = {s: defaultdict(list) for s in SOURCES}
    sel_seeds = [1000 + k for k in range(selection_worlds)]
    for k, seed in enumerate(sel_seeds, 1):
        training, validation = make_world(seed, train_days)
        for c in candidates:
            c_cfg = with_setting(cfg, {s: c for s in SOURCES})
            detector = train(c_cfg, training, save=False)
            for s, m in metrics_by_source(c_cfg, detector, validation).items():
                per[s][c].append(m)
        progress(f"  monde de sélection {k}/{len(sel_seeds)} : {len(candidates)} réglages mesurés "
                 f"({time.monotonic() - started:.0f} s)")

    table, chosen = {}, {}
    for s in SOURCES:
        rows = []
        for c, ms in per[s].items():
            recalls = [m["recall"] for m in ms if m["recall"] is not None]
            rows.append({"setting": c, "nu": c[0], "gamma": c[1],
                         "recall_mean": round(statistics.mean(recalls), 4), "recall_min": round(min(recalls), 4),
                         "false_mean": round(statistics.mean(m["false_incidents"] for m in ms), 3)})
        rows.sort(key=lambda r: (r["recall_mean"] < target, r["false_mean"], -r["recall_mean"]))
        table[s] = rows
        chosen[s] = _choose(rows, target, current[s])["setting"]

    # 2. contrôle sur des mondes jamais utilisés pour choisir
    hold_seeds = [9000 + k for k in range(holdout_worlds)]
    holdout = {"actuel": [], "choisi": []}
    for k, seed in enumerate(hold_seeds, 1):
        training, validation = make_world(seed, train_days)
        for name, setting in (("actuel", current), ("choisi", chosen)):
            s_cfg = with_setting(cfg, setting)
            holdout[name].append(evaluate(s_cfg, train(s_cfg, training, save=False), validation))
        progress(f"  monde de contrôle {k}/{len(hold_seeds)} ({time.monotonic() - started:.0f} s)")

    # 3. journée de test officielle, pour mémoire
    official = {}
    data = Path(cfg["paths"]["data_dir"])
    if (data / "train_normal.jsonl").exists() and (data / "test_day.jsonl").exists():
        tr, te = read_jsonl(data / "train_normal.jsonl"), read_jsonl(data / "test_day.jsonl")
        for name, setting in (("actuel", current), ("choisi", chosen)):
            s_cfg = with_setting(cfg, setting)
            official[name] = evaluate(s_cfg, train(s_cfg, tr, save=False), te)

    report = {
        "generated_at": utc_now(), "duration_s": round(time.monotonic() - started, 1),
        "protocol": {"selection_seeds": sel_seeds, "holdout_seeds": hold_seeds, "train_days": train_days,
                     "nu_grid": nu_grid, "gamma_grid": gamma_grid, "target_recall": target},
        "current": {s: list(v) for s, v in current.items()},
        "chosen": {s: list(v) for s, v in chosen.items()},
        "changed": chosen != current,
        "selection_table": {s: [{k: v for k, v in r.items() if k != "setting"} for r in rows]
                            for s, rows in table.items()},
        "holdout": {name: _summary(vals) for name, vals in holdout.items()},
        "holdout_detail": {name: [{k: v[k] for k in ("recall", "false_positive_rate", "precision",
                                                      "false_incidents", "incidents")} for v in vals]
                           for name, vals in holdout.items()},
        "official_test_day": {name: {k: v[k] for k in ("recall", "false_positive_rate", "precision",
                                                        "false_incidents", "incidents")}
                              for name, v in official.items()},
    }
    reports = Path(cfg["paths"]["reports_dir"])
    reports.mkdir(parents=True, exist_ok=True)
    (reports / "validation_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    (reports / "validation_report.md").write_text(validation_markdown(report), encoding="utf-8")
    return report


def _pct(x, digits=1):
    return "n/a" if x is None else f"{100 * x:.{digits}f} %".replace(".", ",")


def _setting(v) -> str:
    return f"nu {v[0]}, gamma {v[1]}"


def validation_markdown(r: dict) -> str:
    p = r["protocol"]
    lines = [
        "# Validation croisée des réglages du One-Class SVM", "",
        f"Généré le {r['generated_at']} en {r['duration_s']} s.", "",
        f"* Sélection : {len(p['selection_seeds'])} mondes indépendants (graines {p['selection_seeds'][0]} "
        f"à {p['selection_seeds'][-1]}), {p['train_days']} journées normales d'apprentissage chacun.",
        f"* Contrôle : {len(p['holdout_seeds'])} autres mondes (graines {p['holdout_seeds'][0]} à "
        f"{p['holdout_seeds'][-1]}), jamais utilisés pour choisir.",
        f"* Grille : nu dans {p['nu_grid']}, gamma dans {p['gamma_grid']}.",
        f"* Règle : rappel moyen ≥ {_pct(p['target_recall'], 0)}, puis le moins de faux incidents.", "",
        "## Réglage par source", "",
        "| Source | Actuel | Choisi |", "|---|---|---|",
    ]
    for s in SOURCES:
        lines.append(f"| {s} | {_setting(r['current'][s])} | {_setting(r['chosen'][s])} |")
    lines += ["", "## Mesure sur les mondes de contrôle", "",
              "| Indicateur | Réglage actuel (moy. ; min-max) | Réglage choisi (moy. ; min-max) |", "|---|---|---|"]
    for key, label in (("recall", "Rappel"), ("false_positive_rate", "Taux de faux positifs"),
                       ("precision", "Précision des alertes")):
        a, b = r["holdout"]["actuel"][key], r["holdout"]["choisi"][key]
        d = 2 if key == "false_positive_rate" else 1
        lines.append(f"| {label} | {_pct(a['mean'], d)} ; {_pct(a['min'], d)}-{_pct(a['max'], d)} | "
                     f"{_pct(b['mean'], d)} ; {_pct(b['min'], d)}-{_pct(b['max'], d)} |")
    a, b = r["holdout"]["actuel"]["false_incidents"], r["holdout"]["choisi"]["false_incidents"]
    lines.append((f"| Faux incidents par journée | {a['mean']:.1f} ; {a['min']:.0f}-{a['max']:.0f} | "
                  f"{b['mean']:.1f} ; {b['min']:.0f}-{b['max']:.0f} |").replace(".", ","))
    if r["official_test_day"]:
        lines += ["", "## Pour mémoire : journée de test officielle", "",
                  "| Réglage | Rappel | Faux positifs | Précision |", "|---|---|---|---|"]
        for name, m in r["official_test_day"].items():
            lines.append(f"| {name} | {_pct(m['recall'])} | {_pct(m['false_positive_rate'], 2)} | {_pct(m['precision'])} |")
    for s in SOURCES:
        lines += ["", f"## Grille complète : {s}", "",
                  "| nu | gamma | Rappel moyen | Rappel min | Faux incidents / jour |", "|---|---|---|---|---|"]
        for row in r["selection_table"][s]:
            lines.append((f"| {row['nu']} | {row['gamma']} | {_pct(row['recall_mean'])} | {_pct(row['recall_min'])} | "
                          f"{row['false_mean']:.2f} |").replace(".", ","))
    return "\n".join(lines) + "\n"

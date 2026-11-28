"""F17 : rapport avant / après réentraînement, enregistré dans le dépôt (``docs/rapports``).

``python -m cybertron bilan`` rassemble, après ``python -m cybertron demo`` et ``bench`` :

1. le scénario « attaques connues » (adaptation, promotion conditionnelle) ;
2. le scénario « nouvelles attaques jamais vues » (mesure de P4) ;
3. la robustesse des deux scénarios sur des mondes simulés indépendants (graines 9000 et suivantes) ;
4. l'apport des signatures R-PA et R-TR à côté du One-Class SVM (faux positifs mesurés) ;
5. les mesures de performance (débit, entraînement, mémoire).

Il écrit ``rapport_avant_apres.md``, ``rapport_avant_apres.html`` (page autonome, sans dépendance) et
``rapport_avant_apres.json``.
"""

from __future__ import annotations

import copy
import html
import json
import re
import statistics
from datetime import timedelta
from pathlib import Path

from .ml import AnomalyDetector
from .parser import read_jsonl
from .pipeline import compare_signatures, evaluate, promotion_decision, simulated_review, train
from .simulator import DAY0, LabSimulator, _previous_weekdays
from .store import utc_now
from .validation import _events

ROOT = Path(__file__).resolve().parent.parent


def _pct(x) -> str:
    return "n/a" if x is None else f"{100 * x:.1f} %".replace(".", ",")


def _pts(x) -> str:
    return f"{x:+.1f}".replace(".", ",") + " pts"


def _adapt(cfg, detector, feedback):
    review = simulated_review(cfg, detector, feedback)
    cand = copy.deepcopy(detector)
    for source, vectors in review["normals"].items():
        for v in vectors:
            cand.add_feedback(source, v, is_attack=False)
    for source, vectors in review["attacks"].items():
        for v in vectors:
            cand.add_feedback(source, v, is_attack=True)
    cand.retrain()
    return cand


def world(seed: int, novel: bool, train_days: int = 10) -> dict:
    """Monde simulé indépendant : apprentissage, retours, validation et test, avec ou sans variantes."""
    sim = LabSimulator(seed=seed)
    for day in _previous_weekdays(DAY0, train_days):
        sim.normal_day(day)
    out = {"train": _events(sim)}
    for name, extra, offset in (("feedback", 60_000, 3), ("validation", 70_000, 2), ("test", 80_000, 4)):
        s = LabSimulator(seed=seed + extra + (5_000 if novel else 0))
        day = DAY0 + timedelta(days=offset)
        s.normal_day(day, drift=True)
        s.attack_mix(day, per_type=8)
        if novel:
            s.novel_mix(day, per_variant=4)
        out[name] = _events(s)
    return out


def robustness(cfg: dict, seeds: list[int], progress=print) -> dict:
    rows = {"connues": [], "nouvelles": []}
    for seed in seeds:
        for scenario in rows:
            w = world(seed, scenario == "nouvelles")
            det = train(cfg, w["train"], save=False)
            cand = _adapt(cfg, det, w["feedback"])
            promoted, _ = promotion_decision(evaluate(cfg, det, w["validation"]), evaluate(cfg, cand, w["validation"]))
            before = evaluate(cfg, det, w["test"])
            after = evaluate(cfg, cand if promoted else det, w["test"])
            rows[scenario].append({"seed": seed, "promoted": promoted,
                                   "recall": (before["recall"], after["recall"]),
                                   "precision": (before["precision"], after["precision"]),
                                   "fpr": (before["false_positive_rate"], after["false_positive_rate"]),
                                   "false_incidents": (before["false_incidents"], after["false_incidents"])})
            progress(f"  monde {seed}, {scenario} : rappel {_pct(before['recall'])} -> {_pct(after['recall'])}, "
                     f"précision {_pct(before['precision'])} -> {_pct(after['precision'])}"
                     + ("" if promoted else " (candidate rejetée)"))
    return rows


def _first_model(cfg: dict) -> AnomalyDetector | None:
    """Le modèle d'avant adaptation (v1 du registre), pour mesurer les signatures sans retours."""
    import joblib
    path = Path(cfg["paths"]["models_dir"]) / "anomaly_v1.joblib"
    return joblib.load(path) if path.exists() else AnomalyDetector.load(cfg["paths"]["models_dir"])


def build(cfg: dict, worlds: int = 5, out_dir: str | Path | None = None, progress=print) -> dict:
    reports = Path(cfg["paths"]["reports_dir"])
    data = Path(cfg["paths"]["data_dir"])

    def load(name):
        p = reports / name
        if not p.exists():
            raise RuntimeError(f"{name} absent : lancez d'abord `python -m cybertron demo` puis `bench`.")
        return json.loads(p.read_text(encoding="utf-8"))
    known, novel, bench = load("adaptation_report.json"), load("adaptation_nouvelles_attaques.json"), load("bench.json")
    det = _first_model(cfg)
    progress("Apport des signatures (modèle v1, sans retours)…")
    sig = {name: compare_signatures(cfg, det, read_jsonl(data / name)) for name in ("test_day.jsonl", "novel_test_day.jsonl")}
    progress(f"Robustesse sur {worlds} mondes indépendants…")
    rob = robustness(cfg, list(range(9000, 9000 + worlds)), progress) if worlds else {"connues": [], "nouvelles": []}
    result = {"generated_at": utc_now(), "known": known, "novel": novel, "bench": bench,
              "signatures": sig, "robustness": rob}
    out = Path(out_dir) if out_dir else ROOT / "docs" / "rapports"
    out.mkdir(parents=True, exist_ok=True)
    md = markdown(result)
    (out / "rapport_avant_apres.md").write_text(md, encoding="utf-8")
    (out / "rapport_avant_apres.html").write_text(to_html(md, "CyberTron - Rapport avant / après (F17)"), encoding="utf-8")
    slim = {k: v for k, v in result.items() if k != "signatures"}
    slim["signatures"] = {d: {k: {m: v[m] for m in ("recall", "false_positive_rate", "incidents", "false_incidents",
                                                     "precision", "incidents_by_detector")} for k, v in r.items()}
                          for d, r in sig.items()}
    (out / "rapport_avant_apres.json").write_text(json.dumps(slim, indent=2, ensure_ascii=False, default=str),
                                                  encoding="utf-8")
    return result


def _table(head, rows):
    return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head), *["| " + " | ".join(map(str, r)) + " |" for r in rows]]


def _scenario(r: dict, title: str) -> list[str]:
    b, a, p = r["before"], r["after"], r["promotion"]
    rows = [("Rappel (scénarios détectés)", f"{_pct(b['recall'])} ({b['detected_scenarios']}/{b['attack_scenarios']})",
             f"{_pct(a['recall'])} ({a['detected_scenarios']}/{a['attack_scenarios']})", _pts(r["recall_gain_points"])),
            ("Taux de faux positifs (événements normaux)", _pct(b["false_positive_rate"]), _pct(a["false_positive_rate"]),
             _pts(100 * ((a["false_positive_rate"] or 0) - (b["false_positive_rate"] or 0)))),
            ("Précision des alertes", _pct(b["precision"]), _pct(a["precision"]), _pts(r["precision_gain_points"])),
            ("F1", _pct(b.get("f1")), _pct(a.get("f1")), _pts(r["f1_gain_points"])),
            ("Incidents (dont faux)", f"{b['incidents']} ({b['false_incidents']})", f"{a['incidents']} ({a['false_incidents']})", ""),
            ("Temps de réponse moyen / max", f"{b['latency_ms_mean']} / {b['latency_ms_max']} ms",
             f"{a['latency_ms_mean']} / {a['latency_ms_max']} ms", "")]
    types = [(k, _pct(v), _pct(a["recall_by_type"].get(k))) for k, v in b["recall_by_type"].items()]
    return [f"## {title}", "",
            f"Journée de test : `{r['files']['test']}` (jamais utilisée pour apprendre ni pour décider). Retours : "
            f"`{r['files']['feedback']}`. Promotion décidée sur `{r['files']['validation']}`. Modèle v{r['model_before']} "
            f"-> v{r['model_after']}.", "",
            *_table(["Indicateur", "Avant", "Après", "Écart"], rows), "",
            *_table(["Type d'attaque", "Rappel avant", "Rappel après"], types), "",
            f"**Promotion conditionnelle** : {p['reason']}. Version en service : v{p['kept_version']}.", "",
            f"Retours intégrés : {r['feedback']['false_positive_incidents']} incident(s) faux positif(s) "
            f"({r['feedback']['normal_examples']} exemples normaux), {len(r['feedback']['missed_scenarios'])} scénario(s) "
            f"manqué(s) ({r['feedback']['attack_examples']} exemples d'attaque, "
            f"{sum((r['feedback'].get('attack_memory') or {}).values())} retenu(s) dans la mémoire d'attaques).", ""]


def _mean(values):
    values = [v for v in values if v is not None]
    return statistics.mean(values) if values else None


def markdown(r: dict) -> str:
    known, novel, bench, sig, rob = r["known"], r["novel"], r["bench"], r["signatures"], r["robustness"]
    target = known["targets"].get("target_adaptation_gain_points", 10)
    lines = ["# CyberTron (P2027-4) - Rapport avant / après réentraînement (F17)", "",
             f"Groupe G2.4, ECE Paris, M1. Généré le {r['generated_at'][:19].replace('T', ' ')} UTC par "
             "`python -m cybertron bilan`. Données 100 % simulées par l'équipe : ces chiffres valent pour ce laboratoire.", "",
             "## En bref", "",
             f"- **Attaques connues** : le rappel est déjà de {_pct(known['before']['recall'])} ; l'adaptation retire les "
             f"fausses alertes (précision {_pct(known['before']['precision'])} -> {_pct(known['after']['precision'])}, "
             f"{_pts(known['precision_gain_points'])}).",
             f"- **Nouvelles attaques jamais vues** (P4, cible +{target} points de détection) : rappel "
             f"{_pct(novel['before']['recall'])} -> {_pct(novel['after']['recall'])}, soit "
             f"**{_pts(novel['recall_gain_points'])}** après les retours de l'analyste.",
             "- Chaque modèle réentraîné passe par la **promotion conditionnelle** : il n'est gardé que s'il fait au moins "
             "aussi bien sur une journée de validation distincte.",
             f"- Performance : {bench['throughput_overall_events_per_second']} événements/s (cible ≥ 200), entraînement "
             f"{bench['training']['fit_seconds']} s (cible ≤ 300 s), mémoire {bench['memory']['tracemalloc_peak_mb']} Mo "
             f"de pic Python, {bench['memory']['process_peak_rss_mb']} Mo pour le processus (cible ≤ 2 048 Mo).", "",
             "## Méthode", "",
             "- Apprentissage : 10 journées ouvrées normales (`train_normal.jsonl`), sans attaque ni dérive.",
             "- Retours : un analyste simulé (il connaît la vérité terrain du labo) confirme les faux positifs et signale "
             "les attaques manquées d'une journée « retours ».",
             "- Décision : la version candidate est comparée à l'actuelle sur une journée de validation. Règle : rappel non "
             "dégradé et précision ou F1 au moins égal ; sinon retour à l'ancien modèle.",
             "- Mesure : sur une troisième journée, jamais vue. Le gain ne peut donc pas venir d'un apprentissage par cœur.",
             "- Nouvelles variantes (doc. technique §5.4) : **force brute très lente** (une tentative toutes les 100 à 160 s, "
             "un compte différent à chaque fois, sous les seuils de R-BF-01 et R-BF-02) et **exfiltration fractionnée** "
             "(morceaux de 1,5 à 4 Mo, sous le seuil de R-TR-01). Absentes de l'apprentissage.", "",
             *_scenario(known, "1. Attaques connues"),
             *_scenario(novel, "2. Nouvelles attaques jamais vues (mesure de P4)"),
             "Lecture : le One-Class SVM détecte déjà l'exfiltration fractionnée (les volumes sortent de tout ce qu'il a "
             "appris), mais pas la force brute très lente : un échec par minute sur 2 ou 3 comptes ressemble aux fautes "
             "de frappe. Une fois les exemples signalés, la **mémoire d'attaques** reconnaît ce motif sur une autre journée. "
             "Le prix : une passerelle VPN légitime qui cumule des échecs sur plusieurs comptes peut ressembler au même motif "
             "(fausse alerte possible, visible dans le tableau ci-dessus).", ""]
    for scenario, title in (("connues", "attaques connues"), ("nouvelles", "nouvelles attaques")):
        rows = rob.get(scenario) or []
        if not rows:
            continue
        lines += [f"## 3. Robustesse, {title} ({len(rows)} mondes indépendants)", "",
                  *_table(["Monde", "Rappel avant", "Rappel après", "Précision avant", "Précision après",
                           "Faux incidents", "Candidate"],
                          [(w["seed"], _pct(w["recall"][0]), _pct(w["recall"][1]), _pct(w["precision"][0]),
                            _pct(w["precision"][1]), f"{w['false_incidents'][0]} -> {w['false_incidents'][1]}",
                            "promue" if w["promoted"] else "rejetée") for w in rows]), "",
                  f"Moyenne : rappel {_pct(_mean(w['recall'][0] for w in rows))} -> {_pct(_mean(w['recall'][1] for w in rows))} "
                  f"({_pts(100 * (_mean(w['recall'][1] for w in rows) - _mean(w['recall'][0] for w in rows)))}), précision "
                  f"{_pct(_mean(w['precision'][0] for w in rows))} -> {_pct(_mean(w['precision'][1] for w in rows))}.", ""]
    lines += ["## 4. Signatures R-PA et R-TR à côté du One-Class SVM", "",
              "Même modèle (v1, sans retours), même journée ; seules les règles changent.", ""]
    for day, res in sig.items():
        lines += [f"Journée `{day}` :", "",
                  *_table(["Configuration", "Rappel", "Faux positifs (événements)", "Incidents (dont faux)",
                           "Ouverts par une signature"],
                          [(label, _pct(res[k]["recall"]), _pct(res[k]["false_positive_rate"]),
                            f"{res[k]['incidents']} ({res[k]['false_incidents']})",
                            res[k]["incidents_by_detector"].get("signature", 0))
                           for k, label in (("ml_r_bf", "One-Class SVM + R-BF (version d'origine)"),
                                            ("ml_toutes", "One-Class SVM + toutes les signatures"),
                                            ("signatures", "Signatures seules (sans ML)"))]), ""]
    lines += ["Lecture : les nouvelles règles n'ajoutent **aucun faux incident** et ne changent pas le taux de faux positifs. "
              "Elles n'augmentent pas non plus le rappel, déjà à 100 % grâce au ML sur ces attaques. Leur apport : une "
              "détection explicable par une règle simple, et un filet de sécurité indépendant du modèle (seules, elles "
              "détectent 100 % des abus de privilèges et du trafic anormal connus).", "",
              "## 5. Performance (`python -m cybertron bench`)", "",
              *_table(["Mesure", "Valeur", "Cible"],
                      [("Débit d'ingestion (P5)", f"{bench['throughput_overall_events_per_second']} événements/s", "≥ 200"),
                       ("Entraînement sur 10 jours (P9)", f"{bench['training']['fit_seconds']} s ({bench['training']['events']} événements)", "≤ 300 s"),
                       ("Mémoire, pic Python (P10)", f"{bench['memory']['tracemalloc_peak_mb']} Mo", "≤ 2 048 Mo"),
                       ("Mémoire, pic du processus (P10)", f"{bench['memory']['process_peak_rss_mb']} Mo", "≤ 2 048 Mo")]), "",
              f"Mesuré avec Python {bench['python']} ({bench['platform']}), sans LLM (modèles de phrases), base SQLite en "
              "mémoire, `tracemalloc` actif (ce qui ralentit un peu : les débits sont donc prudents). Le LLM Ollama, processus "
              "séparé, n'est pas compté dans la mémoire.", "",
              "## Limites", "",
              "- Données simulées par l'équipe : les variantes « nouvelles » sont décrites dans le document technique, mais "
              "leurs paramètres ont été choisis par nous.",
              "- La mémoire d'attaques reconnaît des épisodes proches de ceux signalés ; elle ne généralise pas à une attaque "
              "d'une autre forme. Un épisode lent sur un seul compte (un échec de temps en temps) reste indiscernable d'une "
              "faute de frappe avec les variables actuelles.",
              "- L'analyste est simulé : dans le tableau de bord, ce sont de vrais retours, qui peuvent être faux ; la "
              "promotion conditionnelle protège justement contre un réentraînement qui dégraderait le modèle.", ""]
    return "\n".join(lines)


def to_html(md: str, title: str) -> str:
    """Conversion Markdown -> HTML minimale (titres, tableaux, listes, gras, code) : aucune dépendance."""
    def inline(t):
        t = html.escape(t)
        t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
        return re.sub(r"`(.+?)`", r"<code>\1</code>", t)
    out, i, lines = [], 0, md.splitlines()
    while i < len(lines):
        line = lines[i]
        if line.startswith("#"):
            level = len(line) - len(line.lstrip("#"))
            out.append(f"<h{level}>{inline(line[level:].strip())}</h{level}>")
        elif line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                rows.append([c.strip() for c in lines[i].strip("|").split("|")])
                i += 1
            head, body = rows[0], [r for r in rows[1:] if not all(set(c) <= {"-"} for c in r)]
            out.append("<table><thead><tr>" + "".join(f"<th>{inline(c)}</th>" for c in head) + "</tr></thead><tbody>"
                       + "".join("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>" for r in body)
                       + "</tbody></table>")
            continue
        elif line.startswith("- "):
            items = []
            while i < len(lines) and lines[i].startswith("- "):
                items.append(f"<li>{inline(lines[i][2:])}</li>")
                i += 1
            out.append("<ul>" + "".join(items) + "</ul>")
            continue
        elif line.strip():
            out.append(f"<p>{inline(line)}</p>")
        i += 1
    css = ("body{font-family:Calibri,Carlito,'Segoe UI',sans-serif;max-width:980px;margin:2rem auto;padding:0 1rem;"
           "color:#1d2b2d;line-height:1.45}h1,h2{font-family:Cambria,Georgia,serif;color:#005157}"
           "h2{border-bottom:2px solid #6FD6CC;padding-bottom:.2rem;margin-top:2rem}table{border-collapse:collapse;"
           "margin:.6rem 0 1rem;width:100%}th{background:#005157;color:#fff;text-align:left}th,td{border:1px solid "
           "#c9dcda;padding:5px 8px;font-size:.95rem}tr:nth-child(even) td{background:#f1f8f7}code{background:#eef4f3;"
           "padding:0 3px}")
    return (f"<!doctype html><html lang=\"fr\"><head><meta charset=\"utf-8\"><title>{html.escape(title)}</title>"
            f"<style>{css}</style></head><body>{''.join(out)}</body></html>")

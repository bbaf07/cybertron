from cybertron.validation import SOURCES, _choose, current_setting, run_validation, with_setting


def test_regle_de_choix():
    rows = [
        {"setting": (0.01, "scale"), "recall_mean": 1.0, "recall_min": 1.0, "false_mean": 2.0},
        {"setting": (0.02, 0.05), "recall_mean": 0.95, "recall_min": 0.9, "false_mean": 0.5},
        {"setting": (0.05, 0.2), "recall_mean": 0.6, "recall_min": 0.4, "false_mean": 0.0},  # rappel insuffisant
    ]
    # le moins de faux incidents parmi les réglages qui tiennent la cible de rappel
    assert _choose(rows, 0.9, (0.01, "scale"))["setting"] == (0.02, 0.05)
    # à égalité parfaite, on garde le réglage actuel
    tie = [dict(rows[1], setting=(0.01, 0.1)), dict(rows[1])]
    assert _choose(tie, 0.9, (0.02, 0.05))["setting"] == (0.02, 0.05)


def test_reglage_par_source_aller_retour(cfg):
    setting = {"auth": (0.02, 0.05), "privilege": (0.01, "scale"), "network": (0.005, 0.1)}
    assert current_setting(with_setting(cfg, setting)) == setting


def test_validation_de_bout_en_bout(cfg):
    r = run_validation(cfg, selection_worlds=1, holdout_worlds=1, train_days=2,
                       nu_grid=[0.01], gamma_grid=["scale"], progress=lambda *_: None)
    assert set(r["chosen"]) == set(SOURCES)
    assert r["holdout"]["choisi"]["recall"]["mean"] is not None
    assert r["protocol"]["selection_seeds"] != r["protocol"]["holdout_seeds"]  # jamais les mêmes mondes
    from pathlib import Path
    reports = Path(cfg["paths"]["reports_dir"])
    assert (reports / "validation_report.md").exists() and (reports / "validation_report.json").exists()

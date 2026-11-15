import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cybertron.config import load_config  # noqa: E402
from cybertron.parser import parse_lines  # noqa: E402
from cybertron.simulator import DAY0, LabSimulator, _previous_weekdays  # noqa: E402


@pytest.fixture
def cfg(tmp_path):
    """Configuration isolée : base, journal et modèles dans un dossier temporaire, LLM injoignable."""
    return load_config(overrides={
        "paths": {"data_dir": str(tmp_path), "database": str(tmp_path / "t.db"),
                  "audit_jsonl": str(tmp_path / "audit.jsonl"), "models_dir": str(tmp_path / "models"),
                  "reports_dir": str(tmp_path / "reports")},
        "llm": {"url": "http://127.0.0.1:9", "timeout_seconds": 1},
    })


def line(**fields) -> str:
    return json.dumps(fields)


def ts(seconds: float) -> str:
    t = datetime(2026, 11, 2, 10, 0, tzinfo=timezone.utc) + timedelta(seconds=seconds)
    return t.isoformat().replace("+00:00", "Z")


@pytest.fixture(scope="session")
def lab_data():
    """Petit laboratoire reproductible : 4 jours normaux d'apprentissage, 1 jour de retours, 1 jour de test."""
    def events(sim):
        return list(parse_lines(json.dumps(e) for e in sim.sorted_events()))

    train = LabSimulator(seed=11)
    for day in _previous_weekdays(DAY0, 4):
        train.normal_day(day)
    feedback = LabSimulator(seed=12)
    feedback.normal_day(DAY0 + timedelta(days=3), drift=True)
    feedback.attack_mix(DAY0 + timedelta(days=3), per_type=4)
    test = LabSimulator(seed=13)
    test.normal_day(DAY0 + timedelta(days=4), drift=True)
    test.attack_mix(DAY0 + timedelta(days=4), per_type=4)
    validation = LabSimulator(seed=14)
    validation.normal_day(DAY0 + timedelta(days=2), drift=True)
    validation.attack_mix(DAY0 + timedelta(days=2), per_type=4)
    out = {"train": events(train), "feedback": events(feedback), "test": events(test), "validation": events(validation)}
    # Variantes « nouvelles » (force brute très lente, exfiltration fractionnée), absentes de l'apprentissage
    for name, seed, offset in (("novel_feedback", 15, 8), ("novel_validation", 16, 9), ("novel_test", 17, 10)):
        sim = LabSimulator(seed=seed)
        sim.normal_day(DAY0 + timedelta(days=offset), drift=True)
        sim.attack_mix(DAY0 + timedelta(days=offset), per_type=4)
        sim.novel_mix(DAY0 + timedelta(days=offset), per_variant=2)
        out[name] = events(sim)
    return out

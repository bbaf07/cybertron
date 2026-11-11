import json
import sqlite3

import pytest

from cybertron.config import LabSafetyError, load_config
from cybertron.store import Store


def test_chaine_sha256_integre(tmp_path):
    s = Store(str(tmp_path / "a.db"), str(tmp_path / "a.jsonl"))
    for i in range(5):
        s.append_audit("detection", f"INC-{i}", raw_log={"i": i}, explanation="x")
    res = s.verify_audit()
    assert res == {"ok": True, "records": 5, "problems": []}


def test_modification_sqlite_interdite(tmp_path):
    s = Store(str(tmp_path / "a.db"))
    s.append_audit("detection", "INC-1")
    with pytest.raises(sqlite3.IntegrityError):
        s.conn.execute("UPDATE audit_log SET decision = 'approve'")
    with pytest.raises(sqlite3.IntegrityError):
        s.conn.execute("DELETE FROM audit_log")


def test_alteration_du_fichier_json_detectee(tmp_path):
    s = Store(str(tmp_path / "a.db"), str(tmp_path / "a.jsonl"))
    for i in range(3):
        s.append_audit("human_decision", f"INC-{i}", operator="analyste", decision="approve")
    path = tmp_path / "a.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[1])
    rec["decision"] = "reject"                      # falsification d'une décision
    lines[1] = json.dumps(rec)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    res = s.verify_audit()
    assert not res["ok"] and any("JSON ligne 2" in p for p in res["problems"])


def test_garde_fou_laboratoire():
    with pytest.raises(LabSafetyError):
        load_config(overrides={"lab": {"mode": "production"}})
    with pytest.raises(LabSafetyError):   # LLM distant interdit (SNF-03 : 100 % hors ligne)
        load_config(overrides={"llm": {"url": "https://api.example.com"}})

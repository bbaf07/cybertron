import json

import pytest

from cybertron import auth


@pytest.fixture(autouse=True)
def _reset_failures():
    auth._failures.clear()
    yield
    auth._failures.clear()


def test_mot_de_passe_jamais_stocke_en_clair(cfg):
    auth.add_analyst(cfg, "Analyste.N1", "un-mot-de-passe-solide")
    stored = json.loads(auth.analysts_path(cfg).read_text(encoding="utf-8"))
    assert list(stored) == ["analyste.n1"]                       # identifiant normalisé
    assert "un-mot-de-passe-solide" not in json.dumps(stored)
    assert stored["analyste.n1"]["password"].startswith(f"pbkdf2_sha256${auth.ITERATIONS}$")


def test_connexion_bonne_et_mauvaise(cfg):
    auth.add_analyst(cfg, "analyste.n1", "un-mot-de-passe-solide")
    assert auth.authenticate(cfg, "ANALYSTE.N1", "un-mot-de-passe-solide") == "analyste.n1"
    assert auth.authenticate(cfg, "analyste.n1", "mauvais-mot-de-passe") is None
    assert auth.authenticate(cfg, "inconnu", "un-mot-de-passe-solide") is None


def test_blocage_apres_cinq_echecs(cfg):
    auth.add_analyst(cfg, "analyste.n2", "un-mot-de-passe-solide")
    for _ in range(auth.MAX_FAILURES):
        assert auth.authenticate(cfg, "analyste.n2", "faux") is None
    with pytest.raises(PermissionError):
        auth.authenticate(cfg, "analyste.n2", "un-mot-de-passe-solide")   # même le bon mot de passe attend


def test_regles_de_creation(cfg):
    with pytest.raises(ValueError):
        auth.add_analyst(cfg, "ab", "un-mot-de-passe-solide")         # identifiant trop court
    with pytest.raises(ValueError):
        auth.add_analyst(cfg, "analyste.n3", "court")                  # mot de passe trop court
    auth.add_analyst(cfg, "analyste.n3", "un-mot-de-passe-solide")
    with pytest.raises(ValueError):
        auth.add_analyst(cfg, "analyste.n3", "un-autre-mot-de-passe")  # pas d'écrasement silencieux
    auth.add_analyst(cfg, "analyste.n3", "un-autre-mot-de-passe", replace=True)
    assert auth.authenticate(cfg, "analyste.n3", "un-autre-mot-de-passe") == "analyste.n3"
    assert auth.remove_analyst(cfg, "analyste.n3") and auth.list_analysts(cfg) == []


def test_connexions_scellees_dans_le_journal_d_audit(cfg):
    from cybertron.store import Store
    store = Store(cfg["paths"]["database"], cfg["paths"]["audit_jsonl"])
    auth.add_analyst(cfg, "analyste.n4", "un-mot-de-passe-solide")
    assert auth.authenticate(cfg, "analyste.n4", "faux", store) is None
    assert auth.authenticate(cfg, "analyste.n4", "un-mot-de-passe-solide", store) == "analyste.n4"
    auth.record_logout(store, "analyste.n4")
    logins = store.audit_records(record_type="login")
    assert [r["decision"] for r in logins] == ["failure", "success", "logout"]
    assert all(r["human_operator_id"] == "analyste.n4" for r in logins)
    dump = json.dumps(logins, ensure_ascii=False)
    assert "un-mot-de-passe-solide" not in dump and "faux" not in dump.replace("faux positif", "")
    assert store.verify_audit()["ok"]                     # la chaîne SHA-256 reste intègre

import time

from cybertron.explainer import Explainer

PAYLOAD = {
    "type_attaque": "force brute", "entite": "198.51.100.7", "declencheur": "règle de signature R-BF-01",
    "confiance": 0.91, "variables": [{"variable": "échecs de connexion en 60 s", "valeur": 12, "valeur_normale": "< 5"}],
    "playbook": "Alerte & blocage IP", "action": "IP bloquée (simulation)", "compte_vise": "alice",
}


def test_reponse_fidele_acceptee(cfg):
    ex = Explainer(cfg, known_users={"alice", "bob"})
    ok, _ = ex.validate("L'IP 198.51.100.7 a fait 12 échecs en 60 s sur alice, au-delà de 5. "
                        "La règle R-BF-01 a déclenché le blocage.", PAYLOAD)
    assert ok


def test_anti_invention_ip_nombre_utilisateur(cfg):
    ex = Explainer(cfg, known_users={"alice", "bob"})
    assert ex.validate("L'IP 10.9.9.9 a attaqué.", PAYLOAD) == (False, "adresse IP inventée : 10.9.9.9")
    assert not ex.validate("Il y a eu 37 tentatives.", PAYLOAD)[0]
    assert not ex.validate("Le compte bob est visé.", PAYLOAD)[0]


def test_secours_si_llm_indisponible_et_dans_les_delais(cfg):
    ex = Explainer(cfg, known_users={"alice"})
    start = time.monotonic()
    text, mode, _ = ex.explain(PAYLOAD, budget_seconds=4)
    assert mode.startswith("fallback")
    assert time.monotonic() - start < 3.5
    assert "198.51.100.7" in text and "Alerte & blocage IP" in text
    assert ex.validate(text, PAYLOAD)[0]          # le modèle de phrases n'invente rien non plus


def test_secours_trois_phrases_maximum(cfg):
    text = Explainer(cfg).fallback(PAYLOAD)
    assert text.count(". ") + 1 <= 3


def test_llm_desactive(cfg):
    cfg["llm"]["enabled"] = False
    _, mode, _ = Explainer(cfg).explain(PAYLOAD)
    assert mode == "fallback:désactivé"

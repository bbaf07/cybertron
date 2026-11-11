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


# --------------------------------------------------------------------------- faux serveur LLM local
import json  # noqa: E402
import threading  # noqa: E402
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402


def _fake_llm(text: str, delay: float):
    """Serveur Ollama minimal : répond ``text`` au bout de ``delay`` secondes ; compte les générations finies."""
    finished = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            time.sleep(delay)
            body = json.dumps({"response": text, "done": True}).encode()
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                finished.append(text)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.finished = finished
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_llm_lent_secours_dans_le_budget_sans_couper_la_generation(cfg):
    server = _fake_llm("L'IP 198.51.100.7 a fait 12 échecs.", delay=2.0)
    try:
        ex = Explainer(cfg)
        ex.url = f"http://127.0.0.1:{server.server_port}"
        start = time.monotonic()
        _, mode, _ = ex.explain(PAYLOAD, budget_seconds=1.0)
        assert mode == "fallback:délai"
        assert time.monotonic() - start < 1.4          # le budget est tenu
        # Pendant que la génération finit, l'appel suivant ne fait pas la queue chez le LLM
        t = time.monotonic()
        assert ex.explain(PAYLOAD, budget_seconds=1.0)[1] == "fallback:occupé"
        assert time.monotonic() - t < 0.3
        time.sleep(1.5)
        assert len(server.finished) == 1                # la génération est allée au bout : jamais coupée
    finally:
        server.shutdown()


def test_llm_reponse_rapide_acceptee(cfg):
    server = _fake_llm("L'IP 198.51.100.7 a fait 12 échecs en 60 s. Elle a été bloquée.", delay=0.1)
    try:
        ex = Explainer(cfg, known_users={"alice"})
        ex.url = f"http://127.0.0.1:{server.server_port}"
        text, mode, meta = ex.explain(PAYLOAD, budget_seconds=3.0)
        assert mode == "llm", meta
        assert "198.51.100.7" in text and "12" in text
        assert ex.explain(PAYLOAD, budget_seconds=3.0)[1] == "llm"   # le verrou a bien été libéré
    finally:
        server.shutdown()

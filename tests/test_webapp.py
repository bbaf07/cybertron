"""Interface web Flask + Adminator : comptes et rôles, pages, exports PDF, recherche, flux simulé."""

import json
import re
from pathlib import Path

import pytest
import yaml

from cybertron import auth, dvwa
from cybertron.config import DEFAULT_CONFIG, load_config
from cybertron.store import Store
from cybertron.web import create_app

PASSWORD = "Labo-Test-2026!"


def _config(tmp_path, **extra):
    data = yaml.safe_load(Path(DEFAULT_CONFIG).read_text(encoding="utf-8"))
    data["paths"] = {**data["paths"], "data_dir": str(tmp_path), "database": str(tmp_path / "t.db"),
                     "audit_jsonl": str(tmp_path / "a.jsonl"), "models_dir": str(tmp_path / "models"),
                     "reports_dir": str(tmp_path / "reports"), "connector_status": str(tmp_path / "s.json")}
    data["llm"]["enabled"] = False
    for k, v in extra.items():
        data[k] = {**data.get(k, {}), **v}
    conf = tmp_path / "settings.yaml"
    conf.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
    return load_config(str(conf))


class Browser:
    """Client de test qui se comporte comme un navigateur : cookies, jeton CSRF, redirections."""

    def __init__(self, app):
        self.c = app.test_client()

    def token(self):
        """Jeton CSRF lu dans la page courante (connecté : Contrôle ; sinon : connexion ou inscription)."""
        html = self.c.get("/control", follow_redirects=True).get_data(as_text=True)
        return re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)

    def post(self, url, data=None, follow=True, **kw):
        data = dict(data or {})
        data["csrf_token"] = self.token()
        return self.c.post(url, data=data, follow_redirects=follow, **kw)

    def get(self, url, **kw):
        return self.c.get(url, follow_redirects=kw.pop("follow", True), **kw)

    def signup(self, name, password=PASSWORD):
        return self.post("/signup", {"username": name, "password": password})

    def signin(self, name, password=PASSWORD):
        return self.post("/signin", {"username": name, "password": password})


@pytest.fixture
def web(tmp_path):
    cfg = _config(tmp_path)
    app = create_app(cfg)
    app.testing = True
    return app, cfg


def _inject_demo(app, cfg, user="x"):
    from cybertron.injection import inject
    from cybertron.labnet import lab_networks
    hub = app.config["HUB"]
    return inject(hub.agent, dvwa.demo_lines("sqli"), user, "test", networks=lab_networks(cfg))


def test_acces_sans_compte_renvoie_vers_l_inscription_et_premier_compte_admin(web):
    app, cfg = web
    b = Browser(app)
    page = b.get("/control")
    assert "Créer le premier compte" in page.get_data(as_text=True)
    page = b.signup("premier.admin")
    assert page.status_code == 200 and "Compte créé : vous êtes administrateur" in page.get_data(as_text=True)
    assert auth.role_of(cfg, "premier.admin") == "admin"
    assert 'viewport' in page.get_data(as_text=True)                 # base du responsive


def test_inscription_simple_deux_champs_et_role_utilisateur(web):
    app, cfg = web
    Browser(app).signup("chef")
    b = Browser(app)
    form = b.get("/signup").get_data(as_text=True)
    assert form.count("<input") - form.count('type="hidden"') == 2   # identifiant + mot de passe, rien d'autre
    assert "trop court" in b.signup("jean", "court").get_data(as_text=True)
    ok = b.signup("jean.dupont").get_data(as_text=True)
    assert "Compte créé" in ok and auth.role_of(cfg, "jean.dupont") == "user"
    assert auth.ROLE_LABELS["user"] in ok


def test_inscription_peut_etre_fermee(tmp_path):
    cfg = _config(tmp_path, web={"allow_signup": False})
    app = create_app(cfg)
    Browser(app).signup("chef")
    assert Browser(app).c.get("/signup").status_code == 404


def test_pages_protegees_et_csrf(web):
    app, cfg = web
    Browser(app).signup("chef")
    anon = app.test_client()
    assert anon.get("/audit").status_code == 302 and "/signin" in anon.get("/audit").headers["Location"]
    assert anon.get("/api/state").status_code == 401
    b = Browser(app)
    b.signin("chef")
    assert b.c.post("/actions/retrain", data={}).status_code == 400            # pas de jeton : refusé
    assert b.c.post("/actions/stream", json={"op": "step"}).status_code == 400


def test_utilisateur_simple_ne_peut_rien_decider_et_admin_le_promeut_analyste(web):
    app, cfg = web
    Browser(app).signup("chef")
    res = _inject_demo(app, cfg)
    assert res["incidents"]
    store = app.config["HUB"].store
    jean = Browser(app)
    jean.signup("jean.dupont")
    r = jean.post("/actions/inject", {"scenario": "exfiltration"})
    assert "réservée aux analystes" in r.get_data(as_text=True)
    assert not store.audit_records("injection", None)[1:]                          # rien d'ajouté par jean
    assert jean.get("/admin/users", follow=False).status_code == 403
    # l'admin promeut jean
    chef = Browser(app)
    chef.signin("chef")
    users = chef.get("/admin/users").get_data(as_text=True)
    assert "jean.dupont" in users
    r = chef.post("/admin/users/jean.dupont/role", {"role": "analyst"})
    assert "Rôle de jean.dupont : Analyste" in r.get_data(as_text=True)
    assert auth.role_of(cfg, "jean.dupont") == "analyst" and auth.can_analyze("analyst")
    # le changement est immédiat (session déjà ouverte) et scellé dans l'audit
    r = jean.post("/actions/inject", {"scenario": "exfiltration", "ip": "10.0.1.15"})
    assert "événement(s) injecté(s)" in r.get_data(as_text=True)
    kinds = [(a["record_type"], a["decision"]) for a in store.audit_records("account")]
    assert ("account", "role_change") in kinds and ("account", "signup") in kinds
    assert store.verify_audit()["ok"]
    # puis le retire
    chef.post("/admin/users/jean.dupont/role", {"role": "user"})
    r = jean.post("/actions/inject", {"scenario": "exfiltration", "ip": "10.0.1.15"})
    assert "réservée aux analystes" in r.get_data(as_text=True)


def test_dernier_admin_protege_et_suppression(web):
    app, cfg = web
    chef = Browser(app)
    chef.signup("chef")
    r = chef.post("/admin/users/chef/role", {"role": "user"})
    assert "dernier administrateur" in r.get_data(as_text=True) and auth.role_of(cfg, "chef") == "admin"
    assert "propre compte" in chef.post("/admin/users/chef/delete").get_data(as_text=True)
    r = chef.post("/admin/users/create", {"username": "ana.lyste", "password": PASSWORD, "role": "analyst"})
    assert "Compte ana.lyste créé" in r.get_data(as_text=True)
    chef.post("/admin/users/ana.lyste/delete")
    assert auth.role_of(cfg, "ana.lyste") is None


def test_comptes_anterieurs_aux_roles_restent_analystes(tmp_path):
    cfg = _config(tmp_path)
    path = auth.analysts_path(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"vieux": {"password": auth.hash_password(PASSWORD), "created_at": "2026-01-01T00:00:00Z"}}),
                    encoding="utf-8")
    assert auth.role_of(cfg, "vieux") == "analyst" and auth.list_analysts(cfg) == ["vieux"]
    assert auth.authenticate(cfg, "vieux", PASSWORD) == "vieux"


def test_toutes_les_pages_s_affichent_et_les_boutons_du_haut_menent_aux_sections(web):
    app, cfg = web
    b = Browser(app)
    b.signup("chef")
    _inject_demo(app, cfg)
    for url in ("/control", "/investigation", "/analysis", "/audit", "/audit?verify=1", "/reports", "/system",
                "/admin/users"):
        r = b.get(url)
        assert r.status_code == 200, url
    html = b.get("/control").get_data(as_text=True)
    for target in ("/investigation", "/analysis", "/audit", "/reports", "/system", "/admin/users", "/control"):
        assert f'href="{target}' in html, target                       # menu latéral et boutons du haut
    for anchor in ('id="incidents"', 'id="inject"', 'id="kpis"', 'href="#incidents"', 'href="#inject"'):
        assert anchor in html
    assert 'href="/investigation?f=pending"' in html                      # cloche et bouton Valider
    assert b.get("/introuvable").status_code == 404


def test_dossier_d_enquete_et_decision_humaine(web):
    app, cfg = web
    b = Browser(app)
    b.signup("chef")
    res = _inject_demo(app, cfg)
    inc = res["incidents"][0]
    page = b.get(f"/investigation?inc={inc}").get_data(as_text=True)
    assert inc in page and "Rapport PDF" in page and f"/export/incident/{inc}.pdf" in page


def test_exports_pdf(web):
    app, cfg = web
    b = Browser(app)
    b.signup("chef")
    inc = _inject_demo(app, cfg)["incidents"][0]
    for url in (f"/export/incident/{inc}.pdf", "/export/summary.pdf", "/export/audit.pdf",
                "/export/audit.pdf?type=detection", f"/export/audit.pdf?inc={inc}"):
        r = b.get(url)
        assert r.status_code == 200 and r.mimetype == "application/pdf" and r.data.startswith(b"%PDF"), url
        assert "attachment" in r.headers["Content-Disposition"]
    assert b.get(f"/export/incident/{inc}.md").data.startswith(b"#")
    assert b.get("/export/audit.csv").mimetype == "text/csv"
    assert json.loads(b.get("/export/audit.json").data)
    assert b.get("/export/incident/INC-INCONNU.pdf").status_code == 404
    assert b.get("/export/report/..%2F..%2Fetc%2Fpasswd.pdf").status_code == 404
    # un rapport de mesures déposé dans reports_dir apparaît dans la page et s'exporte en PDF
    reports = Path(cfg["paths"]["reports_dir"])
    reports.mkdir(parents=True, exist_ok=True)
    (reports / "mesure_test.md").write_text("# Mesure de test\n\n| a | b |\n|---|---|\n| 1 | **2** |\n\n- point → ok\n", encoding="utf-8")
    assert "Mesure de test" in b.get("/reports").get_data(as_text=True)
    r = b.get("/export/report/mesure_test.pdf")
    assert r.data.startswith(b"%PDF")
    # le lecteur peut aussi exporter : les exports ne sont pas réservés aux analystes
    jean = Browser(app)
    jean.signup("jean.dupont")
    assert jean.get("/export/summary.pdf").data.startswith(b"%PDF")


def test_pdf_markdown_symboles_hors_latin1():
    from cybertron.pdf import markdown_to_pdf, pdf_safe
    assert pdf_safe("a → b ≥ 3 ✓") == "a -> b >= 3 v"
    pdf = markdown_to_pdf("# Titre é à ç\n\nTexte **gras** et `code` → fin.\n\n> citation\n\n1. un\n2. deux\n", "T")
    assert pdf.startswith(b"%PDF")


def test_recherche_et_autocompletion(web):
    app, cfg = web
    b = Browser(app)
    b.signup("chef")
    inc = _inject_demo(app, cfg)["incidents"][0]
    r = b.get("/api/search?q=audit").get_json()["results"]
    assert any(x["kind"] == "page" and x["href"] == "/audit" for x in r)
    entity = dvwa.ATTACKER[:8]
    r = b.get(f"/api/search?q={entity}").get_json()["results"]
    assert any(x["kind"] == "incident" and inc in x["href"] for x in r)
    assert [i["value"] for i in b.get(f"/api/suggest?kind=incident&q={inc[:6].lower()}").get_json()["items"]] == [inc]
    assert b.get(f"/api/suggest?kind=entity&q={entity}").get_json()["items"][0]["value"] == dvwa.ATTACKER
    assert b.get("/api/suggest?kind=user&q=ch").get_json()["items"][0]["value"] == "chef"
    jean = Browser(app)
    jean.signup("jean.dupont")
    assert jean.get("/api/suggest?kind=user&q=ch").get_json()["items"] == []        # comptes : admin seulement
    assert 'data-suggest="incident"' in b.get("/audit").get_data(as_text=True)


def test_flux_simule_par_lots_reserve_aux_analystes(tmp_path):
    cfg = _config(tmp_path)
    lines = [json.dumps({"type": "auth", "timestamp": f"2026-11-02T10:00:{n:02d}Z", "user": "alice", "src_ip": "10.0.1.15",
                         "status": "failure"}) for n in range(40)]
    (tmp_path / "live_stream.jsonl").write_text("\n".join(lines), encoding="utf-8")
    app = create_app(cfg)
    chef = Browser(app)
    chef.signup("chef")
    tok = chef.token()
    r = chef.c.post("/actions/stream", json={"op": "step", "n": 20}, headers={"X-CSRF-Token": tok})
    d = r.get_json()
    assert r.status_code == 200 and d["ingested"] == 20 and d["pos"] == 20 and d["total"] == 40
    d = chef.c.post("/actions/stream", json={"op": "all"}, headers={"X-CSRF-Token": tok}).get_json()
    assert d["pos"] == 40 and d["done"]
    jean = Browser(app)
    jean.signup("jean.dupont")
    r = jean.c.post("/actions/stream", json={"op": "step"}, headers={"X-CSRF-Token": jean.token()})
    assert r.status_code == 403


def test_deconnexion_et_cookie_de_session(web):
    app, cfg = web
    b = Browser(app)
    b.signup("chef")
    assert b.get("/control").status_code == 200
    b.post("/signout")
    assert b.c.get("/control").status_code == 302
    r = b.signin("chef", "mauvais-mot-de-passe")
    assert "incorrect" in r.get_data(as_text=True)
    assert b.signin("chef").status_code == 200 and b.c.get("/control").status_code == 200


def test_accueil_date_et_message_de_bienvenue(web):
    app, cfg = web
    b = Browser(app)
    b.signup("chef")
    _inject_demo(app, cfg)
    html = b.get("/control").get_data(as_text=True)
    from cybertron.web.present import today_fr
    assert today_fr() in html and "Bon retour, <span class=\"accent\">chef</span>" in html
    assert "incident" in html.split("hero-sub")[1][:400]


def test_enquete_change_le_dossier_sans_recharger_la_liste(web):
    app, cfg = web
    b = Browser(app)
    b.signup("chef")
    from cybertron.injection import inject
    from cybertron.labnet import lab_networks
    agent = app.config["HUB"].agent
    inject(agent, dvwa.demo_lines("sqli"), "x", "t", networks=lab_networks(cfg))
    from cybertron.injection import scenarios_from_config
    events = scenarios_from_config(cfg).generate("exfiltration", ip="10.0.1.15")
    inject(agent, [json.dumps(e) for e in events], "x", "t")
    ids = [i["incident_id"] for i in app.config["HUB"].store.list_incidents()]
    assert len(ids) >= 2
    page = b.get(f"/investigation?inc={ids[0]}").get_data(as_text=True)
    assert page.count("data-swap-link") == len(ids) and 'id="dossier" data-inc="%s"' % ids[0] in page
    # le clic récupère la même page ; le dossier à droite change, la liste reste présente dans la réponse
    other = b.c.get(f"/investigation?inc={ids[1]}", headers={"X-Requested-With": "fetch"}).get_data(as_text=True)
    assert 'id="dossier" data-inc="%s"' % ids[1] in other and other.count("data-swap-link") == len(ids)
    assert "data-swap" in other or "Rapport post-incident" in other


def test_tableau_de_bord_graphes_et_schema(web):
    app, cfg = web
    b = Browser(app)
    b.signup("chef")
    _inject_demo(app, cfg)
    html = b.get("/control").get_data(as_text=True)
    for marker in ('id="schema"', "Comment CyberTron protège le serveur", 'class="viz pipeline"', "animateMotion",
                   'id="activite"', "line-draw", 'id="repartition"', "donut-seg", 'id="types"', 'class="hbars"',
                   'id="decisions"', 'id="performance"', 'class="ct-intro"'):
        assert marker in html, marker


def test_courbe_lissee_ne_passe_jamais_sous_zero():
    from cybertron.web.present import _smooth
    import re
    d = _smooth([(0, 100), (10, 0), (20, 100), (30, 100), (40, 0)])
    ys = [float(v) for v in re.findall(r"[\d.]+ ([\d.]+)", d)]
    assert ys and max(ys) <= 100 and min(ys) >= 0

"""Améliorations de Momo : journaux HTTP Apache/DVWA, signatures web, matrice de décision graduée,
explication de secours, ML HTTP et playbooks de blocage (simulé et réel, commandes simulées)."""

from datetime import timezone
from pathlib import Path
from urllib.parse import quote

import pytest

from cybertron.connector import apache_record, apache_records, syslog_records
from cybertron.features import FeatureEngine
from cybertron.parser import ParseError, parse_record
from cybertron.signatures import SignatureEngine

FIX = Path(__file__).parent / "fixtures"
UTC = timezone.utc
ATT, ADMIN = "192.168.20.10", "192.168.20.50"


def apache(path, ip=ATT, sec=0, status=200, method="GET", ua="Mozilla/5.0"):
    m, s = divmod(sec, 60)
    h, m = divmod(m, 60)
    return (f'{ip} - - [28/Nov/2026:{10 + h:02d}:{m:02d}:{s:02d} +0100] "{method} {path} HTTP/1.1" {status} 512 '
            f'"-" "{ua}"')


def distant(path, **kw):
    """Ligne Apache relayée par rsyslog dans /var/log/cybertron/distant.log."""
    return "2026-11-28T10:00:00+01:00 dvwa apache-access: " + apache(path, **kw)


def web_features(lines, cfg=None):
    from cybertron.features import engine_from_config
    eng = engine_from_config(cfg) if cfg else FeatureEngine()
    out = []
    for ln in lines:
        rec = apache_record(ln)
        ev = parse_record(rec)
        out.append(eng.compute(ev))
    return out


# --------------------------------------------------------------------------- parseur HTTP
def test_apache_combined_brut_et_relaye_par_rsyslog():
    r = apache_record(apache("/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit", sec=5))
    assert r["type"] == "http" and r["src_ip"] == ATT and r["method"] == "GET" and r["status"] == 200
    assert r["timestamp"] == "2026-11-28T09:00:05.000Z"          # +0100 converti en UTC
    assert r["path"] == "/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit"
    s = syslog_records(distant("/dvwa/index.php"), tz=UTC)
    assert len(s) == 1 and s[0]["type"] == "http" and s[0]["host"] == "dvwa" and s[0]["syslog_tag"] == "apache-access"
    ev = parse_record(s[0])
    assert ev.type == "http" and ev.fields["bytes"] == 512


def test_apache_vhost_et_taille_tiret():
    r = apache_record('dvwa.lab:80 192.168.20.10 - - [28/Nov/2026:10:00:00 +0100] "POST /dvwa/login.php HTTP/1.1" 302 -')
    assert r["vhost"] == "dvwa.lab" and r["bytes"] == 0 and r["method"] == "POST"


def test_apache_ligne_illisible_rejetee_sans_arret():
    with pytest.raises(ParseError):
        apache_records("ceci n'est pas une ligne apache")
    assert apache_records("   ") is None
    with pytest.raises(ParseError):
        parse_record({"type": "http", "timestamp": "2026-11-28T10:00:00Z", "src_ip": "pas-une-ip", "method": "GET",
                      "path": "/", "status": 200})


def test_connecteur_lit_la_fixture_dvwa(tmp_path):
    from cybertron.config import load_config
    from cybertron.connector import RealLogConnector
    cfg = load_config(overrides={"paths": {"data_dir": str(tmp_path)}, "connector": {
        "enabled": True, "sources": {"auth": {"enabled": False, "path": "x"},
                                     "distant": {"type": "syslog", "path": str(FIX / "dvwa_distant.log"),
                                                 "enabled": True}}}})
    conn = RealLogConnector(cfg)
    recs = conn.read_all()
    assert len(recs) == 22 and all(r["type"] == "http" for r in recs)
    st = conn.status()["sources"][0]
    assert st["ignored"] == 1 and st["rejected"] == 0                 # la ligne CRON est ignorée


# --------------------------------------------------------------------------- signatures
def detections(path, n=1, **kw):
    feats = web_features([apache(path, sec=i, **kw) for i in range(n)])
    return SignatureEngine({"signatures": {}}).evaluate("http", feats[-1])


@pytest.mark.parametrize("payload", [
    "1%27+OR+%271%27%3D%271", "1' or 1=1-- -", "1 UNION SELECT user, password FROM users#",
    "1%27%20union%20all%20select%20null,version()--", "admin%27--", "1' AND SLEEP(5)#",
    "%2527%20or%201%3D1", "1' and extractvalue(1,concat(0x7e,@@version))#",
])
def test_sqli_detectee(payload):
    d = detections(f"/dvwa/vulnerabilities/sqli/?id={quote(payload, safe='%')}&Submit=Submit")
    assert [x.trigger for x in d] == ["R-WEB-SQLI"] and d[0].attack_type == "sql_injection"
    assert d[0].key_vars["endpoint"]["value"] == "/dvwa/vulnerabilities/sqli/"


@pytest.mark.parametrize("payload", [
    "%3Cscript%3Ealert(1)%3C/script%3E", "<img src=x onerror=alert(document.cookie)>",
    "%3Csvg%2Fonload%3Dalert%281%29%3E", "<a href=\"javascript:alert(1)\">x</a>", "<ScRiPt>prompt(1)</sCrIpT>",
])
def test_xss_reflechi_detecte(payload):
    d = detections(f"/dvwa/vulnerabilities/xss_r/?name={quote(payload, safe='%')}")
    assert d and d[0].trigger == "R-WEB-XSS" and d[0].attack_type == "xss_reflected"


@pytest.mark.parametrize("query", [
    "name=O%27Brien", "name=select+a+product", "name=a+%3C+b+et+c+%3E+d", "id=3&Submit=Submit",
    "q=union+des+consommateurs", "q=l%27or+et+l%27argent", "q=from+paris+to+lyon", "page=include.php",
    "comment=j%27aime+le+select+de+la+page", "name=x%3Dy+and+z",
])
def test_requetes_normales_sans_faux_positif(query):
    assert detections(f"/dvwa/vulnerabilities/xss_r/?{query}") == []


def test_force_brute_page_connexion():
    url = "/dvwa/vulnerabilities/brute/?username=admin&password=p{}&Login=Login"
    feats = web_features([apache(url.format(i), sec=i * 2) for i in range(12)])
    eng = SignatureEngine({"signatures": {}})
    assert eng.evaluate("http", feats[8]) == []                       # 9 tentatives : sous le seuil (10)
    d = eng.evaluate("http", feats[9])
    assert d[0].trigger == "R-WEB-BF" and d[0].attack_type == "brute_force" and d[0].key_vars["user"]["value"] == "admin"
    # formulaire principal de DVWA (POST /login.php, réponse 302)
    post = web_features([apache("/dvwa/login.php", sec=i, method="POST", status=302) for i in range(10)])
    assert eng.evaluate("http", post[-1])[0].trigger == "R-WEB-BF"


def test_navigation_normale_et_connexions_espacees_sans_alerte():
    pages = ["/dvwa/index.php", "/dvwa/vulnerabilities/sqli/?id=2&Submit=Submit", "/dvwa/dvwa/css/main.css"]
    feats = web_features([apache(pages[i % 3], sec=i * 3) for i in range(40)]
                         + [apache("/dvwa/login.php", method="POST", status=302, sec=200 + i * 90) for i in range(5)])
    eng = SignatureEngine({"signatures": {}})
    assert all(eng.evaluate("http", f) == [] for f in feats)


def test_signatures_web_desactivables():
    eng = SignatureEngine({"signatures": {"R-WEB-SQLI": {"enabled": False}}})
    f = web_features([apache("/dvwa/vulnerabilities/sqli/?id=1%27+or+1=1--")])[0]
    assert eng.evaluate("http", f) == []


def test_variables_http_scan_et_lfi():
    scan = web_features([apache(f"/dvwa/{w}.php", sec=i, status=404) for i, w in
                         enumerate(["admin", "backup", "config", "db", "old", "test", "phpinfo", "shell"])])[-1]
    assert scan["not_found_60s"] == 8 and scan["distinct_paths_60s"] == 8 and scan["error_ratio_60s"] == 1.0
    lfi = web_features([apache("/dvwa/vulnerabilities/fi/?page=..%2F..%2F..%2F..%2Fetc%2Fpasswd")])[0]
    assert lfi["traversal_depth"] == 4 and lfi["endpoint"] == "/dvwa/vulnerabilities/fi/"

"""Trafic DVWA de répétition : lignes Apache au format reçu par rsyslog (``/var/log/cybertron/distant.log``).

Sert aux tests et à répéter la démonstration sans les VM : navigation normale (apprentissage du ML) et
attaques du laboratoire (SQLi, XSS, force brute, scan de répertoires, inclusion de fichier). Ce module
n'envoie aucune requête : il écrit seulement du texte, identique à ce que produit l'Apache de DVWA (VM3).
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

ATTACKER = "192.168.20.10"            # VM1
VISITORS = ["192.168.20.50", "192.168.20.51", "192.168.20.52"]
START = datetime(2026, 11, 28, 9, 0, tzinfo=timezone.utc)
UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
ASSETS = ["/dvwa/dvwa/css/main.css", "/dvwa/dvwa/js/dvwaPage.js", "/dvwa/dvwa/images/logo.png",
          "/dvwa/favicon.ico"]
PAGES = [
    ("/dvwa/index.php", None), ("/dvwa/instructions.php", None), ("/dvwa/about.php", None),
    ("/dvwa/security.php", None), ("/dvwa/vulnerabilities/sqli/", "id={n}&Submit=Submit"),
    ("/dvwa/vulnerabilities/xss_r/", "name={name}"), ("/dvwa/vulnerabilities/fi/", "page=file{f}.php"),
    ("/dvwa/vulnerabilities/exec/", None), ("/dvwa/vulnerabilities/brute/", None),
]
NAMES = ["alice", "bob", "charlie", "Marie", "O%27Brien", "jean+pierre", "test"]


def line(ts: datetime, ip: str, method: str, path: str, status: int = 200, size: int = 4200, ua: str = UA,
         host: str = "dvwa") -> str:
    local = ts.astimezone(timezone(timedelta(hours=1)))
    return (f"{local.isoformat(timespec='seconds')} {host} apache-access: {ip} - - "
            f"[{local.strftime('%d')}/{local.strftime('%b')}/{local.year}:{local.strftime('%H:%M:%S')} +0100] "
            f'"{method} {path} HTTP/1.1" {status} {size} "http://192.168.20.2/dvwa/index.php" "{ua}"')


def normal_lines(sessions: int = 60, seed: int = 7, start: datetime = START) -> list[str]:
    """Navigation normale : connexion, pages, ressources statiques, usage normal des modules DVWA."""
    r = random.Random(seed)
    out, t = [], start
    for _ in range(sessions):
        ip = r.choice(VISITORS)
        t += timedelta(seconds=r.randint(30, 400))
        out += [line(t, ip, "GET", "/dvwa/login.php", 200, 1523),
                line(t + timedelta(seconds=r.randint(3, 9)), ip, "POST", "/dvwa/login.php", 302, 0)]
        t += timedelta(seconds=10)
        for _ in range(r.randint(3, 12)):
            page, query = r.choice(PAGES)
            if query:
                page += "?" + query.format(n=r.randint(1, 5), name=r.choice(NAMES), f=r.randint(1, 3))
            out.append(line(t, ip, "GET", page, 200, r.randint(3000, 8000)))
            for asset in r.sample(ASSETS, r.randint(1, 3)):
                status = 404 if asset.endswith("favicon.ico") else 200
                out.append(line(t + timedelta(milliseconds=300), ip, "GET", asset, status, 300))
            t += timedelta(seconds=r.randint(4, 40))
        out.append(line(t, ip, "GET", "/dvwa/logout.php", 302, 0))
    return out


def attack_lines(start: datetime = START + timedelta(hours=6), ip: str = ATTACKER) -> dict[str, list[str]]:
    """Attaques de la démonstration, par nom : connues (signatures) et inconnues (ML)."""
    t = start
    words = ["admin", "backup", "config", "db", "old", "test", "phpinfo", "shell", "upload", "private",
             "secret", "install", "setup", "wp-admin", "cgi-bin", "server-status", "tmp", ".git/HEAD",
             ".env", "dump.sql"]
    return {
        "sqli": [line(t, ip, "GET", "/dvwa/vulnerabilities/sqli/?id=" + quote("1' OR '1'='1") + "&Submit=Submit")],
        "xss": [line(t + timedelta(minutes=2), ip, "GET",
                     "/dvwa/vulnerabilities/xss_r/?name=" + quote("<script>alert(document.cookie)</script>"))],
        "brute_force": [line(t + timedelta(minutes=4, seconds=i), ip, "GET",
                             f"/dvwa/vulnerabilities/brute/?username=admin&password=pass{i}&Login=Login",
                             ua="Mozilla/5.0 (Hydra)") for i in range(15)],
        "scan": [line(t + timedelta(minutes=8, milliseconds=200 * i), ip, "GET", f"/dvwa/{w}", 404, 290,
                      ua="gobuster/3.6") for i, w in enumerate(words)],
        "lfi": [line(t + timedelta(minutes=12), ip, "GET",
                     "/dvwa/vulnerabilities/fi/?page=" + quote("../../../../../../etc/passwd", safe=""))],
        "atypique": [line(t + timedelta(minutes=16), ip, "GET",
                          "/dvwa/vulnerabilities/fi/?page=" + quote("....//....//etc/hosts%00", safe=""))],
    }


DEMOS = {
    "demo": "Démo complète : SQLi, XSS, force brute, puis LFI (inconnue)",
    "sqli": "Injection SQL (signature)",
    "xss": "XSS réfléchi (signature)",
    "brute_force": "Force brute sur la page de connexion (signature)",
    "scan": "Scan de répertoires (inconnue, ML)",
    "lfi": "Inclusion de fichier, LFI (inconnue, ML)",
    "atypique": "Charge atypique (ML, risque modéré : validation humaine)",
}
DEMO_SEQUENCE = ["sqli", "xss", "brute_force", "lfi"]


def demo_lines(name: str, ip: str = ATTACKER, start: datetime | None = None) -> list[str]:
    """Événements JSON d'une attaque de démonstration, maintenant : mêmes lignes Apache que DVWA, passées par
    le même parseur que ``distant.log`` (pour l'injection depuis le tableau de bord)."""
    import json

    from .connector import syslog_records
    if name not in DEMOS:
        raise ValueError(f"démonstration inconnue : {name}")
    attacks = attack_lines(start=start or datetime.now(timezone.utc).replace(microsecond=0), ip=ip)
    out = []
    for part in (DEMO_SEQUENCE if name == "demo" else [name]):
        for raw in attacks[part]:
            out += [json.dumps(r, ensure_ascii=False) for r in syslog_records(raw, tz=timezone.utc) or []]
    return out


def write_rehearsal(out_dir: str | Path) -> dict[str, Path]:
    """Écrit dvwa_normal.log (apprentissage) et dvwa_attaques.log (démonstration) dans ``out_dir``."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    normal, attacks = out / "dvwa_normal.log", out / "dvwa_attaques.log"
    normal.write_text("\n".join(normal_lines()) + "\n", encoding="utf-8")
    attacks.write_text("\n".join(x for v in attack_lines().values() for x in v) + "\n", encoding="utf-8")
    return {"normal": normal, "attaques": attacks}

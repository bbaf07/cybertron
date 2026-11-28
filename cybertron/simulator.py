"""Simulation des journaux de laboratoire (hypothèse A1 : l'équipe simule elle-même les données).

Trois sources (doc. technique §4.1) :
  * ``auth``      : connexions (utilisateur, IP source, statut) ;
  * ``privilege`` : commandes à privilèges (sudo/su, niveau requis, accordé ou refusé) ;
  * ``network``   : flux réseau résumés (IP source/destination, port, octets, nombre de requêtes).

Chaque ligne porte une vérité terrain (``label`` et ``scenario_id``) qui sert uniquement à mesurer
le rappel et les faux positifs : le parseur la met de côté et elle n'est jamais utilisée pour décider.

Toutes les adresses sont fictives : réseau interne 10.0.0.0/8 et plages de documentation
192.0.2.0/24 (sites web légitimes), 198.51.100.0/24 (attaquants) et 203.0.113.0/24 (exfiltration).
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

EMPLOYEES = {
    "alice": "10.0.1.11", "bob": "10.0.1.12", "carol": "10.0.1.13", "david": "10.0.1.14",
    "emma": "10.0.1.15", "farid": "10.0.1.16", "gina": "10.0.1.17", "hugo": "10.0.1.18",
    "ines": "10.0.1.19", "jules": "10.0.1.20",
}
ADMINS = {"admin_paul": "10.0.2.10", "admin_lea": "10.0.2.11"}
SERVERS = {"web": "10.0.3.10", "db": "10.0.3.20", "files": "10.0.3.30"}
DNS_SERVER = "10.0.0.53"
BACKUP_HOST = "10.0.5.20"
VPN_GATEWAY = "10.0.9.1"
SERVICE_BACKUP = "svc_backup"

KNOWN_USERS = sorted(list(EMPLOYEES) + list(ADMINS) + [SERVICE_BACKUP])

ADMIN_COMMANDS = [
    "sudo systemctl restart nginx", "sudo apt update", "sudo journalctl -u sshd",
    "sudo systemctl status postgresql", "sudo docker ps", "sudo tail /var/log/syslog",
    "sudo chown www-data /srv/app", "sudo ufw status",
]
USER_COMMANDS = ["su - appuser", "sudo -l"]
BACKUP_COMMANDS = ["sudo rsync -a /srv /backup", "sudo pg_dump appdb", "sudo tar czf /backup/etc.tgz /etc"]
SENSITIVE_COMMANDS = [
    "sudo cat /etc/shadow", "sudo useradd -o -u 0 support", "sudo visudo", "sudo chmod 4755 /bin/bash",
    "sudo passwd root", "sudo iptables -F", "sudo crontab -e", "su root", "sudo usermod -aG sudo carol",
    "sudo systemctl stop auditd",
]
LEGIT_WEB = [f"192.0.2.{i}" for i in range(10, 60)]


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class LabSimulator:
    """Générateur reproductible (graine fixe) de journées de laboratoire."""

    def __init__(self, seed: int = 0):
        self.r = random.Random(seed)
        self.events: list[dict] = []
        self._scenario_counter = 0

    # ------------------------------------------------------------------ outils
    def _add(self, kind: str, t: datetime, label: str = "normal", scenario_id: str = "normal", **fields):
        event = {"type": kind, "timestamp": _iso(t), **fields, "label": label, "scenario_id": scenario_id}
        self.events.append(event)

    def _new_scenario(self, label: str) -> str:
        self._scenario_counter += 1
        return f"{label}-{self._scenario_counter:03d}"

    def _rand_time(self, day: datetime, start_h: float, end_h: float) -> datetime:
        return day + timedelta(seconds=self.r.uniform(start_h * 3600, end_h * 3600))

    # --------------------------------------------------------------- normal
    def normal_day(self, day: datetime, drift: bool = False) -> None:
        """Activité normale d'une journée. ``drift`` ajoute des comportements légitimes
        absents de la base d'apprentissage (sauvegarde nocturne, VPN) : ils servent à
        montrer l'intérêt du retour analyste (SF-06)."""
        r = self.r
        # Connexions des employés et administrateurs
        for user, ip in {**EMPLOYEES, **ADMINS}.items():
            for _ in range(r.randint(2, 4)):
                t = self._rand_time(day, 7.5, 18.5)
                if r.random() < 0.08:  # faute de frappe
                    for _ in range(r.choice([1, 1, 1, 2])):
                        self._add("auth", t, user=user, src_ip=ip, status="failure")
                        t += timedelta(seconds=r.uniform(3, 12))
                self._add("auth", t, user=user, src_ip=ip, status="success")

        # Commandes à privilèges
        for admin in ADMINS:
            for _ in range(r.randint(4, 12)):
                t = self._rand_time(day, 8, 18)
                granted = r.random() > 0.01
                self._add("privilege", t, user=admin, command=r.choice(ADMIN_COMMANDS),
                          required_level="root", granted=granted)
        for user in EMPLOYEES:
            if r.random() < 0.3:
                t = self._rand_time(day, 9, 17)
                self._add("privilege", t, user=user, command=r.choice(USER_COMMANDS),
                          required_level="user", granted=True)

        # Trafic réseau (flux résumés)
        for user, ip in EMPLOYEES.items():
            for minute in range(8 * 60, 18 * 60):
                if r.random() > 0.25:
                    continue
                base = day + timedelta(minutes=minute)
                for _ in range(r.randint(1, 2)):
                    self._add("network", base + timedelta(seconds=r.uniform(0, 59)), src_ip=ip,
                              dst_ip=r.choice(LEGIT_WEB), dst_port=r.choice([443, 443, 443, 80]), protocol="tcp",
                              bytes_out=r.randint(400, 60_000), bytes_in=r.randint(2_000, 900_000),
                              requests=r.randint(1, 15))
                self._add("network", base + timedelta(seconds=r.uniform(0, 59)), src_ip=ip, dst_ip=DNS_SERVER,
                          dst_port=53, protocol="udp", bytes_out=r.randint(60, 300), bytes_in=r.randint(80, 500),
                          requests=r.randint(1, 4))
        for admin_ip in ADMINS.values():
            for minute in range(8 * 60, 18 * 60):
                if r.random() < 0.08:
                    self._add("network", day + timedelta(minutes=minute, seconds=r.uniform(0, 59)), src_ip=admin_ip,
                              dst_ip=r.choice(list(SERVERS.values())), dst_port=22, protocol="tcp",
                              bytes_out=r.randint(1_000, 80_000), bytes_in=r.randint(1_000, 200_000),
                              requests=r.randint(1, 6))
        for minute in range(0, 24 * 60):  # application web -> base de données, en continu
            self._add("network", day + timedelta(minutes=minute, seconds=r.uniform(0, 59)), src_ip=SERVERS["web"],
                      dst_ip=SERVERS["db"], dst_port=5432, protocol="tcp", bytes_out=r.randint(5_000, 120_000),
                      bytes_in=r.randint(10_000, 400_000), requests=r.randint(15, 70))

        if drift:
            self._drift(day)

    def _drift(self, day: datetime) -> None:
        r = self.r
        # 1) Sauvegarde nocturne : commandes root hors heures ouvrées par un compte de service
        t = self._rand_time(day, 1.8, 2.3)
        for _ in range(r.randint(3, 6)):
            self._add("privilege", t, scenario_id="drift-backup-cmd", user=SERVICE_BACKUP,
                      command=r.choice(BACKUP_COMMANDS), required_level="root", granted=True)
            t += timedelta(seconds=r.uniform(60, 240))
        # 2) Transfert de sauvegarde volumineux vers le serveur de sauvegarde interne
        t = self._rand_time(day, 2.0, 2.5)
        end = t + timedelta(minutes=r.uniform(20, 40))
        while t < end:
            self._add("network", t, scenario_id="drift-backup-transfer", src_ip=SERVERS["files"],
                      dst_ip=BACKUP_HOST, dst_port=22, protocol="tcp",
                      bytes_out=r.randint(60_000_000, 120_000_000), bytes_in=r.randint(5_000, 50_000), requests=1)
            t += timedelta(seconds=r.uniform(25, 35))
        # 3) Passerelle VPN : beaucoup d'utilisateurs différents derrière une même IP (NAT)
        for user in EMPLOYEES:
            t = self._rand_time(day, 8.0, 8.6)
            if r.random() < 0.08:
                self._add("auth", t, scenario_id="drift-vpn", user=user, src_ip=VPN_GATEWAY, status="failure")
                t += timedelta(seconds=r.uniform(4, 10))
            self._add("auth", t, scenario_id="drift-vpn", user=user, src_ip=VPN_GATEWAY, status="success")

    # --------------------------------------------------------------- attaques
    def brute_force(self, day: datetime, spray: bool = False) -> str:
        """Force brute classique (rafale sur un compte) ou pulvérisation lente (spray) sur plusieurs comptes."""
        r = self.r
        sid = self._new_scenario("brute_force")
        ip = f"198.51.100.{r.randint(2, 250)}"
        t = self._rand_time(day, 0.5, 23)
        if spray:
            targets = r.sample(list(EMPLOYEES) + ["root", "admin", "test", "oracle", "guest"], r.randint(10, 14))
            for user in targets:
                self._add("auth", t, "brute_force", sid, user=user, src_ip=ip, status="failure")
                t += timedelta(seconds=r.uniform(15, 25))
        else:
            user = r.choice(list(EMPLOYEES))
            for _ in range(r.randint(15, 40)):
                self._add("auth", t, "brute_force", sid, user=user, src_ip=ip, status="failure")
                t += timedelta(seconds=r.uniform(1, 4))
            if r.random() < 0.5:
                self._add("auth", t, "brute_force", sid, user=user, src_ip=ip, status="success")
        return sid

    def privilege_abuse(self, day: datetime) -> str:
        """Compte compromis qui enchaîne des commandes sensibles, dont une partie est refusée."""
        r = self.r
        sid = self._new_scenario("privilege_abuse")
        user = r.choice(list(EMPLOYEES))
        t = self._rand_time(day, 0.5, 23)
        for _ in range(r.randint(12, 30)):
            self._add("privilege", t, "privilege_abuse", sid, user=user, command=r.choice(SENSITIVE_COMMANDS),
                      required_level="root", granted=r.random() < 0.45)
            t += timedelta(seconds=r.uniform(20, 90))
        return sid

    def abnormal_traffic(self, day: datetime, kind: str = "exfiltration") -> str:
        """Exfiltration massive vers l'extérieur ou balayage de ports interne."""
        r = self.r
        sid = self._new_scenario("abnormal_traffic")
        src = r.choice(list(EMPLOYEES.values()))
        t = self._rand_time(day, 0.5, 23)
        if kind == "exfiltration":
            dst = f"203.0.113.{r.randint(2, 250)}"
            end = t + timedelta(minutes=r.uniform(3, 8))
            while t < end:
                self._add("network", t, "abnormal_traffic", sid, src_ip=src, dst_ip=dst, dst_port=r.choice([443, 8443]),
                          protocol="tcp", bytes_out=r.randint(10_000_000, 40_000_000), bytes_in=r.randint(1_000, 20_000),
                          requests=r.randint(5, 15))
                t += timedelta(seconds=r.uniform(10, 20))
        else:
            dst = r.choice(list(SERVERS.values()))
            ports = r.sample(range(1, 10_000), r.randint(80, 300))
            for port in ports:
                self._add("network", t, "abnormal_traffic", sid, src_ip=src, dst_ip=dst, dst_port=port,
                          protocol="tcp", bytes_out=r.randint(40, 200), bytes_in=r.randint(0, 120), requests=1)
                t += timedelta(seconds=r.uniform(0.2, 0.9))
        return sid

    # ------------------------------------------- nouvelles variantes (doc. technique §5.4)
    def slow_brute_force(self, day: datetime) -> str:
        """Force brute très lente : une tentative toutes les 100 à 160 s, chaque fois sur un compte
        différent. Elle reste sous les seuils de R-BF-01 (5 échecs en 60 s) et, sans succès, de R-BF-02."""
        r = self.r
        sid = self._new_scenario("brute_force")
        ip = f"198.51.100.{r.randint(2, 250)}"
        t = self._rand_time(day, 0.5, 22)
        targets = r.sample(list(EMPLOYEES) + ["root", "admin", "test", "oracle", "guest"], r.randint(8, 12))
        for user in targets:
            self._add("auth", t, "brute_force", sid, user=user, src_ip=ip, status="failure")
            t += timedelta(seconds=r.uniform(100, 160))
        return sid

    def fragmented_exfiltration(self, day: datetime) -> str:
        """Exfiltration fractionnée : morceaux de 1,5 à 4 Mo vers l'extérieur toutes les 1 à 2 min, sous
        le seuil de R-TR-01 (10 Mo/min)."""
        r = self.r
        sid = self._new_scenario("abnormal_traffic")
        src = r.choice(list(EMPLOYEES.values()))
        dst = f"203.0.113.{r.randint(2, 250)}"
        t = self._rand_time(day, 0.5, 22)
        for _ in range(r.randint(10, 20)):
            self._add("network", t, "abnormal_traffic", sid, src_ip=src, dst_ip=dst, dst_port=443, protocol="tcp",
                      bytes_out=r.randint(1_500_000, 4_000_000), bytes_in=r.randint(1_000, 20_000),
                      requests=r.randint(1, 3))
            t += timedelta(seconds=r.uniform(60, 120))
        return sid

    def novel_mix(self, day: datetime, per_variant: int = 4) -> None:
        """Variantes « nouvelles », absentes de l'apprentissage, réservées à la mesure de P4."""
        for _ in range(per_variant):
            self.slow_brute_force(day)
            self.fragmented_exfiltration(day)

    def attack_mix(self, day: datetime, per_type: int = 8) -> None:
        half = per_type // 2
        for i in range(per_type):
            self.brute_force(day, spray=i >= half)
            self.privilege_abuse(day)
            self.abnormal_traffic(day, "exfiltration" if i < half else "port_scan")

    # ---------------------------------------------------------------- sortie
    def sorted_events(self) -> list[dict]:
        return sorted(self.events, key=lambda e: e["timestamp"])

    def write(self, path: str | Path) -> int:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        events = self.sorted_events()
        with open(path, "w", encoding="utf-8") as fh:
            for e in events:
                fh.write(json.dumps(e, ensure_ascii=False) + "\n")
        return len(events)


DAY0 = datetime(2026, 11, 2, tzinfo=timezone.utc)  # lundi


def _previous_weekdays(day: datetime, count: int) -> list[datetime]:
    days, d = [], day
    while len(days) < count:
        d -= timedelta(days=1)
        if d.weekday() < 5:
            days.append(d)
    return sorted(days)


def generate_datasets(data_dir: str | Path, train_days: int = 10, attacks_per_type: int = 8) -> dict[str, int]:
    """Crée les jeux de données du laboratoire.

    * ``train_normal.jsonl`` : journées normales, sans attaque ni dérive (base d'apprentissage ML) ;
    * ``feedback_day.jsonl`` : journée avec dérive et attaques, revue par l'analyste (retours) ;
    * ``test_day.jsonl``     : autre journée, jamais vue, pour mesurer avant / après réentraînement ;
    * ``live_stream.jsonl``  : journée rejouée dans le tableau de bord ;
    * ``validation_day.jsonl`` : journée qui décide de la promotion d'un modèle réentraîné ;
    * ``novel_*_day.jsonl``  : mêmes rôles (retours, validation, test) avec, en plus, les variantes
      « nouvelles » (force brute très lente, exfiltration fractionnée) pour mesurer P4.
    """
    data_dir = Path(data_dir)
    counts = {}

    sim = LabSimulator(seed=1)
    for day in _previous_weekdays(DAY0, train_days):  # jours ouvrés précédant la période de test
        sim.normal_day(day)
    counts["train_normal.jsonl"] = sim.write(data_dir / "train_normal.jsonl")

    days = [("feedback_day.jsonl", 2, 3, False), ("test_day.jsonl", 3, 4, False), ("live_stream.jsonl", 4, 7, False),
            # Ajouts G2.4 (graines distinctes : les journées ci-dessus sont inchangées)
            ("validation_day.jsonl", 5, 2, False),
            ("novel_feedback_day.jsonl", 6, 8, True), ("novel_validation_day.jsonl", 7, 9, True),
            ("novel_test_day.jsonl", 8, 10, True)]
    for name, seed, offset, novel in days:
        sim = LabSimulator(seed=seed)
        day = DAY0 + timedelta(days=offset)
        sim.normal_day(day, drift=True)
        sim.attack_mix(day, per_type=attacks_per_type)
        if novel:
            sim.novel_mix(day, per_variant=max(1, attacks_per_type // 2))
        counts[name] = sim.write(data_dir / name)
    return counts
